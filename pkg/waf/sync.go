package waf

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"om/pkg/db"

	log "github.com/sirupsen/logrus"
)

// syncMu 串行化下发过程,避免"变更自动触发的异步 sync"与"手动全量下发"并发写/清理同一批文件。
var syncMu sync.Mutex

// reloadFn 为本地引擎(OM 自身 OpenResty)的原生 reload 钩子。
// 由 main 启动时通过 SetReload 注入;节点未配置 ReloadCmd 时使此路径。
var reloadFn func() error

// SetReload 注入本地引擎原生重载函数(例如调用 openresty -s reload)。
func SetReload(fn func() error) {
	reloadFn = fn
}

// Sync 依据 OM 当前数据源,对单台 uuWAF 节点做全量、幂等下发。
// 指纹未变化则跳过写文件与 reload(零漂移、可反复调用)。
func Sync(node db.WafNode) (*db.WafSyncState, error) {
	if node.ConfigDir == "" {
		return nil, fmt.Errorf("waf node %d: empty config dir", node.ID)
	}
	syncMu.Lock()
	defer syncMu.Unlock()

	bindings, err := (&db.WafSiteBinding{}).GetAll()
	if err != nil {
		return nil, err
	}
	siteList, err := (&db.Site{}).GetAll()
	if err != nil {
		return nil, err
	}
	certList, err := (&db.Cert{}).GetAll()
	if err != nil {
		return nil, err
	}
	policyList, err := (&db.WafPolicy{}).GetAll()
	if err != nil {
		return nil, err
	}
	ruleList, err := (&db.WafRule{}).GetAll()
	if err != nil {
		return nil, err
	}
	links, err := (&db.WafPolicyRule{}).GetAll()
	if err != nil {
		return nil, err
	}

	certs := make(map[uint]db.Cert)
	for _, c := range certList {
		certs[c.ID] = c
	}
	policies := make(map[uint]db.WafPolicy)
	for _, p := range policyList {
		policies[p.ID] = p
	}
	ruleByID := make(map[uint]db.WafRule)
	for _, r := range ruleList {
		ruleByID[r.ID] = r
	}
	// 从「策略引用」关联构造各策略的有效规则:关联启用 且 规则库级启用 才纳入下发。
	rulesByPolicy := make(map[uint][]db.WafRule)
	for _, l := range links {
		if !l.Enabled {
			continue
		}
		r, ok := ruleByID[l.RuleId]
		if !ok || !r.Enabled {
			continue
		}
		rulesByPolicy[l.PolicyId] = append(rulesByPolicy[l.PolicyId], r)
	}
	sites := make(map[db.Site]struct{})
	for _, s := range siteList {
		sites[s] = struct{}{}
	}

	files := Render(node, bindings, sites, siteList, certs, policies, rulesByPolicy)
	fp := Fingerprint(files)

	state := db.WafSyncState{}
	_ = state.GetByNode(node.ID)
	if state.Fingerprint == fp && state.Result == "ok" {
		// 无变化,跳过下发。
		return &state, nil
	}

	cfgTarget := NewFileTarget(node.ConfigDir, node.ReloadCmd)
	// 仅当配置了独立证书目录时才同步证书;
	// 本地引擎(OM 自身 OpenResty)的单容器部署中,证书已由 OM 直接落盘。
	var acmeTarget *FileTarget
	if node.AcmeDir != "" {
		acmeTarget = NewFileTarget(node.AcmeDir, "")
	}

	newState := db.WafSyncState{NodeId: node.ID, Fingerprint: fp, SyncedAt: time.Now()}

	for _, f := range files {
		t := cfgTarget
		if f.Cert {
			if acmeTarget == nil {
				continue
			}
			t = acmeTarget
		}
		if err := t.Write(f.Rel, f.Data); err != nil {
			newState.Result = "error"
			newState.Error = fmt.Sprintf("write %s: %v", f.Rel, err)
			_ = newState.Upsert()
			return &newState, err
		}
	}

	// 清理已不再下发的派生文件(漂移收敛)。
	if err := cleanup(cfgTarget, acmeTarget, files); err != nil {
		log.Warnf("waf sync cleanup node %d: %v", node.ID, err)
	}

	// 热生效:优先用节点自定义 reload 命令;为空则用本地引擎原生 reload。
	var reloadErr error
	if node.ReloadCmd != "" {
		reloadErr = cfgTarget.Reload()
	} else if reloadFn != nil {
		reloadErr = reloadFn()
	}
	if reloadErr != nil {
		newState.Result = "error"
		newState.Error = reloadErr.Error()
		_ = newState.Upsert()
		return &newState, reloadErr
	}

	newState.Result = "ok"
	if err := newState.Upsert(); err != nil {
		return &newState, err
	}

	_ = db.Db.Model(&db.WafNode{}).Where("id = ?", node.ID).
		Update("synced_at", newState.SyncedAt).Error

	return &newState, nil
}

// SyncAll 对所有启用节点执行下发,返回逐节点结果。
func SyncAll() ([]db.WafSyncState, error) {
	nodes, err := (&db.WafNode{}).GetAll()
	if err != nil {
		return nil, err
	}
	var results []db.WafSyncState
	for _, n := range nodes {
		if !n.Enabled {
			continue
		}
		st, err := Sync(n)
		if err != nil {
			log.Errorf("waf sync node %d failed: %v", n.ID, err)
		}
		if st != nil {
			results = append(results, *st)
		}
	}
	sort.Slice(results, func(i, j int) bool { return results[i].NodeId < results[j].NodeId })
	return results, nil
}

// cleanup 删除 desired 集合之外的历史派生文件,保持幂等。
func cleanup(cfg, acme *FileTarget, desired []renderedFile) error {
	keep := make(map[string]bool)
	keepAcme := make(map[string]bool)
	for _, f := range desired {
		if f.Cert {
			keepAcme[f.Rel] = true
		} else {
			keep[f.Rel] = true
		}
	}
	if err := pruneDir(cfg, "om_waf", keep, false); err != nil {
		return err
	}
	if acme == nil {
		return nil
	}
	return pruneDir(acme, "certs", keepAcme, true)
}
