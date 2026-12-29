package waf

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"om/pkg/db"
	"om/pkg/util"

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

// anubisFn 是人机验证进程的期望态收敛钩子(由 main 注入 pkg/anubis.Ensure)。
// 它自身幂等(按 args+policy+key 指纹),因此每次 sync 都会调用,包括指纹未变的
// 早退分支 —— 这样进程被外部 kill 后,任意一次触发都能自愈。
var anubisFn func() error

// SetAnubis 注入 Anubis 进程 Ensure 钩子。
func SetAnubis(fn func() error) { anubisFn = fn }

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
	acfg := db.AnubisConfig{}
	if err := acfg.Get(); err != nil {
		// 配置读不到不能阻断规则下发:用一个全零值(默认关)继续。
		log.Warnf("waf sync: anubis config get: %v", err)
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

	files := Render(node, bindings, sites, siteList, certs, policies, rulesByPolicy, acfg)
	fp := Fingerprint(files)

	targets := nodeTargets(node)

	state := db.WafSyncState{}
	_ = state.GetByNode(node.ID)
	if state.Fingerprint == fp && state.Result == "ok" && !hasDeployDrift(files, targets) {
		// 内容、指纹、磁盘三方都一致才允许早退;跳过写文件与 reload。
		// 但仍要保证 Anubis 进程处于期望态(内部幂等)。
		if err := ensureAnubis(); err != nil {
			log.Warnf("waf sync node %d: anubis ensure: %v", node.ID, err)
		}
		return &state, nil
	}

	newState := db.WafSyncState{NodeId: node.ID, Fingerprint: fp, SyncedAt: time.Now()}

	for _, f := range files {
		t := targets.pick(f)
		if t == nil {
			continue
		}
		if f.Anubis {
			// 写新策略前先留存上一份,供 keep-last-good 回滚(见 pkg/anubis)。
			if err := snapshotLastGood(t, f.Rel); err != nil {
				log.Warnf("waf sync: snapshot %s: %v", f.Rel, err)
			}
		}
		if err := t.Write(f.Rel, f.Data); err != nil {
			newState.Result = "error"
			newState.Error = fmt.Sprintf("write %s: %v", f.Rel, err)
			_ = newState.Upsert()
			return &newState, err
		}
	}

	// 清理已不再下发的派生文件(漂移收敛)。
	if err := cleanup(targets.cfg, targets.acme, files); err != nil {
		log.Warnf("waf sync cleanup node %d: %v", node.ID, err)
	}

	// 热生效:优先用节点自定义 reload 命令;为空则用本地引擎原生 reload。
	var reloadErr error
	if node.ReloadCmd != "" {
		reloadErr = targets.cfg.Reload()
	} else if reloadFn != nil {
		reloadErr = reloadFn()
	}
	if reloadErr != nil {
		newState.Result = "error"
		newState.Error = reloadErr.Error()
		_ = newState.Upsert()
		return &newState, reloadErr
	}

	// 进程级热生效:策略文件变了必须重启 Anubis(它无 fsnotify 也无 SIGHUP)。
	// 错误与 reloadErr 同等处理,让前端下发结果能看到。
	if err := ensureAnubis(); err != nil {
		newState.Result = "error"
		newState.Error = err.Error()
		_ = newState.Upsert()
		return &newState, err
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
		switch {
		case f.Cert:
			keepAcme[f.Rel] = true
		case f.Anubis, f.Nginx:
			// 这两个 target 各自只有一份固定命名的产物(policy.yaml / anubis.conf),
			// 总是全量重写,不需要 prune;走 prune 反而会误删 .lastgood 等同目录文件。
		default:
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

// deployTargets 汇总一个节点的四个落点。用结构体而不是四个位置参数,
// 是为了让「写入」与「早退前的磁盘校验」共用同一份归属判定 —— 两处口径一旦分叉,
// 就会出现「校验说没漂、写入却落到别处」这类更难查的缺陷。
type deployTargets struct {
	cfg    *FileTarget // 引擎规则目录(node.ConfigDir)
	acme   *FileTarget // 独立证书目录,为空表示证书由 OM 直接落盘
	anubis *FileTarget // 人机验证策略目录,仅本地引擎
	nginx  *FileTarget // nginx conf 目录(anubis.conf),仅本地引擎
}

// nodeTargets 按节点构造落点集合。人机验证产物只在本地引擎节点落盘
// (远端节点不跑 Anubis 进程,装了也只会每个请求 fail-open)。
func nodeTargets(node db.WafNode) deployTargets {
	t := deployTargets{cfg: NewFileTarget(node.ConfigDir, node.ReloadCmd)}
	// 仅当配置了独立证书目录时才同步证书;
	// 本地引擎(OM 自身 OpenResty)的单容器部署中,证书已由 OM 直接落盘。
	if node.AcmeDir != "" {
		t.acme = NewFileTarget(node.AcmeDir, "")
	}
	if isLocalEngineNode(node) {
		t.anubis = NewFileTarget(util.AnubisDir, "")
		// anubis.conf 必须落在 nginx 的 conf 目录(站点模板的 include anubis.conf 处在全局层)。
		t.nginx = NewFileTarget(util.NginxDir+"conf", "")
	}
	return t
}

// pick 返回该产物应落到的 target;nil 表示本节点不下发它。
func (t deployTargets) pick(f renderedFile) *FileTarget {
	switch {
	case f.Cert:
		return t.acme
	case f.Anubis:
		return t.anubis
	case f.Nginx:
		return t.nginx
	default:
		return t.cfg
	}
}

// hasDeployDrift 在走早退分支之前,按磁盘实际内容复核一遍已下发的派生产物。
//
// 为什么指纹不够:本地引擎的 config_dir(/opt/om/nginx/lua)与 nginx conf 目录都
// 烘焙在镜像层里 —— compose 只挂载 om_data / om_acme / om_logs / om_sites。容器重建
// 或升级后这两个目录回到出厂内容,而 WafSyncState 记在 om_data 卷的 data.db 里,
// 指纹仍然匹配。只看指纹会让同步器(启动时的 RebuildAll、cron 兜底、后台「立即下发」
// 全都在内)永远走早退分支:om_waf/ 被清空、anubis.conf 退回 "server ... down;",
// 而后台仍显示「下发正常」—— 数据面无规则、挑战入口 502(enforce 下则因 fail-open
// 静默放行)。代价只是每轮多读几个 KB 级小文件,可忽略。
func hasDeployDrift(files []renderedFile, targets deployTargets) bool {
	for _, f := range files {
		if f.Cert {
			continue // 证书落在 om_acme 卷且体积较大,不由本校验负责。
		}
		t := targets.pick(f)
		if t == nil {
			continue
		}
		path, err := t.abs(f.Rel)
		if err != nil {
			return true
		}
		disk, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(disk, f.Data) {
			return true
		}
	}
	return false
}

// ensureAnubis 调用注入的进程期望态钩子;未注入(单测/无引擎环境)时为空操作。
func ensureAnubis() error {
	if anubisFn == nil {
		return nil
	}
	return anubisFn()
}

// snapshotLastGood 在覆盖 policy.yaml 前把现有内容复制为 <name>.lastgood,
// 供 pkg/anubis 在新策略非法导致进程秒退时回滚。
func snapshotLastGood(t *FileTarget, rel string) error {
	src := filepath.Join(filepath.Clean(t.RootDir), filepath.FromSlash(rel))
	data, err := os.ReadFile(src)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // 首次下发,无上一份可存
		}
		return err
	}
	return os.WriteFile(src+".lastgood", data, 0o600)
}
