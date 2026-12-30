package web

import (
	"om/pkg/db"
	"om/pkg/ngx"
	"om/pkg/waf"

	log "github.com/sirupsen/logrus"
)

// RebuildAll 在进程启动后,以 SQLite 为唯一数据源重建全部派生态:
// 证书文件 → upstream conf → site conf → reload,最后同步 WAF 规则。
//
// 背景:OM 原本只在增删改时增量写 conf,不做开机重建。融合为单镜像部署后,
// 容器升级(重建)会让可写层里的生成文件丢失,而数据仍留在挂载的 om_data。
// 因此启动时统一从 DB 重建,保证站点与 WAF 规则不因重建镜像而失效。
func RebuildAll() error {
	// 首次启动自动播种一个"本地引擎"节点(OM 自身 OpenResty),让融合开箱即用。
	seedLocalEngineNode()
	// 旧数据迁移:把「规则从属策略」转为「全局规则库 + 策略引用」(幂等,仅升级时搬运一次)。
	migrateRulesToLibrary()
	// 首启动/升级把规则库播种为全局资产,并让「默认策略」引用全部规则(默认关闭)。
	seedDefaultPolicyAndRules()
	// 播种人机验证的全局单行配置(幂等)。必须先于任何渲染:Render/SyncPages/anubis.Ensure
	// 都靠 Get() 拿默认值,提前建单可避免首批并发请求同时尝试创建这一行。
	if err := db.EnsureDefaultConfig(); err != nil {
		log.Warnf("rebuild anubis config seed: %v", err)
	}

	certs, err := (&db.Cert{}).GetAll()
	if err != nil {
		return err
	}
	for _, ct := range certs {
		if ct.Crt == "" {
			continue // 尚未签发的 ACME 证书跳过,避免写入空文件导致 nginx -t 失败。
		}
		c := ct
		if err := saveCert(&c); err != nil {
			log.Warnf("rebuild cert %d: %v", c.ID, err)
		}
	}

	ups, err := (&db.Upstream{}).GetAll()
	if err != nil {
		return err
	}
	for _, u := range ups {
		uu := u
		if err := ngx.SaveUpstream(&uu); err != nil {
			log.Warnf("rebuild upstream %d: %v", uu.ID, err)
		}
	}

	sites, err := (&db.Site{}).GetAll()
	if err != nil {
		return err
	}
	for _, s := range sites {
		ss := s
		if err := ngx.SaveSite(&ss); err != nil {
			log.Warnf("rebuild site %d: %v", ss.ID, err)
		}
	}

	if err := ngx.ReloadOpenresty(); err != nil {
		log.Warnf("rebuild reload: %v", err)
	}

	// 同步 WAF 规则到本地引擎(幂等,无变化则跳过)。
	if _, err := waf.SyncAll(); err != nil {
		log.Warnf("rebuild waf sync: %v", err)
	}
	// IP 黑白名单落文件(免 reload 通道,需求 4):容器重建/换机器后靠这一步还原。
	if err := waf.SyncIpList(); err != nil {
		log.Warnf("rebuild ip list sync: %v", err)
	}
	// 挑战页单独落盘:不算指纹、不 reload、不重启 Anubis。容器重建后 pages/ 在 om_data
	// 卷里本就不会丢,但换机器/误删时靠这一步完整还原(SQLite 是唯一真相源)。
	if err := waf.SyncPages(); err != nil {
		log.Warnf("rebuild challenge pages: %v", err)
	}
	return nil
}

// seedLocalEngineNode 在系统中尚无任何防护引擎时,创建默认的本地引擎节点。
// config_dir 指向 OM 烘焙进镜像/挂载的 lua 目录,规则落在其下 om_waf/;
// acme_dir / reload_cmd 留空即使用 OM 自身证书与内置 openresty reload。
func seedLocalEngineNode() {
	count, err := (&db.WafNode{}).Count()
	if err != nil || count > 0 {
		return
	}
	node := db.WafNode{
		Name:      "本地引擎",
		Enabled:   true,
		ConfigDir: "/opt/om/nginx/lua",
		Remark:    "OM 自身 OpenResty(SQLite 单镜像,无 MySQL)",
	}
	if err := node.Insert(); err != nil {
		log.Warnf("seed local engine node: %v", err)
	}
}
