package db

import (
	"errors"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"om/pkg/util"
)

// AnubisConfig 是人机验证引擎(Anubis)的进程级配置,约定 SQLite 里只有一行(ID=1)。
//
// 分层原则:只有「无法按站点生效、必须进程级重启才生效」的参数才放在这里
// (Cookie 属性、密钥、监听地址、fail-open);可按站点生效的参数在 WafPolicy
// 的 challenge_* 字段。这样能避免历史上出现过的「UI 暴露但不生效」的字段。
//
// Anubis 的监听地址必须与 nginx upstream 一致,故由本表渲染 conf/anubis.conf
// 而非在模板里写死端口。
type AnubisConfig struct {
	Model
	Enabled           bool   `json:"enabled"`                                               // 是否由 OM 托管启动进程
	Managed           string `gorm:"type:varchar(16);default:managed" json:"managed"`       // managed|external|disabled
	Binary            string `gorm:"type:varchar(256)" json:"binary"`                       // 默认 /opt/om/bin/anubis
	Bind              string `gorm:"type:varchar(64)" json:"bind"`                          // 默认 127.0.0.1:8923
	MetricsBind       string `gorm:"type:varchar(64)" json:"metrics_bind"`                  // 默认 127.0.0.1:9091,避免与 OM 冲突
	PolicyPreset      string `gorm:"type:varchar(16);default:minimal" json:"policy_preset"` // minimal|default
	DefaultDifficulty int    `json:"default_difficulty"`                                    // 默认 4(Anubis 官方默认)
	DefaultAlgorithm  string `gorm:"type:varchar(16)" json:"default_algorithm"`             // 默认 fast

	CookieExpiration string `gorm:"type:varchar(16)" json:"cookie_expiration"` // 默认 168h(Go duration)
	CookieSecure     bool   `json:"cookie_secure"`                             // 默认 true
	CookieSameSite   string `gorm:"type:varchar(16)" json:"cookie_same_site"`  // None|Lax|Strict|Default,默认 None
	CookieHttpOnly   bool   `json:"cookie_http_only"`                          // 默认 false(挑战页 JS 需要)

	RequireHttps bool   `json:"require_https"`                     // 默认 true:非 HTTPS 不下发挑战,防无限循环
	FailOpen     bool   `json:"fail_open"`                         // 默认 true:Anubis 不可达时放行
	LogLevel     string `gorm:"type:varchar(16)" json:"log_level"` // 默认 INFO
	KeyPath      string `gorm:"type:varchar(256)" json:"key_path"` // 默认 <DataDir>anubis_ed25519.hex

	// 挑战页定制。这三项只影响 OpenResty 侧的改写层,**不进入 Anubis 启动参数也不影响
	// policy.yaml**,故 pkg/anubis 的期望态指纹不变 → 改它们不会重启 Anubis。
	PageRewrite  string `gorm:"type:varchar(16);default:native" json:"page_rewrite"` // off|native|custom
	PageSync     string `gorm:"type:varchar(8);default:db" json:"page_sync"`         // db|disk:挑战页内容的真相源
	PageCacheTtl int    `json:"page_cache_ttl"`                                      // 默认 1(秒),worker 本地缓存 TTL
}

// Get 读取单行配置;不存在则按默认值创建(幂等,供渲染侧与进程侧共同调用)。
func (t *AnubisConfig) Get() error {
	err := Db.First(t, "id = ?", 1).Error
	if err == nil {
		t.applyDefaults()
		return nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	nt := AnubisConfig{
		// 仅首次建单时给出的非零值默认: Cookie Secure / 要求 HTTPS / fail-open 都是
		// 「不确定时选对业务无影响的一侧」的安全默认;page_cache_ttl 取 1s
		//(显式 0 是合法的用户意图 = 每请求读盘排障,applyDefaults 不会覆盖)。
		CookieSecure: true,
		RequireHttps: true,
		FailOpen:     true,
		PageCacheTtl: 1,
	}
	nt.applyDefaults()
	nt.ID = 1
	if cerr := Db.Create(&nt).Error; cerr != nil {
		return cerr
	}
	*t = nt
	return nil
}

// Save 覆盖写入单行配置(强制 ID=1,避免误插多行)。
func (t *AnubisConfig) Save() error {
	t.ID = 1
	t.applyDefaults()
	var old AnubisConfig
	err := Db.First(&old, "id = ?", 1).Error
	if err == nil {
		t.CreatedAt = old.CreatedAt
		return Db.Save(t).Error
	}
	return Db.Create(t).Error
}

// applyDefaults 只在零值上补默认,不覆盖用户显式写入的值。
// 布尔项的默认值(true)无法从零值推断,因此由 API 层在建单时给出;
// 这里仅兜底字符串/数值,保证渲染产物永不为空。
func (t *AnubisConfig) applyDefaults() {
	if t.Managed == "" {
		t.Managed = "managed"
	}
	if t.Binary == "" {
		t.Binary = defaultBinary()
	}
	if t.Bind == "" {
		t.Bind = "127.0.0.1:8923"
	}
	if t.MetricsBind == "" {
		t.MetricsBind = "127.0.0.1:9091"
	}
	if t.PolicyPreset == "" {
		t.PolicyPreset = "minimal"
	}
	if t.DefaultDifficulty <= 0 {
		t.DefaultDifficulty = 4
	}
	if t.DefaultAlgorithm == "" {
		t.DefaultAlgorithm = "fast"
	}
	if t.CookieExpiration == "" {
		t.CookieExpiration = "168h"
	}
	if t.CookieSameSite == "" {
		t.CookieSameSite = "None"
	}
	if t.LogLevel == "" {
		t.LogLevel = "INFO"
	}
	if t.KeyPath == "" {
		t.KeyPath = defaultKeyPath()
	}
	if t.PageRewrite == "" {
		t.PageRewrite = "native"
	}
	if t.PageSync == "" {
		t.PageSync = "db"
	}
	// PageCacheTtl 允许显式 0(每请求读盘,仅供排障),因此负值才回落默认。
	if t.PageCacheTtl < 0 {
		t.PageCacheTtl = 1
	}
}

// WafChallengePage 是人机挑战页的用户可编辑内容。SiteId=0 表示全局默认页,
// 站点未单独配置时回落到它——避免每个站点都要重复定制。
//
// SQLite 是唯一真相源,磁盘文件与 Lua 缓存都是派生态:
// 因此误删文件、容器重建、甚至换机器都能由 pkg/waf.SyncPages() 完整还原。
type WafChallengePage struct {
	Model
	SiteId  uint   `gorm:"uniqueIndex:idx_page_site" json:"site_id"`    // 0 = 全局默认页
	Enabled bool   `json:"enabled"`                                     // false = 该站点不定制,回落全局页
	Mode    string `gorm:"type:varchar(16);default:native" json:"mode"` // native|custom

	// native 模式字段:只在 Anubis 官方页上叠加,不删除任何原有节点。
	Title    string `gorm:"type:varchar(128)" json:"title"` // 替换 <title>
	HeadHtml string `gorm:"type:text" json:"head_html"`     // 注入 </head> 前(link/style/meta)
	BodyTop  string `gorm:"type:text" json:"body_top"`      // 注入 Anubis 原始主体之前
	BodyFoot string `gorm:"type:text" json:"body_foot"`     // 注入 </body> 前(版权/备案号)
	Css      string `gorm:"type:text" json:"css"`           // 内联 <style>,置于 Anubis 自带样式之后以能覆盖

	// custom 模式字段:整页 HTML,必须同时含 {{ANUBIS_HEAD}} 与 {{ANUBIS_BODY}}。
	Template string `gorm:"type:text" json:"template"`
	Remark   string `gorm:"type:varchar(256)" json:"remark"`
}

// List 返回全部页面(供 SyncPages 一次性渲染)。按 site_id 升序保证产物稳定。
func (t *WafChallengePage) List() ([]WafChallengePage, error) {
	var list []WafChallengePage
	err := Db.Order("site_id asc").Find(&list).Error
	if err != nil {
		return nil, err
	}
	return list, nil
}

// GetBySite 读取指定站点的页面;不存在返回 gorm.ErrRecordNotFound。
func (t *WafChallengePage) GetBySite(siteId uint) error {
	return Db.First(t, "site_id = ?", siteId).Error
}

// Save 以 site_id 为唯一维度 upsert。
func (t *WafChallengePage) Save() error {
	if t.Mode == "" {
		t.Mode = "native"
	}
	var old WafChallengePage
	err := Db.First(&old, "site_id = ?", t.SiteId).Error
	if err == nil {
		t.ID = old.ID
		t.CreatedAt = old.CreatedAt
		return Db.Save(t).Error
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	return Db.Create(t).Error
}

// DeleteBySite 删除某站点的定制页(全局页 SiteId=0 由调用方自行决定是否允许删)。
func (t *WafChallengePage) DeleteBySite(siteId uint) error {
	return Db.Where("site_id = ?", siteId).Delete(t).Error
}

// defaultBinary 是烘焙进单镜像的 Anubis 可执行文件位置。用 util.RootDir 推导
// (容器内为 /opt/om/)而不是写死绝对路径,保证本地开发环境也能跑。
func defaultBinary() string {
	return util.RootDir + "bin/anubis"
}

// defaultKeyPath 是 ED25519 签名密钥的落盘位置。放在 DataDir(容器内 /opt/om/data,即
// om_data 卷)→ 容器升级后 pass Cookie 仍然有效。util.DataDir 以路径分隔符结尾。
func defaultKeyPath() string {
	return util.DataDir + "anubis_ed25519.hex"
}

// EnsureDefaultConfig 在启动时确保单行配置存在,并把「首次创建」的布尔默认值落对。
// 由 web.RebuildAll / task 之前调用;幂等。
func EnsureDefaultConfig() error {
	var acfg AnubisConfig
	if err := acfg.Get(); err != nil {
		log.Errorf("anubis config init: %v", err)
		return err
	}
	return nil
}
