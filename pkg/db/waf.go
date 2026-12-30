package db

import (
	"time"
)

// WafNode 表示一台被纳管的防护引擎(默认即 OM 自身 OpenResty 的本地引擎)。
// 融合方案采用"文件式下发 + 热加载":OM 作为唯一数据源(SQLite),同步器把
// 派生出的规则渲染到引擎可读的目录,并在 reload 时热生效;无需 MySQL。
type WafNode struct {
	Model
	Name    string `gorm:"type:varchar(64)" json:"name"`
	Enabled bool   `json:"enabled"`
	// ConfigDir 为规则下发根目录;本地引擎默认 /opt/om/nginx/lua(规则落在其下 om_waf/)。
	ConfigDir string `gorm:"type:varchar(256)" json:"config_dir"`
	// AcmeDir 为证书目录;留空表示使用 OM 自身已落盘的证书(本地引擎通常留空)。
	AcmeDir string `gorm:"type:varchar(256)" json:"acme_dir"`
	// ReloadCmd 为热加载命令;留空表示调用 OM 内置的 openresty reload(本地引擎推荐留空)。
	ReloadCmd string    `gorm:"type:varchar(256)" json:"reload_cmd"`
	Remark    string    `gorm:"type:varchar(256)" json:"remark"`
	SyncedAt  time.Time `json:"synced_at"`
}

func (t *WafNode) Count() (int64, error) {
	var count int64
	err := Db.Model(t).Count(&count).Error
	return count, err
}

func (t *WafNode) Get(id uint) error {
	return Db.First(t, "id = ?", id).Error
}

func (t *WafNode) GetAll() ([]WafNode, error) {
	var nodes []WafNode
	err := Db.Order("id desc").Find(&nodes).Error
	if err != nil {
		return nil, err
	}
	return nodes, nil
}

func (t *WafNode) Insert() error {
	return Db.Create(t).Error
}

func (t *WafNode) Update() error {
	return Db.Save(t).Error
}

func (t *WafNode) DeleteAll(ids []uint) error {
	return Db.Delete(t, "id IN ?", ids).Error
}

// WafPolicy 是防护策略模板,作用对象是 OM 的站点(通过 WafSiteBinding 关联),
// 域名本身仍以 OM 的 Site 为唯一来源,策略不再重复维护域名。
type WafPolicy struct {
	Model
	Name    string `gorm:"type:varchar(64)" json:"name"`
	Enabled bool   `json:"enabled"`
	// 抗 CC:窗口内超过阈值即拦截。对应渲染进 uuWAF 的 anti-cc 规则。
	CCWindow    int `json:"cc_window"`
	CCThreshold int `json:"cc_threshold"`
	CCBlockTime int `json:"cc_block_time"`
	// 语义引擎等级:0 关闭,1 宽松,2 标准,3 严格。
	SemanticLevel int    `json:"semantic_level"`
	GeoIPAllow    string `json:"geoip_allow"`
	GeoIPBlock    string `json:"geoip_block"`
	// 人机验证(Anubis PoW 挑战)。Mode 为三态而非 bool,把「观察不改行为」作为一等公民,
	// 避免「enabled 但参数为空」的歧义组合。留空的难度/算法沿用全局默认(见 AnubisConfig)。
	ChallengeMode        string `gorm:"type:varchar(16);default:off" json:"challenge_mode"` // off|observe|enforce
	ChallengeDifficulty  int    `json:"challenge_difficulty"`                               // 0 = 沿用全局默认
	ChallengeAlgorithm   string `gorm:"type:varchar(16)" json:"challenge_algorithm"`        // "" = 沿用全局默认
	ChallengeExemptPaths string `gorm:"type:text" json:"challenge_exempt_paths"`            // 每行一条,前缀匹配,末尾 * 为通配
	ChallengeExemptUA    string `gorm:"type:text" json:"challenge_exempt_ua"`               // 每行一条正则(忽略大小写)
	ChallengeExemptIP    string `gorm:"type:text" json:"challenge_exempt_ip"`               // 每行一条 IP 或 CIDR
	Remark               string `gorm:"type:varchar(256)" json:"remark"`
}

func (t *WafPolicy) Count() (int64, error) {
	var count int64
	err := Db.Model(t).Count(&count).Error
	return count, err
}

func (t *WafPolicy) Get(id uint) error {
	return Db.First(t, "id = ?", id).Error
}

func (t *WafPolicy) GetAll() ([]WafPolicy, error) {
	var list []WafPolicy
	err := Db.Order("id desc").Find(&list).Error
	if err != nil {
		return nil, err
	}
	return list, nil
}

func (t *WafPolicy) Insert() error {
	return Db.Create(t).Error
}

func (t *WafPolicy) Update() error {
	return Db.Save(t).Error
}

func (t *WafPolicy) DeleteAll(ids []uint) error {
	return Db.Delete(t, "id IN ?", ids).Error
}

// WafSiteBinding 把 OM 站点绑定到某台 uuWAF 节点上启用的策略。
// 这是"零双写"的体现:SiteId 引用 OM 站点,而非在 uuWAF 侧重新定义域名。
type WafSiteBinding struct {
	Model
	SiteId   uint `json:"site_id"`
	NodeId   uint `json:"node_id"`
	PolicyId uint `json:"policy_id"`
	Enabled  bool `json:"enabled"`
}

func (t *WafSiteBinding) Count() (int64, error) {
	var count int64
	err := Db.Model(t).Count(&count).Error
	return count, err
}

func (t *WafSiteBinding) Get(id uint) error {
	return Db.First(t, "id = ?", id).Error
}

func (t *WafSiteBinding) GetAll() ([]WafSiteBinding, error) {
	var list []WafSiteBinding
	err := Db.Order("id desc").Find(&list).Error
	if err != nil {
		return nil, err
	}
	return list, nil
}

func (t *WafSiteBinding) Insert() error {
	return Db.Create(t).Error
}

func (t *WafSiteBinding) Update() error {
	return Db.Save(t).Error
}

func (t *WafSiteBinding) DeleteAll(ids []uint) error {
	return Db.Delete(t, "id IN ?", ids).Error
}

// WafRule 是全局规则库中的一条规则定义(可复用资产),不再从属于某个策略。
// 策略通过 WafPolicyRule 关联表"引用"库里的规则,并在关联上各自启停;
// 同一条规则可被任意多个策略复用,改内容即全局生效。
//
// Kind 区分两种形式:
//   - "lua"(默认):content 为一段 Lua chunk,直接交给引擎执行;
//   - "dsl":content 为声明式 JSON(matcher/action),同步器会渲染成
//     `return waf.dsl_exec([[<json>]])` 的薄壳 chunk,保持引擎侧加载协议不变。
//
// Enabled 是库级 kill switch:置假则该规则对所有引用它的策略都不下发。
// Category 由规则库(pkg/rules/library/*.json)带过来,给态势页做维度聚合用;
// 用户在前端手动新建规则时可以留空,后端会按 unknown 处理。
type WafRule struct {
	Model
	Name        string `gorm:"type:varchar(64)" json:"name"`
	Kind        string `gorm:"type:varchar(16);default:lua" json:"kind"`
	Stage       string `gorm:"type:varchar(32)" json:"stage"`
	ThreatLevel string `gorm:"type:varchar(16)" json:"threat_level"`
	Category    string `gorm:"type:varchar(32);index" json:"category"`
	// Description 是给人看的简短说明,列表用它替代原始 content(内容太噪声)。
	// 规则库(library/*.json)自带;用户手动建规则时可填,留空前端会按内容兜底摘要。
	Description string `gorm:"type:text" json:"description"`
	Content     string `json:"content"`
	Enabled     bool   `json:"enabled"`
}

func (t *WafRule) Count() (int64, error) {
	var count int64
	err := Db.Model(t).Count(&count).Error
	return count, err
}

func (t *WafRule) Get(id uint) error {
	return Db.First(t, "id = ?", id).Error
}

func (t *WafRule) GetAll() ([]WafRule, error) {
	var list []WafRule
	err := Db.Order("id desc").Find(&list).Error
	if err != nil {
		return nil, err
	}
	return list, nil
}

func (t *WafRule) Insert() error {
	return Db.Create(t).Error
}

func (t *WafRule) Update() error {
	return Db.Save(t).Error
}

func (t *WafRule) DeleteAll(ids []uint) error {
	return Db.Delete(t, "id IN ?", ids).Error
}

// WafPolicyRule 是"策略引用某条全局规则"的多对多关联。
// Enabled 表达"该策略是否启用这条被引用的规则",是策略级启停主开关;
// 与规则自身库级 WafRule.Enabled 叠加(两者皆真)后才真正下发到引擎。
type WafPolicyRule struct {
	Model
	PolicyId uint `gorm:"index:idx_policy_rule;uniqueIndex:ux_policy_rule" json:"policy_id"`
	RuleId   uint `gorm:"index:ux_policy_rule" json:"rule_id"`
	Enabled  bool `json:"enabled"`
}

func (t *WafPolicyRule) Count() (int64, error) {
	var count int64
	err := Db.Model(t).Count(&count).Error
	return count, err
}

func (t *WafPolicyRule) GetAll() ([]WafPolicyRule, error) {
	var list []WafPolicyRule
	err := Db.Order("policy_id asc, rule_id asc").Find(&list).Error
	if err != nil {
		return nil, err
	}
	return list, nil
}

func (t *WafPolicyRule) GetByPolicy(policyId uint) ([]WafPolicyRule, error) {
	var list []WafPolicyRule
	err := Db.Where("policy_id = ?", policyId).Order("rule_id asc").Find(&list).Error
	if err != nil {
		return nil, err
	}
	return list, nil
}

// UpsertLink 幂等地新增或更新一条"策略 -> 规则"引用。
func (t *WafPolicyRule) UpsertLink(policyId, ruleId uint, enabled bool) error {
	var old WafPolicyRule
	err := Db.First(&old, "policy_id = ? AND rule_id = ?", policyId, ruleId).Error
	if err == nil {
		if old.Enabled != enabled {
			old.Enabled = enabled
			return Db.Save(&old).Error
		}
		return nil
	}
	link := WafPolicyRule{PolicyId: policyId, RuleId: ruleId, Enabled: enabled}
	return Db.Create(&link).Error
}

func (t *WafPolicyRule) SetLinkEnabled(policyId, ruleId uint, enabled bool) error {
	return Db.Model(t).Where("policy_id = ? AND rule_id = ?", policyId, ruleId).
		Update("enabled", enabled).Error
}

func (t *WafPolicyRule) DeleteLink(policyId, ruleId uint) error {
	return Db.Where("policy_id = ? AND rule_id = ?", policyId, ruleId).Delete(t).Error
}

// DeleteByRuleIds 在删除全局规则时级联清理其所有策略引用,避免孤儿关联。
func (t *WafPolicyRule) DeleteByRuleIds(ruleIds []uint) error {
	if len(ruleIds) == 0 {
		return nil
	}
	return Db.Where("rule_id IN ?", ruleIds).Delete(t).Error
}

// DeleteByPolicy 在删除策略时清理其全部规则引用。
func (t *WafPolicyRule) DeleteByPolicy(policyIds []uint) error {
	if len(policyIds) == 0 {
		return nil
	}
	return Db.Where("policy_id IN ?", policyIds).Delete(t).Error
}

// WafEvent 记录一次引擎侧的拦截事件,由 nginx/lua/waf.lua 落到
// <nginx>/logs/waf_events.log,再由 pkg/waf.IngestEvents 定时 tail 入库。
// 只做只读聚合(态势页),业务代码不写。
type WafEvent struct {
	Model
	Ts       time.Time `gorm:"index:idx_waf_event_ts" json:"ts"`
	Ip       string    `gorm:"type:varchar(64);index:idx_waf_event_ip" json:"ip"`
	Country  string    `gorm:"type:varchar(64)" json:"country"`
	Iso      string    `gorm:"type:varchar(8)" json:"iso"`
	Province string    `gorm:"type:varchar(64)" json:"province"`
	City     string    `gorm:"type:varchar(64)" json:"city"`
	Host     string    `gorm:"type:varchar(255);index:idx_waf_event_host" json:"host"`
	Uri      string    `gorm:"type:varchar(1024)" json:"uri"`
	Method   string    `gorm:"type:varchar(8)" json:"method"`
	Rule     string    `gorm:"type:varchar(128)" json:"rule"`
	Category string    `gorm:"type:varchar(32);index:idx_waf_event_category" json:"category"`
	Level    string    `gorm:"type:varchar(16)" json:"level"`
	Action   string    `gorm:"type:varchar(16)" json:"action"`
	Detail   string    `gorm:"type:varchar(512)" json:"detail"`
	// SourceKey 记录引擎写入的原始规则文件标识(custom-<pol>-<rule>.lua / cc-<site>.lua),
	// 反查失败时留此字段用于问题定位与前端展示回退。
	SourceKey string `gorm:"type:varchar(128)" json:"source_key"`
}

func (t *WafEvent) Insert() error {
	return Db.Create(t).Error
}

func (t *WafEvent) BulkInsert(list []WafEvent) error {
	if len(list) == 0 {
		return nil
	}
	return Db.CreateInBatches(&list, 200).Error
}

func (t *WafEvent) DeleteOlderThan(cut time.Time) (int64, error) {
	res := Db.Where("ts < ?", cut).Delete(&WafEvent{})
	return res.RowsAffected, res.Error
}

// WafSyncState 记录每个节点最近一次下发的指纹与结果,支撑幂等与漂移检测。
type WafSyncState struct {
	Model
	NodeId      uint      `json:"node_id"`
	Fingerprint string    `gorm:"type:varchar(64)" json:"fingerprint"`
	Result      string    `gorm:"type:varchar(16)" json:"result"`
	Error       string    `json:"error"`
	SyncedAt    time.Time `json:"synced_at"`
}

func (t *WafSyncState) GetByNode(nodeId uint) error {
	return Db.First(t, "node_id = ?", nodeId).Error
}

func (t *WafSyncState) GetAll() ([]WafSyncState, error) {
	var list []WafSyncState
	err := Db.Order("node_id asc").Find(&list).Error
	if err != nil {
		return nil, err
	}
	return list, nil
}

// Upsert 以 node_id 为唯一维度覆盖写入同步状态。
func (t *WafSyncState) Upsert() error {
	var old WafSyncState
	err := Db.First(&old, "node_id = ?", t.NodeId).Error
	if err == nil {
		t.ID = old.ID
		return Db.Save(t).Error
	}
	return Db.Create(t).Error
}
