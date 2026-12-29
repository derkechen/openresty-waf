package web

import (
	"strings"

	"om/pkg/db"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"
)

// migrateRulesToLibrary 把旧的「规则从属于单个策略」模型(WafRule.policy_id 列)
// 一次性迁移为「全局规则库 + 策略引用」模型(WafPolicyRule 关联表)。
//
// 幂等判定:仅当关联表为空、且 waf_rule 仍带旧 policy_id 列时才搬运。
// GORM AutoMigrate 不删除旧列,迁移只新增关联记录、不改动 waf_rule 行本身,
// 因此可安全重复调用;容器重启时关联表已非空即跳过,不会重复搬运。
func migrateRulesToLibrary() {
	// 关联表已有数据 -> 视为已迁移(或用户已自行管理引用),不重复搬运。
	if n, err := (&db.WafPolicyRule{}).Count(); err != nil || n > 0 {
		return
	}

	table := ruleTableName()
	if !columnExists(table, "policy_id") {
		// 新库(struct 已去除该字段)不会有 policy_id 列,直接返回。
		return
	}

	type legacyRow struct {
		Id       uint `gorm:"column:id"`
		PolicyId uint `gorm:"column:policy_id"`
		Enabled  bool `gorm:"column:enabled"`
	}
	var rows []legacyRow
	// 只迁移确实归属某策略的旧规则(policy_id > 0)。
	if err := db.Db.Raw(
		"SELECT id, policy_id, enabled FROM " + table + " WHERE policy_id > 0",
	).Scan(&rows).Error; err != nil {
		log.Warnf("migrate rules: scan legacy rows: %v", err)
		return
	}

	moved := 0
	link := db.WafPolicyRule{}
	for _, r := range rows {
		if err := link.UpsertLink(r.PolicyId, r.Id, r.Enabled); err != nil {
			log.Warnf("migrate rules: link rule %d -> policy %d: %v", r.Id, r.PolicyId, err)
			continue
		}
		moved++
	}
	if moved > 0 {
		log.Infof("migrate rules: converted %d legacy rule ownerships into policy references", moved)
	}
}

// ruleTableName 通过 GORM 命名策略解析 waf_rule 真实表名(默认复数),避免硬编码踩坑。
// 表名源自 GORM 内部命名而非外部输入,此处再做标识符白名单校验(仅字母/数字/下划线),
// 用于满足拼接 SQL 的静态扫描并防御性兜底。
func ruleTableName() string {
	stmt := &gorm.Statement{DB: db.Db}
	if err := stmt.Parse(&db.WafRule{}); err != nil || stmt.Schema == nil {
		return "waf_rules"
	}
	t := stmt.Schema.Table
	for _, r := range t {
		if !(r == '_' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return "waf_rules"
		}
	}
	return t
}

// columnExists 探测 SQLite 表是否含指定列(用于识别迁移前的旧库结构)。
func columnExists(table, column string) bool {
	var cols []struct {
		Name string `gorm:"column:name"`
	}
	if err := db.Db.Raw("PRAGMA table_info(" + table + ")").Scan(&cols).Error; err != nil {
		return false
	}
	for _, c := range cols {
		if strings.EqualFold(c.Name, column) {
			return true
		}
	}
	return false
}
