package web

import (
	"fmt"
	"os"

	"om/pkg/db"
	"om/pkg/rules"

	log "github.com/sirupsen/logrus"
)

// externalRulesDir 返回可挂载的外部规则目录(优先级高于镜像内嵌库,同名覆盖)。
// 通过环境变量 OM_RULES_DIR 指定;留空表示只用 go:embed 内嵌的默认库。
// 这样运维「往目录丢一个 JSON 即新增/覆盖一条规则」,无需改代码重新构建镜像。
func externalRulesDir() string {
	return os.Getenv("OM_RULES_DIR")
}

// seedDefaultPolicyAndRules 首启动/升级时确保:
//   - 规则库(pkg/rules)里的全部规则作为「全局规则库」可复用资产存在于 waf_rule;
//   - 存在一条「默认策略」,并引用库里的全部规则(默认关闭,不误伤新流量)。
//
// 迁移到「策略引用」新模型后规则不再从属于策略,播种分两步:先补全局库,
// 再补默认策略的引用。均按 Name 幂等,不覆盖用户已改动的规则内容或已设置的启停。
func seedDefaultPolicyAndRules() {
	library, lerr := rules.Load(externalRulesDir())
	if lerr != nil {
		// 部分文件解析失败不阻断:library 仍含所有合法规则,记录问题后继续。
		log.Warnf("load rule library: %v", lerr)
	}
	if len(library) == 0 {
		log.Warn("rule library empty; skip seeding default rules")
		return
	}

	// ---- 步骤A:把库规则播种为「全局规则库」(不归属任何策略) ----
	// 按 Name 幂等:已存在仅回填空 description;缺失则插入。记录 name -> rule_id 供步骤B 引用。
	existing, err := (&db.WafRule{}).GetAll()
	if err != nil {
		log.Warnf("seed rules: list library %v", err)
		return
	}
	byName := map[string]db.WafRule{}
	for _, r := range existing {
		byName[r.Name] = r
	}
	ruleIDByName := map[string]uint{}
	for _, pr := range library {
		if old, ok := byName[pr.Name]; ok {
			if old.Description == "" && pr.Description != "" {
				old.Description = pr.Description
				if err := old.Update(); err != nil {
					log.Warnf("backfill rule %q description: %v", pr.Name, err)
				}
			}
			ruleIDByName[pr.Name] = old.ID
			continue
		}
		stage := pr.Phase
		if stage == "" {
			stage = "request"
		}
		level := pr.Level
		if level == "" {
			level = "medium"
		}
		r := db.WafRule{
			Name:        pr.Name,
			Kind:        rules.ValidKind(pr.Kind),
			Stage:       stage,
			ThreatLevel: level,
			Category:    pr.Category,
			Description: pr.Description,
			Content:     pr.Content,
			Enabled:     pr.Enabled, // 库默认 false,避免刚启动就对新流量误伤。
		}
		if err := r.Insert(); err != nil {
			log.Warnf("seed rule %q: %v", pr.Name, err)
			continue
		}
		ruleIDByName[pr.Name] = r.ID
	}

	// ---- 步骤B:确保「默认策略」存在(沿用回落/新建),并引用全部库规则 ----
	policies, err := (&db.WafPolicy{}).GetAll()
	if err != nil {
		log.Warnf("seed policy: list %v", err)
		return
	}
	var target db.WafPolicy
	found := false
	// 1) 优先命中「默认策略」。
	for _, p := range policies {
		if p.Name == "默认策略" {
			target = p
			found = true
			break
		}
	}
	// 2) 找不到但已有其它策略(线上早期部署常见,如「基础防护」):
	//    回落到 ID 最小的既有策略,让规则库引用能补种进去,避免升级后规则页空。
	if !found && len(policies) > 0 {
		min := policies[0]
		for _, p := range policies[1:] {
			if p.ID < min.ID {
				min = p
			}
		}
		target = min
		found = true
		log.Infof("seed rules: '默认策略' 不存在,回落到 policy_id=%d (%s)", target.ID, target.Name)
	}
	// 3) 完全没有策略,新建「默认策略」。
	if !found {
		target = db.WafPolicy{
			Name:        "默认策略",
			Enabled:     true,
			CCWindow:    60,
			CCThreshold: 360,
			CCBlockTime: 300,
			Remark: fmt.Sprintf(
				"首启动自动创建,内置 %d 条参考规则(外置于 pkg/rules/library,默认全部关闭,按需启用)。",
				len(library),
			),
		}
		if err := target.Insert(); err != nil {
			log.Warnf("seed default policy: %v", err)
			return
		}
	}

	// 仅为「默认策略」尚未引用的库规则建立引用,不覆盖用户已设置的启停。
	linked := map[uint]bool{}
	if links, lerr := (&db.WafPolicyRule{}).GetByPolicy(target.ID); lerr == nil {
		for _, l := range links {
			linked[l.RuleId] = true
		}
	}
	link := db.WafPolicyRule{}
	for _, pr := range library {
		rid := ruleIDByName[pr.Name]
		if rid == 0 || linked[rid] {
			continue
		}
		if err := link.UpsertLink(target.ID, rid, pr.Enabled); err != nil {
			log.Warnf("seed policy rule link %q: %v", pr.Name, err)
		}
	}
}
