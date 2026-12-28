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

// seedDefaultPolicyAndRules 首启动时确保存在一条 "默认策略",并把规则库(pkg/rules)
// 里的全部规则播种到该策略下(默认关闭,让用户按站点自行开关)。
//
// 规则不再硬编码在 Go 源码中,而是外置于 pkg/rules/library/*.json(go:embed 内嵌)
// 并可选叠加 OM_RULES_DIR 指向的外部目录。播种按 Name 幂等:
//   - DB 已存在同名规则 -> 跳过,不覆盖用户改动;
//   - 规则库新增了文件 -> 下次启动自动补种缺失名字;
//   - 外部目录存在同名 -> 覆盖内嵌(Load 已处理),用户拿到的是最终生效版本。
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
	//    回落到 ID 最小的既有策略,让规则库能补种进去;旧版这里直接 return,
	//    导致容器升级后规则页空、态势页无数据。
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

	existing, err := (&db.WafRule{}).GetByPolicy(target.ID)
	if err != nil {
		log.Warnf("seed rules: list %v", err)
		return
	}
	byName := map[string]db.WafRule{}
	for _, r := range existing {
		byName[r.Name] = r
	}
	for _, pr := range library {
		if old, ok := byName[pr.Name]; ok {
			// 早期播种漏存了 description(该列是后加的),这里按需回填,
			// 只补空字段,不覆盖用户已改过的说明。
			if old.Description == "" && pr.Description != "" {
				old.Description = pr.Description
				if err := old.Update(); err != nil {
					log.Warnf("backfill rule %q description: %v", pr.Name, err)
				}
			}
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
			PolicyId:    target.ID,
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
		}
	}
}
