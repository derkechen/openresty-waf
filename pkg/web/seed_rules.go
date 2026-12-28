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
	for _, p := range policies {
		if p.Name == "默认策略" {
			target = p
			found = true
			break
		}
	}
	if !found {
		if len(policies) > 0 {
			// 已存在其它策略但用户没建 "默认策略",尊重用户选择不再新建。
			return
		}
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
	seen := map[string]bool{}
	for _, r := range existing {
		seen[r.Name] = true
	}
	for _, pr := range library {
		if seen[pr.Name] {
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
			Stage:       stage,
			ThreatLevel: level,
			Category:    pr.Category,
			Content:     pr.Content,
			Enabled:     pr.Enabled, // 库默认 false,避免刚启动就对新流量误伤。
		}
		if err := r.Insert(); err != nil {
			log.Warnf("seed rule %q: %v", pr.Name, err)
		}
	}
}
