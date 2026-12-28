// om-crs-importer 是把 OWASP CRS(Apache-2.0)SecRule 文件转换成本项目
// pkg/rules 兼容 JSON 的独立 CLI,不属于服务运行时,单独一个 module 路径避免
// 污染主二进制。典型用法:
//
//	# 1) 拉一份 CRS(比如 3.3 或 4.x)到本地
//	git clone --depth 1 https://github.com/coreruleset/coreruleset /tmp/crs
//	# 2) 只挑请求阶段能落地的规则,产出到挂载卷
//	go run ./cmd/om-crs-importer -src /tmp/crs/rules -out ./rules-data/crs
//	# 3) OM 容器加环境:  -e OM_RULES_DIR=/opt/om/rules
//	#    compose 把 ./rules-data 挂载到 /opt/om/rules,重启服务即生效。
//
// 具体过滤与转换语义见 pkg/rules/crs/convert.go 顶部注释。
package main

import (
	"flag"
	"fmt"
	"os"

	"om/pkg/rules/crs"
)

func main() {
	var (
		src     = flag.String("src", "", "CRS 规则目录(递归读取 *.conf),必填")
		out     = flag.String("out", "", "转换后 JSON 输出目录,必填")
		dryRun  = flag.Bool("dry-run", false, "只打印数量,不落盘")
		verbose = flag.Bool("v", false, "打印每条规则的名字与分类")
	)
	flag.Parse()

	if *src == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "usage: om-crs-importer -src <crs-rules-dir> -out <output-dir> [-dry-run] [-v]")
		os.Exit(2)
	}

	rules, skipped, err := crs.Convert(*src)
	if err != nil {
		fmt.Fprintf(os.Stderr, "convert failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("converted=%d skipped=%d\n", len(rules), skipped)
	if *verbose {
		for _, r := range rules {
			fmt.Printf("  [%s/%s] %s\n", r.Category, r.Level, r.Name)
		}
	}
	if *dryRun {
		return
	}
	if err := crs.Write(rules, *out); err != nil {
		fmt.Fprintf(os.Stderr, "write failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("wrote %d JSON files under %s\n", len(rules), *out)
}
