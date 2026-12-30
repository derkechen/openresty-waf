package web

import "testing"

// TestIpRegion 锁住需求 1「IP 归属地」显示规则的唯一真源:
//   - 国外只显示国家名;
//   - 国内显示"省 市",直辖市省市同名只取一个,省市皆空退化"中国";
//   - iso 为空(未加载 GeoIP / 内网)退化到 country,再空为"未知"。
func TestIpRegion(t *testing.T) {
	cases := []struct {
		name                         string
		iso, country, province, city string
		want                         string
	}{
		{"overseas-country", "US", "美国", "", "", "美国"},
		{"overseas-ignores-province", "JP", "日本", "东京", "东京都", "日本"},
		{"cn-province-city", "CN", "中国", "广东省", "深圳市", "广东省 深圳市"},
		{"cn-municipality-dedup", "CN", "中国", "北京市", "北京市", "北京市"},
		{"cn-province-only", "CN", "中国", "浙江省", "", "浙江省"},
		{"cn-city-only", "CN", "中国", "", "苏州市", "苏州市"},
		{"cn-empty-fallback-china", "CN", "中国", "", "", "中国"},
		{"cn-empty-country-still-china", "CN", "", "", "", "中国"},
		{"empty-iso-with-country", "", "德国", "", "", "德国"},
		{"empty-all", "", "", "", "", "未知"},
		{"cn-trims-space", "CN", "中国", " 广东省 ", " 深圳市 ", "广东省 深圳市"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ipRegion(c.iso, c.country, c.province, c.city); got != c.want {
				t.Fatalf("ipRegion(%q,%q,%q,%q)=%q want %q", c.iso, c.country, c.province, c.city, got, c.want)
			}
		})
	}
}

// TestLabelToISO 验证需求 3:趋势桶由内部 label 转成 RFC3339 UTC,前端才能按浏览器时区渲染。
func TestLabelToISO(t *testing.T) {
	if got := labelToISO("2026-01-01 09:00"); got != "2026-01-01T09:00:00Z" {
		t.Fatalf("labelToISO minute=%q want 2026-01-01T09:00:00Z", got)
	}
	// 非法输入原样返回,不 panic(调用方已保证格式,这里只是防御性契约)。
	if got := labelToISO("not-a-time"); got != "not-a-time" {
		t.Fatalf("labelToISO passthrough=%q want not-a-time", got)
	}
}
