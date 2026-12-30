package web

import "strings"

// ipRegion 是「IP 归属地」显示文案的唯一真源(需求 1):
//   - 国内(iso=="CN"):优先"省 市",直辖市等省市同名只取一个,省市都空退化"中国";
//   - iso 为空:退回 country 名,再空则"未知"(GeoIP 未加载/内网等);
//   - 其它国家:只显示国家名(overseas 只到国家级,符合"国外只显示国家名称")。
//
// 入参来自 WafEvent 的 iso/country/province/city 四列;历史行省市为空时自动退化到国家级。
func ipRegion(iso, country, province, city string) string {
	province, city = trimRegion(province), trimRegion(city)
	if iso == "CN" {
		switch {
		case province != "" && city != "" && province != city:
			return province + " " + city
		case province != "":
			return province
		case city != "":
			return city
		default:
			// iso 已是 CN,即使国家名缺失也应显示"中国"而非"未知"。
			if country != "" {
				return country
			}
			return "中国"
		}
	}
	if iso == "" {
		if country != "" {
			return country
		}
		return "未知"
	}
	return orDefaultCN(country)
}

// orDefaultCN 国家名为空时的兜底:iso=="CN" 归"中国",其余归"未知"。
func orDefaultCN(country string) string {
	if country != "" {
		return country
	}
	return "未知"
}

// trimRegion 去掉省市名两端空白,避免渲染出多余空格(部分 GeoIP 库名字带尾空格)。
// 省市名多为 UTF-8 多字节中文,必须按码点裁剪 —— 用 strings.TrimSpace 而非逐字节处理,
// 否则会把多字节字符拆成拉丁字母乱码(本函数的历史 bug)。
func trimRegion(s string) string {
	return strings.TrimSpace(s)
}
