package ngx

import (
	"errors"
	"om/pkg/db"
	"om/pkg/util"
	"os"
	"strconv"

	"github.com/tidwall/gjson"
)

func SaveSite(site *db.Site) error {
	// 静态站点先把目录建出来,避免用户对着一个不存在的路径猜挂载位置;
	// 目录建失败不影响 conf 渲染(nginx 对缺失的 root 只返回 404),故忽略错误。
	EnsureStaticDirs(site)

	t, err := NewTemplate("srv.tpl", srv_tpl)
	if err != nil {
		return err
	}

	conf, err := t.Parse(site)
	if err != nil {
		return err
	}

	return os.WriteFile(util.NginxDir+"conf/sites/"+strconv.FormatUint(uint64(site.ID), 10)+".conf", conf, 0644)
}

// EnsureStaticDirs 为站点内的静态 location 创建对应目录,
// 使“把文件丢进宿主机 om_sites/<目录> 即生效”开箱可用。
func EnsureStaticDirs(site *db.Site) {
	for _, location := range gjson.Parse(site.Locations).Array() {
		if location.Get("type").String() != locationTypeStatic {
			continue
		}
		os.MkdirAll(buildStaticRoot(site, location), 0755)
	}
}

func SaveUpstream(ups *db.Upstream) error {
	t, err := NewTemplate("ups.tpl", ups_tpl)
	if err != nil {
		return err
	}

	conf, err := t.Parse(ups)
	if err != nil {
		return err
	}

	return os.WriteFile(util.NginxDir+"conf/upstreams/"+strconv.FormatUint(uint64(ups.ID), 10)+".conf", conf, 0644)
}

func ReloadOpenresty() error {
	cmd := NewNginxCommand()
	out, err := cmd.Test()
	if err != nil {
		if out != nil {
			return errors.New(string(out))
		}
		return err
	}
	cmd.Reload()

	return nil
}
