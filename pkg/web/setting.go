package web

import (
	"net/http"
	"os"

	"om/pkg"
	"om/pkg/ngx"
	"om/pkg/util"

	"github.com/labstack/echo/v4"
)

type OMConfig struct {
	Resolver  string `json:"resolver"`
	RealIp    string `json:"real_ip"`
	Ssl       string `json:"ssl"`
	Gzip      string `json:"gzip"`
	Cache     string `json:"cache"`
	Hsts      string `json:"hsts"`
	ForceSsl  string `json:"force_ssl"`
	Proxy     string `json:"proxy"`
	ProxyIp   string `json:"proxy_ip"`
	Websocket string `json:"websocket"`
	ErrorPage string `json:"error_page"`
	Log       string `json:"log"`
}

func getOmConfig(c echo.Context) error {
	if !isAdmin(c) {
		return c.JSON(http.StatusOK, echo.Map{
			"error": "Not allowed",
		})
	}

	omc, err := readConfig()
	if err != nil {
		return c.JSON(http.StatusOK, echo.Map{
			"error": err.Error(),
		})
	}

	return c.JSON(http.StatusOK, omc)
}

func setOmConfig(c echo.Context) error {
	if !isAdmin(c) {
		return c.JSON(http.StatusOK, echo.Map{
			"error": "Not allowed",
		})
	}

	var omc OMConfig

	err := c.Bind(&omc)
	if err != nil {
		return c.JSON(http.StatusOK, echo.Map{
			"error": err.Error(),
		})
	}

	oldOmc, err := readConfig()
	if err != nil {
		return c.JSON(http.StatusOK, echo.Map{
			"error": err.Error(),
		})
	}

	err = saveConfig(&omc)
	if err != nil {
		return c.JSON(http.StatusOK, echo.Map{
			"error": err.Error(),
		})
	}

	err = ngx.ReloadOpenresty()
	if err != nil {
		saveConfig(oldOmc)
		return c.JSON(http.StatusOK, echo.Map{
			"error": err.Error(),
		})
	}

	return c.JSON(http.StatusOK, omc)
}

func readConfig() (*OMConfig, error) {
	omc := OMConfig{}

	data, err := os.ReadFile(util.NginxDir + "conf/resolver.conf")
	if err != nil {
		return nil, err
	}
	omc.Resolver = string(data)

	data, err = os.ReadFile(util.NginxDir + "conf/real_ip.conf")
	if err != nil {
		return nil, err
	}
	omc.RealIp = string(data)

	data, err = os.ReadFile(util.NginxDir + "conf/ssl.conf")
	if err != nil {
		return nil, err
	}
	omc.Ssl = string(data)

	data, err = os.ReadFile(util.NginxDir + "conf/gzip.conf")
	if err != nil {
		return nil, err
	}
	omc.Gzip = string(data)

	data, err = os.ReadFile(util.NginxDir + "conf/cache.conf")
	if err != nil {
		return nil, err
	}
	omc.Cache = string(data)

	data, err = os.ReadFile(util.NginxDir + "conf/hsts.conf")
	if err != nil {
		return nil, err
	}
	omc.Hsts = string(data)

	data, err = os.ReadFile(util.NginxDir + "conf/force_ssl.conf")
	if err != nil {
		return nil, err
	}
	omc.ForceSsl = string(data)

	data, err = os.ReadFile(util.NginxDir + "conf/proxy.conf")
	if err != nil {
		return nil, err
	}
	omc.Proxy = string(data)

	data, err = os.ReadFile(util.NginxDir + "conf/proxy_ip.conf")
	if err != nil {
		return nil, err
	}
	omc.ProxyIp = string(data)

	data, err = os.ReadFile(util.NginxDir + "conf/websocket.conf")
	if err != nil {
		return nil, err
	}
	omc.Websocket = string(data)

	data, err = os.ReadFile(util.NginxDir + "conf/error_page.conf")
	if err != nil {
		return nil, err
	}
	omc.ErrorPage = string(data)

	data, err = os.ReadFile(util.NginxDir + "conf/log.conf")
	if err != nil {
		return nil, err
	}
	omc.Log = string(data)

	return &omc, nil
}

func saveConfig(omc *OMConfig) error {

	if err := os.WriteFile(util.NginxDir+"conf/resolver.conf", []byte(omc.Resolver), 0644); err != nil {
		return err
	}

	if err := os.WriteFile(util.NginxDir+"conf/real_ip.conf", []byte(omc.RealIp), 0644); err != nil {
		return err
	}

	if err := os.WriteFile(util.NginxDir+"conf/ssl.conf", []byte(omc.Ssl), 0644); err != nil {
		return err
	}

	if err := os.WriteFile(util.NginxDir+"conf/gzip.conf", []byte(omc.Gzip), 0644); err != nil {
		return err
	}

	if err := os.WriteFile(util.NginxDir+"conf/cache.conf", []byte(omc.Cache), 0644); err != nil {
		return err
	}

	if err := os.WriteFile(util.NginxDir+"conf/hsts.conf", []byte(omc.Hsts), 0644); err != nil {
		return err
	}

	if err := os.WriteFile(util.NginxDir+"conf/force_ssl.conf", []byte(omc.ForceSsl), 0644); err != nil {
		return err
	}

	if err := os.WriteFile(util.NginxDir+"conf/proxy.conf", []byte(omc.Proxy), 0644); err != nil {
		return err
	}

	if err := os.WriteFile(util.NginxDir+"conf/proxy_ip.conf", []byte(omc.ProxyIp), 0644); err != nil {
		return err
	}

	if err := os.WriteFile(util.NginxDir+"conf/websocket.conf", []byte(omc.Websocket), 0644); err != nil {
		return err
	}

	if err := os.WriteFile(util.NginxDir+"conf/error_page.conf", []byte(omc.ErrorPage), 0644); err != nil {
		return err
	}

	if err := os.WriteFile(util.NginxDir+"conf/log.conf", []byte(omc.Log), 0644); err != nil {
		return err
	}

	return nil
}

func getVersion(c echo.Context) error {
	// 本 fork 通过 GitHub Actions 构建镜像部署,不做上游联网版本检查。
	return c.JSON(http.StatusOK, echo.Map{
		"version":        pkg.Version,
		"latest_version": pkg.Version,
		"note":           "本 fork 通过 GitHub Actions 构建镜像部署,升级请拉取新镜像并重建容器。",
	})
}

func update(c echo.Context) error {
	if !isAdmin(c) {
		return c.JSON(http.StatusOK, echo.Map{
			"error": "Not allowed",
		})
	}
	// 本 fork 通过 GitHub Actions 构建镜像并发布到 GHCR 部署,
	// 不提供在线自更新(避免拉取上游二进制)。升级方式:拉取新镜像并重建容器。
	return c.JSON(http.StatusOK, echo.Map{
		"error": "本 fork 通过镜像部署,升级请拉取 ghcr.io/derkechen/openresty-waf 新镜像后执行 docker compose up -d 重建容器。",
	})
}
