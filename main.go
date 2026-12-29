package main

import (
	"context"
	"flag"
	"net/http"
	"om/pkg/anubis"
	"om/pkg/config"
	"om/pkg/db"
	"om/pkg/ngx"
	"om/pkg/task"
	"om/pkg/util"
	"om/pkg/waf"
	"om/pkg/web"
	"time"

	"github.com/labstack/echo/v4"
	log "github.com/sirupsen/logrus"
)

var e *echo.Echo

func main() {
	action := ""
	flag.StringVar(&action, "s", "run", "service control, such as \"start\", \"stop\", \"restart\", \"install\", \"uninstall\".")
	flag.Parse()

	serviceHandler(action)
}

func OMRun() {
	err := config.LoadOrCreate()
	if err != nil {
		log.Errorf("failed to load or create config: %v", err)
		return
	}

	err = util.InitLog(config.Cfg.LogLevel, util.DataDir+"oms.log")
	if err != nil {
		log.Errorf("failed to init log: %v", err)
		return
	}

	err = db.InitDB(config.Cfg.SqlDriver, config.Cfg.DSN)
	if err != nil {
		log.Errorf("failed to init db: %v", err)
		return
	}

	// 本地引擎模式:节点未配 ReloadCmd 时,同步器直接重载 OM 自身 OpenResty。
	waf.SetReload(ngx.ReloadOpenresty)
	// 人机验证引擎:策略文件落盘后由同步器收敛进程期望态(内部按指纹幂等)。
	// Anubis 无 fsnotify 也无 SIGHUP,策略变更必须重启 —— 这一步不能省。
	waf.SetAnubis(anubis.Ensure)

	ngxCmd := ngx.NewNginxCommand()
	ngxCmd.Stop()
	out, err := ngxCmd.Start()
	if err != nil {
		if out != nil {
			println("failed to start OpenResty: " + string(out))
			log.Errorf("failed to start OpenResty: %s", string(out))
			return
		}
		println("failed to start OpenResty: " + err.Error())
		log.Errorf("failed to start OpenResty: %s", err.Error())
		return
	}

	err = task.InitTask()
	if err != nil {
		log.Errorf("failed to init task: %v", err)
		return
	}

	// 以 SQLite 为唯一真源重建站点/上游/证书 conf 与 WAF 规则,
	// 保证单镜像容器升级(可写层丢失)后配置仍然生效。
	if err := web.RebuildAll(); err != nil {
		log.Warnf("failed to rebuild confs: %v", err)
	}

	e = web.New(config.Cfg.JwtKey)
	if err = e.Start(config.Cfg.Listen); err != nil && err != http.ErrServerClosed {
		println("failed to listen: " + err.Error())
		log.Errorf("failed to listen: %v", err)
	}
}

func OMStop() {
	if e != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
		defer cancel()
		if err := e.Shutdown(ctx); err != nil {
			log.Errorf("failed to shutdown: %v", err)
		}
	}

	task.Stop()

	// 先收 Anubis 再停 OpenResty:反序会留下孤儿进程,或在 nginx 已停时仍往
	// 一个没人访问的端口上重启引擎。
	anubis.Stop()

	if err := db.Close(); err != nil {
		log.Errorf("failed to close db: %v", err)
	}

	ngxCmd := ngx.NewNginxCommand()
	out, err := ngxCmd.Stop()
	if err != nil {
		if out != nil {
			log.Errorf("failed to stop openresty: %s", string(out))
			return
		}
		log.Errorf("failed to stop openresty: %s", err.Error())
	}
}
