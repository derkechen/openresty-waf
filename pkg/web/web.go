package web

import (
	"io/fs"
	"net/http"
	"om/frontend"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	echojwt "github.com/labstack/echo-jwt/v4"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	log "github.com/sirupsen/logrus"
)

func staticHandler() http.Handler {
	fsys, err := fs.Sub(frontend.EmbededFiles, "dist")
	if err != nil {
		panic(err)
	}
	return http.FileServer(http.FS(fsys))
}

type jwtCustomClaims struct {
	Uid      uint   `json:"uid"`
	Username string `json:"username"`
	Role     int    `json:"role"`
	jwt.RegisteredClaims
}

func New(jwtKey string) *echo.Echo {
	e := echo.New()

	e.HideBanner = true
	e.Use(middleware.Recover())
	e.Use(middleware.BodyLimit("2M"))
	e.Use(middleware.SecureWithConfig(middleware.SecureConfig{
		XSSProtection:      "1; mode=block",
		ContentTypeNosniff: "nosniff",
		XFrameOptions:      "SAMEORIGIN",
		HSTSMaxAge:         3600,
	}))
	e.Use(middleware.GzipWithConfig(middleware.GzipConfig{
		Skipper: func(c echo.Context) bool {
			return strings.HasPrefix(c.Request().Header.Get("Accept"), "image/")
		},
		MinLength: 1024,
	}))
	e.Use(middleware.RequestLoggerWithConfig(middleware.RequestLoggerConfig{
		LogURI:       true,
		LogStatus:    true,
		LogHost:      true,
		LogRemoteIP:  true,
		LogMethod:    true,
		LogUserAgent: true,
		LogLatency:   true,
		LogError:     true,
		HandleError:  true,
		LogValuesFunc: func(c echo.Context, v middleware.RequestLoggerValues) error {
			if v.Error == nil {
				log.WithFields(log.Fields{
					"remote_ip":  v.RemoteIP,
					"host":       v.Host,
					"method":     v.Method,
					"uri":        v.URI,
					"user_agent": v.UserAgent,
					"status":     v.Status,
					"latency":    v.Latency,
				}).Info("req")
			} else {
				log.WithFields(log.Fields{
					"remote_ip":  v.RemoteIP,
					"host":       v.Host,
					"method":     v.Method,
					"uri":        v.URI,
					"user_agent": v.UserAgent,
					"status":     v.Status,
					"latency":    v.Latency,
				}).Error(v.Error.Error())
			}
			return nil
		},
	}))

	e.GET("/*", echo.WrapHandler(staticHandler()))

	e.POST("/api/v1/login", login(jwtKey))

	ag := e.Group("/api/v1/admin")

	ag.Use(echojwt.WithConfig(echojwt.Config{
		NewClaimsFunc: func(c echo.Context) jwt.Claims {
			return new(jwtCustomClaims)
		},
		SigningKey: []byte(jwtKey),
	}))

	ag.GET("/stats", getStats)
	ag.GET("/rts", getRts)

	ag.GET("/users", getUsers)
	ag.POST("/users", addUser)
	ag.PUT("/users", setUser)
	ag.DELETE("/users", delUsers)

	ag.GET("/sites", getSites)
	ag.POST("/sites", addSite)
	ag.PUT("/sites", setSite)
	ag.DELETE("/sites", delSites)

	ag.GET("/certs", getCerts)
	ag.POST("/certs", addCert)
	ag.PUT("/certs", setCert)
	ag.DELETE("/certs", delCerts)

	ag.GET("/upstreams", getUpstreams)
	ag.POST("/upstreams", addUpstream)
	ag.PUT("/upstreams", setUpstream)
	ag.DELETE("/upstreams", delUpstreams)

	ag.GET("/om_config", getOmConfig)
	ag.PUT("/om_config", setOmConfig)
	ag.GET("/version", getVersion)
	ag.GET("/update", update)

	// 日志:访问日志只读查看 + 保留窗口配置。
	ag.GET("/logs/access", listAccessLogs)
	ag.GET("/log_config", getLogConfig)
	ag.PUT("/log_config", setLogConfig)

	// uuWAF 融合:节点/策略/规则/绑定/下发/状态
	ag.GET("/waf/nodes", getWafNodes)
	ag.POST("/waf/nodes", addWafNode)
	ag.PUT("/waf/nodes", setWafNode)
	ag.DELETE("/waf/nodes", delWafNodes)

	ag.GET("/waf/policies", getWafPolicies)
	ag.POST("/waf/policies", addWafPolicy)
	ag.PUT("/waf/policies", setWafPolicy)
	ag.DELETE("/waf/policies", delWafPolicies)

	ag.GET("/waf/rules", getWafRules)
	ag.POST("/waf/rules", addWafRule)
	ag.PUT("/waf/rules", setWafRule)
	ag.DELETE("/waf/rules", delWafRules)

	ag.GET("/waf/policy-rules", getPolicyRules)
	ag.POST("/waf/policy-rules", addPolicyRules)
	ag.PUT("/waf/policy-rules", setPolicyRule)
	ag.DELETE("/waf/policy-rules", delPolicyRule)

	ag.GET("/waf/bindings", getWafBindings)
	ag.POST("/waf/bindings", addWafBinding)
	ag.PUT("/waf/bindings", setWafBinding)
	ag.DELETE("/waf/bindings", delWafBindings)

	ag.POST("/waf/sync", syncWaf)
	ag.GET("/waf/status", getWafStatus)

	// 需求 2:拦截事件独立页(只读分页查询 + 筛选候选值)。
	ag.GET("/waf/events", listWafEvents)
	ag.GET("/waf/events/filters", wafEventFilters)

	// 需求 4:IP 黑白名单(组/条目/系统封禁)。写操作只异步落 ip_list.json,不 reload。
	ag.GET("/waf/ip-groups", getIpGroups)
	ag.POST("/waf/ip-groups", addIpGroup)
	ag.PUT("/waf/ip-groups", setIpGroup)
	ag.DELETE("/waf/ip-groups", delIpGroups)

	ag.GET("/waf/ip-items", getIpItems)
	ag.POST("/waf/ip-items", addIpItem)
	ag.PUT("/waf/ip-items", setIpItem)
	ag.DELETE("/waf/ip-items", delIpItems)

	ag.GET("/waf/ip-bans", getIpBans)
	ag.POST("/waf/ip-bans/unban", unbanIp)

	// 人机验证(Anubis):全局配置与进程运维。这些路由走 triggerWafSync(重渲染 + 按指纹重启)。
	ag.GET("/anubis/config", getAnubisConfig)
	ag.PUT("/anubis/config", setAnubisConfig)
	ag.GET("/anubis/status", getAnubisStatus)
	ag.POST("/anubis/restart", restartAnubis)
	ag.POST("/anubis/key/reset", resetAnubisKey)

	// 挑战页定制:这些路由**只调 SyncPages(),不 triggerWafSync()** ——
	// 不走指纹、不 reload nginx、不重启 Anubis,这正是“实时生效”的架构前提。
	ag.GET("/anubis/pages", listChallengePages)
	ag.GET("/anubis/page", getChallengePage)
	ag.PUT("/anubis/page", setChallengePage)
	ag.DELETE("/anubis/page", delChallengePage)
	ag.POST("/anubis/page/preview", previewChallengePage)
	ag.GET("/anubis/page/native", getNativeChallengePage)

	// 安全态势页只读接口(仅管理员 JWT 可达)。
	ag.GET("/dashboard/summary", dashboardSummary)
	ag.GET("/dashboard/timeseries", dashboardTimeseries)
	ag.GET("/dashboard/top", dashboardTop)
	ag.GET("/dashboard/live", dashboardLive)

	return e
}
