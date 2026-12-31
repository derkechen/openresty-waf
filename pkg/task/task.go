package task

import (
	"om/pkg/anubis"
	"om/pkg/cron"
	"om/pkg/db"
	"om/pkg/util"
	"om/pkg/waf"
	"om/pkg/web"
	"os/exec"
	"time"

	log "github.com/sirupsen/logrus"
)

var Task *cron.Cron

func InitTask() error {
	c := cron.New()
	c.SetTimezone(time.Local)
	err := c.Add("certs", "0 1 * * *", checkCerts)
	if err != nil {
		return err
	}

	err = c.Add("logrotate", "0 0 * * *", logrotate)
	if err != nil {
		return err
	}

	// 引擎侧拦截事件 tail 入库:频率高、耗时短,每分钟一次即可。
	err = c.Add("waf_events", "* * * * *", ingestWafEvents)
	if err != nil {
		return err
	}

	// 保留窗口清理:每天凌晨 3 点一次性剪枝 90 天前的旧事件。
	err = c.Add("waf_events_prune", "0 3 * * *", pruneWafEvents)
	if err != nil {
		return err
	}

	// 人机验证兜底:进程被外部 kill / 秒退退避后的重试,以及磁盘挑战页被误删后的还原。
	// 两者都是幂等的:期望态未变时零重启,内容一致时零 IO,因此每分钟跑一次代价可忽略。
	err = c.Add("anubis_ensure", "* * * * *", maintainAnubis)
	if err != nil {
		return err
	}

	// IP 黑白名单兜底重写(需求 4):ip_list.json 不在 reload 指纹管线内,
	// 靠每分钟幂等重写收敛容器重建/换机后的丢失(内容未变时零 IO)。
	err = c.Add("ip_list", "* * * * *", syncIpListTask)
	if err != nil {
		return err
	}

	c.Start()
	Task = c
	return nil
}

func Stop() {
	if Task != nil {
		Task.Stop()
	}
}

func checkCerts() {
	var cert db.Cert

	certs, err := cert.GetAll()
	if err != nil {
		log.Errorf("failed to get certs: %s", err.Error())
		return
	}

	for _, cert := range certs {
		if cert.Type == 0 && cert.Expires.Sub(time.Now().AddDate(0, 1, 0)) < 0 {
			err = web.ApplyCert(&cert)
			if err != nil {
				log.Errorf("failed to apply cert %d: %s", cert.ID, err.Error())
			}
		}
	}
}

func logrotate() {
	out, err := exec.Command("/usr/bin/logrotate", "-f", util.NginxDir+"logrotate.d/nginx").CombinedOutput()
	if err != nil {
		if out != nil {
			log.Errorf("failed to logrotate nginx: %s", string(out))
			return
		}
		log.Errorf("failed to logrotate nginx: %s", err.Error())
	}
}

// ingestWafEvents 是 cron 入口:包装 pkg/waf.IngestEvents,吞掉常见信息日志,
// 仅在真的有事件入库或出错时记 log,避免任务日志噪声。
func ingestWafEvents() {
	n, err := waf.IngestEvents()
	if err != nil {
		log.Errorf("ingest waf events: %s", err.Error())
		return
	}
	if n > 0 {
		log.Infof("ingest waf events: %d", n)
	}
}

func pruneWafEvents() {
	// 保留窗口取自「日志设置」单行配置(默认 90 天);读失败退回 90 天保底。
	lc := db.LogConfig{}
	retention := 90 * 24 * time.Hour
	if err := lc.Get(); err != nil {
		log.Warnf("read log config for prune, fallback 90d: %s", err.Error())
	} else {
		retention = time.Duration(lc.EventRetentionDays) * 24 * time.Hour
	}
	n, err := waf.PruneEvents(retention)
	if err != nil {
		log.Errorf("prune waf events: %s", err.Error())
		return
	}
	if n > 0 {
		log.Infof("prune waf events: %d rows", n)
	}
}

// maintainAnubis 每分钟做一次人机验证兜底维护。两步无依赖顺序,但缺一不可:
// Anubis 既无 fsnotify 也不处理 SIGHUP,策略变更只能靠重启;而策略文件本身也可能
// 因上一次同步失败而与进程期望态不一致,Ensure 会在下一轮把它拉回来。
func maintainAnubis() {
	if err := waf.SyncPages(); err != nil {
		// 覆盖“用户手动删了 /opt/om/data/human/pages”的场景:内容一致时零 IO。
		log.Errorf("sync challenge pages: %s", err.Error())
	}
	if err := anubis.Ensure(); err != nil {
		// Ensure 失败包括“退避中”,属预期内的自愈节奏,记 Warn 不刷 Error。
		log.Warnf("anubis ensure: %s", err.Error())
	}
}

// syncIpListTask 每分钟幂等重写 ip_list.json,收敛下发文件意外丢失(容器重建/换机)。
func syncIpListTask() {
	if err := waf.SyncIpList(); err != nil {
		log.Errorf("sync ip list: %s", err.Error())
	}
}
