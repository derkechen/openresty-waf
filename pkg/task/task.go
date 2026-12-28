package task

import (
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
	n, err := waf.PruneEvents(90 * 24 * time.Hour)
	if err != nil {
		log.Errorf("prune waf events: %s", err.Error())
		return
	}
	if n > 0 {
		log.Infof("prune waf events: %d rows", n)
	}
}
