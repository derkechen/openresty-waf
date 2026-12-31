package db

import (
	"errors"

	"gorm.io/gorm"
)

// LogConfig 是日志相关的进程级设置,约定 SQLite 里只有一行(ID=1)。
//
// 两项保留时长分别对应两条独立的清理链路:
//   - EventRetentionDays:态势/拦截事件(waf_logs / WafEvent 表)的保留窗口,
//     由 pkg/task 每天凌晨的剪枝任务读取,替代此前硬编码的 90 天;
//   - AccessLogRetentionDays:nginx 访问日志(logs/access.log)的保留天数,
//     通过改写 logrotate 配置里的 `rotate N`(daily + rotate N ≈ N 天)生效,
//     由每天午夜的 logrotate 任务收敛,旧归档会被自动删除。
type LogConfig struct {
	Model
	EventRetentionDays     int `json:"event_retention_days"`
	AccessLogRetentionDays int `json:"access_log_retention_days"`
}

// 默认保留窗口:事件 90 天、访问日志 30 天(与 logrotate.d/nginx 原 rotate 30 对齐)。
const (
	defaultEventRetentionDays     = 90
	defaultAccessLogRetentionDays = 30
)

// Get 读取单行配置;不存在则按默认值创建(幂等)。
func (t *LogConfig) Get() error {
	err := Db.First(t, "id = ?", 1).Error
	if err == nil {
		t.applyDefaults()
		return nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	nt := LogConfig{
		EventRetentionDays:     defaultEventRetentionDays,
		AccessLogRetentionDays: defaultAccessLogRetentionDays,
	}
	nt.ID = 1
	if cerr := Db.Create(&nt).Error; cerr != nil {
		return cerr
	}
	*t = nt
	return nil
}

// Save 覆盖写入单行配置(强制 ID=1,避免误插多行)。
func (t *LogConfig) Save() error {
	t.ID = 1
	t.applyDefaults()
	var old LogConfig
	err := Db.First(&old, "id = ?", 1).Error
	if err == nil {
		t.CreatedAt = old.CreatedAt
		return Db.Save(t).Error
	}
	return Db.Create(t).Error
}

// applyDefaults 只在非正值上补默认,不覆盖用户显式写入的正数。
func (t *LogConfig) applyDefaults() {
	if t.EventRetentionDays <= 0 {
		t.EventRetentionDays = defaultEventRetentionDays
	}
	if t.AccessLogRetentionDays <= 0 {
		t.AccessLogRetentionDays = defaultAccessLogRetentionDays
	}
}
