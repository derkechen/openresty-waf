package db

import (
	"time"

	"gorm.io/gorm"
)

// IP 黑白名单(需求 4)。全局生效,SQLite 为唯一真相源,派生成 ip_list.json
// 由数据面 Lua 定时热加载 —— 因此本模型的增删改不调用 triggerWafSync(不 reload),
// 而是异步 waf.SyncIpList() 落文件,≤3s 生效。
//
// 两级结构:
//   - IpListGroup:一条名单组,带类型(black|white)与组级启用开关;
//   - IpListItem:组内条目(IP / CIDR),带条目级启用与可选到期时间。
//
// 有效名单 = 启用的组 且 启用的条目 且 (expires_at 为空或 > now)。
// 命中白名单直接放行(跳过 CC/自定义规则/人机验证),命中黑名单直接拦截。

// IpListGroup 是黑/白名单的一个分组。Type 只允许 "black" / "white"。
type IpListGroup struct {
	Model
	Type    string `gorm:"type:varchar(8);index" json:"type"`
	Name    string `gorm:"type:varchar(64)" json:"name"`
	Enabled bool   `json:"enabled"`
	Remark  string `gorm:"type:varchar(256)" json:"remark"`
}

func (t *IpListGroup) Count() (int64, error) {
	var count int64
	err := Db.Model(t).Count(&count).Error
	return count, err
}

func (t *IpListGroup) Get(id uint) error {
	return Db.First(t, "id = ?", id).Error
}

// GetAll 返回全部分组(含黑/白)。type 非空时按类型过滤。
func (t *IpListGroup) GetAll(ipType string) ([]IpListGroup, error) {
	var list []IpListGroup
	q := Db.Order("type asc, id asc")
	if ipType != "" {
		q = q.Where("type = ?", ipType)
	}
	if err := q.Find(&list).Error; err != nil {
		return nil, err
	}
	return list, nil
}

func (t *IpListGroup) Insert() error {
	return Db.Create(t).Error
}

func (t *IpListGroup) Update() error {
	return Db.Save(t).Error
}

// DeleteAll 删除分组并级联删除其下条目,避免孤儿 item。
func (t *IpListGroup) DeleteAll(ids []uint) error {
	if len(ids) == 0 {
		return nil
	}
	return Db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("group_id IN ?", ids).Delete(&IpListItem{}).Error; err != nil {
			return err
		}
		return tx.Delete(&IpListGroup{}, "id IN ?", ids).Error
	})
}

// IpListItem 是名单组内的一条 IP / CIDR。
type IpListItem struct {
	Model
	GroupId uint   `gorm:"index" json:"group_id"`
	Value   string `gorm:"type:varchar(64)" json:"value"`
	Enabled bool   `json:"enabled"`
	// ExpiresAt 为空表示永久;否则在渲染合并时按 expires_at > now 过滤。
	ExpiresAt *time.Time `json:"expires_at"`
	Remark    string     `gorm:"type:varchar(256)" json:"remark"`
}

func (t *IpListItem) Count() (int64, error) {
	var count int64
	err := Db.Model(t).Count(&count).Error
	return count, err
}

func (t *IpListItem) Get(id uint) error {
	return Db.First(t, "id = ?", id).Error
}

// ListByGroup 返回某组的全部条目;groupId<=0 时返回空(未选组)。
func (t *IpListItem) ListByGroup(groupId uint) ([]IpListItem, error) {
	var list []IpListItem
	if groupId == 0 {
		return list, nil
	}
	if err := Db.Where("group_id = ?", groupId).Order("id desc").Find(&list).Error; err != nil {
		return nil, err
	}
	return list, nil
}

func (t *IpListItem) Insert() error {
	return Db.Create(t).Error
}

func (t *IpListItem) Update() error {
	return Db.Save(t).Error
}

func (t *IpListItem) DeleteAll(ids []uint) error {
	if len(ids) == 0 {
		return nil
	}
	return Db.Delete(&IpListItem{}, "id IN ?", ids).Error
}

// BulkCreate 批量新增条目(支持多行粘贴导入)。逐条创建以复用各自的默认字段。
func (t *IpListItem) BulkCreate(items []IpListItem) error {
	if len(items) == 0 {
		return nil
	}
	return Db.CreateInBatches(&items, 200).Error
}

// ListEnabledEffective 返回全部「有效条目」= 启用组 + 启用条目 + 未过期,并附带其组类型。
// 供 SyncIpList 渲染 ip_list.json 使用。
type EffectiveIpItem struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

func (t *IpListItem) ListEnabledEffective(now time.Time) ([]EffectiveIpItem, error) {
	var list []EffectiveIpItem
	err := Db.Table("ip_list_items AS i").
		Select("g.type AS type, i.value AS value").
		Joins("JOIN ip_list_groups AS g ON g.id = i.group_id").
		Where("g.enabled = ? AND i.enabled = ?", true, true).
		Where("i.expires_at IS NULL OR i.expires_at > ?", now).
		Order("g.type asc, i.id asc").
		Scan(&list).Error
	if err != nil {
		return nil, err
	}
	return list, nil
}
