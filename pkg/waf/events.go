package waf

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"om/pkg/db"
	"om/pkg/util"

	log "github.com/sirupsen/logrus"
)

// wafEventLine 是 nginx/lua/waf.lua 在拦截时写入 waf_events.log 的单行 JSON。
// 与 Lua 侧字段一一对应;ts 为 ngx.now() 的 unix 秒(带小数)。
type wafEventLine struct {
	Ts       float64 `json:"ts"`
	Ip       string  `json:"ip"`
	Iso      string  `json:"iso"`
	Country  string  `json:"country"`
	Province string  `json:"province"`
	City     string  `json:"city"`
	Host     string  `json:"host"`
	Uri      string  `json:"uri"`
	Method   string  `json:"method"`
	Action   string  `json:"action"`
	Rule     string  `json:"rule"`
	Detail   string  `json:"detail"`
}

// ingestState 记忆 tail 游标,支持进程重启与文件轮转容忍。
// CursorPath 由调用方决定(默认放 DataDir);Size 用于识别文件被截断/轮转。
type ingestState struct {
	Offset int64
	Inode  uint64
	Size   int64
	// Head 为文件开头 128 字节的 sha256 十六进制前 16 位。Windows 拿不到 inode,
	// 只能靠 Head 变化判断“同名文件已被重写”,避免错将新内容当旧 tail。
	Head string
}

// EventLogPath 返回引擎写事件日志的绝对路径,与 waf.lua 中 EVENT_LOG_PATH 保持一致:
// 容器内 RootDir=/opt/om,NginxDir=/opt/om/nginx,因此这里等价于
// /opt/om/nginx/logs/waf_events.log。测试或本地开发时会自动指向可执行同级目录。
func EventLogPath() string {
	if v := os.Getenv("OM_WAF_EVENT_LOG"); v != "" {
		return v
	}
	return filepath.Join(util.NginxDir, "logs", "waf_events.log")
}

// cursorPath 返回游标持久化文件路径,与事件日志同目录但独立后缀;若目录不可写
// 则退化到 DataDir。这里刻意使用文件而非数据库:热路径频繁读写 SQLite 不划算。
func cursorPath() string {
	dir := filepath.Dir(EventLogPath())
	probe := filepath.Join(dir, ".waf_events.cursor")
	if err := os.MkdirAll(dir, 0o755); err == nil {
		if f, cerr := os.OpenFile(probe, os.O_CREATE|os.O_WRONLY, 0o644); cerr == nil {
			_ = f.Close()
			return probe
		}
	}
	return filepath.Join(util.DataDir, "waf_events.cursor")
}

// IngestEvents tail 引擎写出的 waf_events.log,把新事件解析入库。
// 幂等:同一 offset 只处理一次;文件轮转(size < offset 或 inode 变)时重置到 0。
// 返回本次入库条数与错误;调用方(cron 任务)只需关心 err 是否为空即可。
func IngestEvents() (int, error) {
	path := EventLogPath()
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// 引擎尚未产生任何事件,不算错误。清 0 游标,防止旧游标残留。
			_ = saveCursor(cursorPath(), ingestState{})
			return 0, nil
		}
		return 0, fmt.Errorf("open event log: %w", err)
	}
	defer f.Close()

	st, cursor := loadCursor(cursorPath())
	info, serr := f.Stat()
	if serr != nil {
		return 0, fmt.Errorf("stat event log: %w", serr)
	}
	ino := inodeOf(info)
	head := headHash(f, info.Size())
	// 轮转/截断容忍(任一命中即从头重新 tail):
	//   1) inode 变了 — logrotate create 新文件后同名重写;
	//   2) head hash 变了 — 同 inode 下被 copytruncate 重写(Windows 无 inode 时的主检测);
	//   3) 当前 size < 上一次的 size — truncate 且没写满;
	//   4) 当前 size < 上一次的 offset — 手动截断兵。
	rotated := cursor && ((st.Inode != 0 && ino != st.Inode) ||
		(st.Head != "" && head != st.Head) ||
		info.Size() < st.Size || info.Size() < st.Offset)
	if rotated {
		st = ingestState{}
	}
	if _, seekErr := f.Seek(st.Offset, io.SeekStart); seekErr != nil {
		return 0, fmt.Errorf("seek event log: %w", seekErr)
	}

	reader := bufio.NewReader(f)
	var (
		events    []db.WafEvent
		newOffset = st.Offset
		buf       []byte
	)
	for {
		line, rerr := reader.ReadBytes('\n')
		buf = line
		if len(buf) > 0 {
			// 无换行尾的半行:留给下次 tail,不推进 offset。
			if rerr != nil && rerr != io.EOF {
				break
			}
			if rerr == io.EOF && len(buf) > 0 && buf[len(buf)-1] != '\n' {
				break
			}
			newOffset += int64(len(buf))
			if ev, ok := parseEventLine(string(buf)); ok {
				events = append(events, ev)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return len(events), rerr
		}
	}

	if len(events) > 0 {
		if err := (&db.WafEvent{}).BulkInsert(events); err != nil {
			return 0, fmt.Errorf("bulk insert events: %w", err)
		}
	}
	_ = saveCursor(cursorPath(), ingestState{Offset: newOffset, Inode: ino, Size: info.Size(), Head: head})
	return len(events), nil
}

// headHash 计算文件开头 128 字节的 sha256(前 16 个十六进制字符)。任何 IO 错误
// 都返回空串 — 宁可不重置游标,也不要因一次可恢复性 IO 失败丢弃历史。
func headHash(f *os.File, size int64) string {
	if size <= 0 {
		return ""
	}
	n := int64(128)
	if size < n {
		n = size
	}
	buf := make([]byte, n)
	if _, err := f.ReadAt(buf, 0); err != nil && err != io.EOF {
		return ""
	}
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:])[:16]
}

// parseEventLine 解析一行 JSON 并补全 rule 元数据(name/category/level)。
// 解析失败或空行返回 false,让上层跳过而不推进失败原因(仍是幂等的:offset 已推进)。
func parseEventLine(raw string) (db.WafEvent, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return db.WafEvent{}, false
	}
	var l wafEventLine
	if err := json.Unmarshal([]byte(raw), &l); err != nil {
		log.Debugf("skip bad waf event line: %v", err)
		return db.WafEvent{}, false
	}
	if l.Ip == "" && l.Host == "" && l.Rule == "" {
		return db.WafEvent{}, false
	}
	ts := time.Now().UTC()
	if l.Ts > 0 {
		sec := int64(l.Ts)
		nsec := int64((l.Ts - float64(sec)) * float64(time.Second))
		ts = time.Unix(sec, nsec).UTC()
	}
	ev := db.WafEvent{
		Ts:        ts,
		Ip:        l.Ip,
		Iso:       l.Iso,
		Country:   l.Country,
		Province:  l.Province,
		City:      l.City,
		Host:      l.Host,
		Uri:       l.Uri,
		Method:    l.Method,
		Action:    l.Action,
		Detail:    l.Detail,
		SourceKey: l.Rule,
		Rule:      l.Rule,
		Category:  "unknown",
		Level:     "medium",
	}
	if name, category, level, ok := lookupRuleMeta(l.Rule); ok {
		ev.Rule = name
		ev.Category = category
		ev.Level = level
	}
	return ev, true
}

// lookupRuleMeta 从规则文件名反查 DB 里的规则元数据。
//   - custom-<policyId>-<ruleId>.lua:直接查 WafRule,policy 编号仅作为文件命名冗余。
//   - cc-<siteId>.lua:CC 内置规则,name 固定,category=cc,level=high。
//   - 其它:返回 false,保留原 rule 字段作为标识。
func lookupRuleMeta(source string) (name, category, level string, ok bool) {
	base := filepath.Base(source)
	switch {
	case strings.HasPrefix(base, "custom-"):
		rest := strings.TrimPrefix(base, "custom-")
		rest = strings.TrimSuffix(rest, ".lua")
		parts := strings.SplitN(rest, "-", 2)
		if len(parts) != 2 {
			return "", "", "", false
		}
		rid, err := strconv.ParseUint(parts[1], 10, 32)
		if err != nil {
			return "", "", "", false
		}
		var r db.WafRule
		if gerr := r.Get(uint(rid)); gerr != nil {
			return "", "", "", false
		}
		cat := r.Category
		if cat == "" {
			cat = "custom"
		}
		lvl := r.ThreatLevel
		if lvl == "" {
			lvl = "medium"
		}
		return r.Name, cat, lvl, true
	case strings.HasPrefix(base, "cc-"):
		return "CC 频率限制", "cc", "high", true
	case strings.HasPrefix(base, "human-"):
		// 人机验证(Anubis)。action 字段(challenge/block/observe)由 Lua 直接写入,
		// 不在这里改写——态势页按 action 区分「下发挑战」与「直接拒绝」。
		return "人机验证", "human", "medium", true
	case strings.HasPrefix(base, "ip-blacklist"):
		// 需求 4:命中用户黑名单的拦截(source 由 waf.lua 固定写 "ip-blacklist")。
		return "IP 黑名单", "blacklist", "high", true
	case strings.HasPrefix(base, "ip-whitelist"):
		// 需求 4:命中用户白名单的放行审计事件(action="allow");
		// 按关键约束 6,allow 事件已被态势聚合排除,仅入事件页供审计。
		return "IP 白名单(放行)", "whitelist", "low", true
	}
	return "", "", "", false
}

// --- cursor 读写 ---

func loadCursor(path string) (ingestState, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ingestState{}, false
	}
	var st ingestState
	if jerr := json.Unmarshal(data, &st); jerr != nil {
		return ingestState{}, true // 文件存在但坏了,让上层按轮转处理(inode 0 触发重置)
	}
	return st, true
}

func saveCursor(path string, st ingestState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if werr := os.WriteFile(tmp, data, 0o644); werr != nil {
		return werr
	}
	return os.Rename(tmp, path)
}

// PruneEvents 删除 cutoff 之前的事件,返回删除行数;供 cron 或维护接口调用。
func PruneEvents(retention time.Duration) (int64, error) {
	if retention <= 0 {
		return 0, nil
	}
	cut := time.Now().UTC().Add(-retention)
	return (&db.WafEvent{}).DeleteOlderThan(cut)
}

// inodeOf 尽力获取文件的 inode,用于识别 logrotate 同名重写。
// 不支持的平台(Windows/部分 CI)统一返回 0,此时轮转检测退化到 size<offset。
