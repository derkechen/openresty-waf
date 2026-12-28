package waf

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// DeployTarget 抽象"下发到哪里、如何热生效",使同步器与具体引擎载体解耦。
//
// 当前融合方案以 OM 自身 OpenResty 为本地引擎(SQLite 为唯一数据源,无 MySQL):
// 规则以文件形式写入引擎可读目录,reload 时热加载。FileTarget 为默认实现;
// 若将来纳管独立引擎(如需 docker exec reload),同样复用此接口,上层 Sync 逻辑不变。
type DeployTarget interface {
	// Write 写入一个相对路径文件(幂等,内容为最终态)。
	Write(rel string, data []byte) error
	// Remove 删除一个由同步器管理的相对路径。
	Remove(rel string) error
	// Reload 触发热生效。
	Reload() error
}

// FileTarget 把派生配置写入节点挂载目录,并执行可配置的 reload 命令。
type FileTarget struct {
	RootDir   string
	ReloadCmd string
}

func NewFileTarget(rootDir, reloadCmd string) *FileTarget {
	return &FileTarget{RootDir: rootDir, ReloadCmd: reloadCmd}
}

func (t *FileTarget) abs(rel string) (string, error) {
	// 收敛路径,禁止通过 ".."/绝对路径逃逸出 RootDir。rel 由同步器用数字 ID 构造,
	// 此处再兜底防御。
	cleanRoot := filepath.Clean(t.RootDir)
	path := filepath.Clean(filepath.Join(cleanRoot, filepath.FromSlash(rel)))
	if path != cleanRoot && !strings.HasPrefix(path, cleanRoot+string(os.PathSeparator)) {
		return "", fmt.Errorf("waf: path %q escapes config root %q", rel, cleanRoot)
	}
	return path, nil
}

func (t *FileTarget) Write(rel string, data []byte) error {
	path, err := t.abs(rel)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", filepath.Dir(path), err)
	}
	return os.WriteFile(path, data, 0o644)
}

func (t *FileTarget) Remove(rel string) error {
	path, err := t.abs(rel)
	if err != nil {
		return err
	}
	err = os.Remove(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Reload 执行节点上配置的 reload 命令。
// ReloadCmd 仅由已通过 JWT+角色校验的管理员在后台设置(性质等同 OM 自身 exec openresty 命令),
// 属于特权运维配置;如部署环境要求更严格,可改为白名单化的固定命令 + 参数。

func (t *FileTarget) Reload() error {
	cmdStr := strings.TrimSpace(t.ReloadCmd)
	if cmdStr == "" {
		// 未配置 reload 命令视为空操作(仅落文件),便于无引擎环境下的集成测试。
		return nil
	}
	cmd := exec.Command("sh", "-c", cmdStr)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("reload failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
