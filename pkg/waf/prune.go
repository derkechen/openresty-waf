package waf

import (
	"os"
	"path/filepath"
	"strings"
)

// pruneDir 遍历 target.RootDir 下的 sub 目录,删除不在 keep 集合中的文件。
// keep 的键为相对 RootDir 的正斜杠路径(与 renderedFile.Rel 一致)。
func pruneDir(t *FileTarget, sub string, keep map[string]bool, _ bool) error {
	if t.RootDir == "" {
		return nil
	}
	dir := filepath.Join(filepath.Clean(t.RootDir), filepath.FromSlash(sub))
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return nil // 目录不存在视为无残留。
	}

	return filepath.Walk(dir, func(path string, fi os.FileInfo, werr error) error {
		if werr != nil {
			return nil
		}
		if fi.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(filepath.Clean(t.RootDir), path)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if !keep[rel] {
			return os.Remove(path)
		}
		return nil
	})
}

// manifestPath 供上层需要时定位清单文件。
func manifestPath() string { return strings.Join([]string{"om_waf", "manifest.json"}, "/") }
