//go:build !windows

package waf

import (
	"os"
	"syscall"
)

// inodeOf 返回底层文件的 inode;拿不到时(非 Unix 文件系统)返回 0。
func inodeOf(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}
