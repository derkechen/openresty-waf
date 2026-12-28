//go:build windows

package waf

import "os"

// inodeOf 在 Windows 上不做 inode 追踪(NTFS 的 file index 语义与 Unix 不同);
// 返回 0 让轮转检测退化到 size<offset 判断,足以覆盖本地开发场景。
func inodeOf(_ os.FileInfo) uint64 { return 0 }
