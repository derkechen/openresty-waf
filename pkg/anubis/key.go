// Package anubis 把 TecharoHQ/anubis(PoW 人机验证引擎)监督为 OM 的子进程。
//
// 设计与 pkg/ngx 的 lego 子流程同构:二进制烘焙进单镜像,策略文件由同步器渲染,
// 本包只负责「让进程处于期望态」并按 args+policy+key 指纹幂等重启。
//
// 为什么必须重启而不是热加载:Anubis 仓库内既无 fsnotify 也不处理 SIGHUP,
// 策略文件变更后唯一的生效途径是重新读盘启动。ED25519 密钥持久化到 om_data 卷,
// 因此重启不会作废已下发的 pass Cookie。
package anubis

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// EnsureKey 保证签名密钥文件存在;不存在则生成一份 32 字节 seed 的十六进制文本(0600)。
//
// 密钥必须持久化:Anubis 不传 --ed25519-private-key-hex-file 时每次启动随机生成,
// 意味着进程一重启,所有已通过挑战的浏览器都要重新解一次 PoW。
func EnsureKey(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return fmt.Errorf("anubis: empty key path")
	}
	if st, err := os.Stat(path); err == nil && !st.IsDir() && st.Size() > 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("mkdir key dir: %w", err)
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return fmt.Errorf("generate seed: %w", err)
	}
	// 先写临时文件再改名,避免半截密钥被 Anubis 读到而生成无效签名键。
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(hex.EncodeToString(seed)+"\n"), 0o600); err != nil {
		return fmt.Errorf("write key: %w", err)
	}
	return os.Rename(tmp, path)
}

// ResetKey 强制重新生成签名密钥。调用方必须向前端二次确认:
// 这会让所有已发放的 pass 立即失效,在线客户端需要重新解一次挑战。
func ResetKey(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return fmt.Errorf("anubis: empty key path")
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove old key: %w", err)
	}
	return EnsureKey(path)
}

// KeyFingerprint 返回密钥文件的内容指纹,参与进程期望态指纹。
// 文件不存在时返回固定串,保证「密钥未就绪」与「密钥已就绪」不会被误判为同一状态。
func KeyFingerprint(path string) string {
	path = strings.TrimSpace(path)
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return "missing"
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])[:16]
}
