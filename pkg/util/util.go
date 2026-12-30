package util

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"
	"unsafe"

	jsoniter "github.com/json-iterator/go"
)

var (
	Json     = jsoniter.ConfigCompatibleWithStandardLibrary
	RootDir  = ""
	DataDir  = ""
	NginxDir = ""
	SitesDir = ""
	// AnubisDir 存放人机验证引擎的策略文件(policy.yaml 及其 last-good 副本)。
	AnubisDir = ""
	// HumanPageDir 存放由 SQLite 渲染出的挑战页 HTML(派生态,误删可自动还原)。
	HumanPageDir = ""
	// HumanAssetDir 存放用户自定义的 logo/字体/CSS,由 nginx alias 直接静态服务。
	HumanAssetDir = ""
)

func init() {
	ex, err := os.Executable()
	if err != nil {
		return
	}
	rp := "/"
	if runtime.GOOS == "windows" {
		rp = "\\"
	}
	RootDir = filepath.Dir(ex) + rp
	DataDir = RootDir + "data" + rp
	NginxDir = RootDir + "nginx" + rp
	SitesDir = RootDir + "sites" + rp
	AnubisDir = DataDir + "anubis" + rp
	HumanPageDir = DataDir + "human" + rp + "pages" + rp
	HumanAssetDir = DataDir + "human" + rp + "assets" + rp
	os.MkdirAll(DataDir, 0644)
	os.MkdirAll(NginxDir, 0644)
	// 运行期派生目录:站点/上游/证书 conf 与 WAF 规则目录。
	// 容器镜像不会打包空目录,这里在启动时确保存在,避免写 conf 失败。
	os.MkdirAll(filepath.Join(NginxDir, "conf", "sites"), 0755)
	os.MkdirAll(filepath.Join(NginxDir, "conf", "upstreams"), 0755)
	os.MkdirAll(filepath.Join(NginxDir, "conf", "certs"), 0755)
	os.MkdirAll(filepath.Join(NginxDir, "lua", "om_waf"), 0755)
	// ACME 账号私钥与签发缓存目录(util.RootDir+"acme")。
	os.MkdirAll(filepath.Join(RootDir, "acme"), 0755)
	// 静态站点根目录:容器内由 compose 挂载宿主机 ./om_sites 覆盖,
	// 每个静态站点占一层子目录,站点目录只允许写相对路径(见 pkg/ngx 的清洗逻辑)。
	os.MkdirAll(SitesDir, 0755)
	// 人机验证(Anubis)相关目录:均在 om_data 卷内,随容器重建存活。
	// 挑战页与静态资源属于“数据”,不是“代码”,不能进镜像。
	os.MkdirAll(AnubisDir, 0755)
	os.MkdirAll(HumanPageDir, 0755)
	os.MkdirAll(HumanAssetDir, 0755)
}

const letters = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

var src = rand.NewSource(time.Now().UnixNano())

const (
	// 6 bits to represent a letter index
	letterIdBits = 6
	// All 1-bits as many as letterIdBits
	letterIdMask = 1<<letterIdBits - 1
	letterIdMax  = 63 / letterIdBits
)

func RandStr(n int) string {
	b := make([]byte, n)
	// A rand.Int63() generates 63 random bits, enough for letterIdMax letters!
	for i, cache, remain := n-1, src.Int63(), letterIdMax; i >= 0; {
		if remain == 0 {
			cache, remain = src.Int63(), letterIdMax
		}
		if idx := int(cache & letterIdMask); idx < len(letters) {
			b[i] = letters[idx]
			i--
		}
		cache >>= letterIdBits
		remain--
	}
	return *(*string)(unsafe.Pointer(&b))
}

func PathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func GetCertInfo(cert []byte) ([]string, *time.Time, error) {
	pb, _ := pem.Decode(cert)
	if pb == nil {
		return nil, nil, fmt.Errorf("%s", "ErrSSLCertificateResolution")
	}
	x509Cert, err := x509.ParseCertificate(pb.Bytes)
	if err != nil {
		return nil, nil, err
	}

	return x509Cert.DNSNames, &x509Cert.NotAfter, nil
}

func HttpGet(url string) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	return io.ReadAll(resp.Body)
}

// HttpPost 向引擎内部受控入口(如 127.0.0.1 的 /om_ipctl)POST 一段 JSON body,
// 返回响应体。用于控制面驱动数据面做实时解封等只在本机回环可达的运维操作。
func HttpPost(url string, body []byte) ([]byte, error) {
	resp, err := http.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	return io.ReadAll(resp.Body)
}
