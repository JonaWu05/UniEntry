package config

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// Authz 為內部權限查詢埠(HTTPS,只提供 POST /api/authorize)的設定,監聽位址沿用 HOST。
type Authz struct {
	Port     string
	CertFile string
	KeyFile  string

	allowed []*net.IPNet
}

// AllowsSource 判斷來源 IP 是否可查詢;清單留空時一律拒絕。
func (z *Authz) AllowsSource(ip net.IP) bool {
	return containsIP(z.allowed, ip)
}

// AllowedCount 回傳允許清單的項目數。
func (z *Authz) AllowedCount() int { return len(z.allowed) }

// LoadAuthz 讀取 AUTHZ_* 設定。憑證與私鑰皆未設定時回傳 (nil, nil),代表不啟用。
// 與 Load 分開,使此處的設定錯誤只停用權限查詢埠,不影響登入服務啟動。
func LoadAuthz(mainPort string) (*Authz, error) {
	z := &Authz{
		Port:     strings.TrimSpace(os.Getenv("AUTHZ_PORT")),
		CertFile: strings.TrimSpace(os.Getenv("AUTHZ_TLS_CERT")),
		KeyFile:  strings.TrimSpace(os.Getenv("AUTHZ_TLS_KEY")),
	}
	if z.CertFile == "" && z.KeyFile == "" {
		return nil, nil
	}
	if z.CertFile == "" || z.KeyFile == "" {
		return nil, fmt.Errorf("AUTHZ_TLS_CERT 與 AUTHZ_TLS_KEY 必須同時設定")
	}
	if z.Port == "" {
		z.Port = "8443"
	}
	if n, err := strconv.Atoi(z.Port); err != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("AUTHZ_PORT %q 不是合法的埠號", z.Port)
	}
	if z.Port == mainPort {
		return nil, fmt.Errorf("AUTHZ_PORT 不可與 PORT 相同(%s)", z.Port)
	}
	var err error
	if z.allowed, err = parseIPList("AUTHZ_ALLOWED_IPS", os.Getenv("AUTHZ_ALLOWED_IPS")); err != nil {
		return nil, err
	}
	return z, nil
}
