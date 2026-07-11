package config

import (
	"net"
	"strings"
	"testing"
)

// setBaseEnv 設定通過必填檢查的最小環境。
func setBaseEnv(t *testing.T) {
	t.Helper()
	t.Setenv("JWT_SECRET", "test-secret")
	t.Setenv("HOST", "")
	t.Setenv("PORT", "")
	t.Setenv("TRUSTED_PROXIES", "")
	t.Setenv("COOKIE_DOMAIN", "")
}

func TestLoad_RequiresJWTSecret(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("JWT_SECRET", "")
	if _, err := Load(); err == nil {
		t.Fatal("缺 JWT_SECRET 應拒絕啟動")
	}
}

func TestLoad_Defaults(t *testing.T) {
	setBaseEnv(t)
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Host != "127.0.0.1" || c.Port != "8081" {
		t.Errorf("預設監聽位址錯誤:%s", c.Addr())
	}
	if c.JWTExpire.Hours() != 24 {
		t.Errorf("預設 JWT 有效期應為 24h,得到 %v", c.JWTExpire)
	}
	if c.Discord != nil {
		t.Error("未設定 Discord 環境變數時應停用 Discord OAuth")
	}
}

func TestLoad_RejectsNonLANHosts(t *testing.T) {
	for _, host := range []string{"0.0.0.0", "::", "8.8.8.8", "1.2.3.4", "not-a-host"} {
		setBaseEnv(t)
		t.Setenv("HOST", host)
		if _, err := Load(); err == nil {
			t.Errorf("HOST=%s 應拒絕啟動", host)
		}
	}
}

func TestLoad_AcceptsLANHosts(t *testing.T) {
	for _, host := range []string{"localhost", "127.0.0.1", "192.168.1.10", "172.24.15.21", "10.0.0.5", "::1"} {
		setBaseEnv(t)
		t.Setenv("HOST", host)
		if _, err := Load(); err != nil {
			t.Errorf("HOST=%s 應可啟動:%v", host, err)
		}
	}
}

func TestLoad_RejectsBadPort(t *testing.T) {
	for _, port := range []string{"0", "65536", "abc"} {
		setBaseEnv(t)
		t.Setenv("PORT", port)
		if _, err := Load(); err == nil {
			t.Errorf("PORT=%s 應拒絕啟動", port)
		}
	}
}

func TestTrustedProxies(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("TRUSTED_PROXIES", "127.0.0.1, 192.168.0.0/16")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !c.IsTrustedProxy(net.ParseIP("127.0.0.1")) {
		t.Error("127.0.0.1 應為信任代理")
	}
	if !c.IsTrustedProxy(net.ParseIP("192.168.5.9")) {
		t.Error("192.168.5.9 應命中 192.168.0.0/16")
	}
	if c.IsTrustedProxy(net.ParseIP("172.24.15.21")) {
		t.Error("172.24.15.21 不在名單內,不應信任")
	}

	// 格式錯誤應拒絕啟動
	t.Setenv("TRUSTED_PROXIES", "not-an-ip")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "TRUSTED_PROXIES") {
		t.Errorf("非法 TRUSTED_PROXIES 應拒絕啟動,得到 %v", err)
	}
}

func TestCookieDomain(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("COOKIE_DOMAIN", ".lab.home.arpa")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.CookieDomain != "lab.home.arpa" {
		t.Fatalf("COOKIE_DOMAIN 應正規化為 lab.home.arpa,得到 %q", c.CookieDomain)
	}

	for _, domain := range []string{"172.24.15.21", "localhost", "lab.home.arpa:8081", "https://lab.home.arpa"} {
		setBaseEnv(t)
		t.Setenv("COOKIE_DOMAIN", domain)
		if _, err := Load(); err == nil {
			t.Errorf("COOKIE_DOMAIN=%q 應拒絕", domain)
		}
	}
}
