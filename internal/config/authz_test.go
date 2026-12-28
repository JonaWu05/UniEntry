package config

import (
	"net"
	"testing"
)

func setAuthzEnv(t *testing.T, port, cert, key, ips string) {
	t.Helper()
	t.Setenv("AUTHZ_PORT", port)
	t.Setenv("AUTHZ_TLS_CERT", cert)
	t.Setenv("AUTHZ_TLS_KEY", key)
	t.Setenv("AUTHZ_ALLOWED_IPS", ips)
}

func TestLoadAuthz_DisabledByDefault(t *testing.T) {
	setAuthzEnv(t, "", "", "", "")
	if z, err := LoadAuthz("8090"); z != nil || err != nil {
		t.Errorf("未設定憑證時應不啟用,得到 %v %v", z, err)
	}
}

func TestLoadAuthz_AllowList(t *testing.T) {
	setAuthzEnv(t, "", "c", "k", "172.24.15.21, 172.24.15.10")
	z, err := LoadAuthz("8090")
	if err != nil {
		t.Fatal(err)
	}
	if z.Port != "8443" || z.AllowedCount() != 2 {
		t.Errorf("設定錯誤:%+v", z)
	}
	for ip, want := range map[string]bool{"172.24.15.21": true, "172.24.15.10": true, "172.24.15.11": false, "127.0.0.1": false} {
		if z.AllowsSource(net.ParseIP(ip)) != want {
			t.Errorf("%s 應為 %v", ip, want)
		}
	}

	setAuthzEnv(t, "", "c", "k", "")
	if z, err = LoadAuthz("8090"); err != nil || z.AllowsSource(net.ParseIP("127.0.0.1")) || z.AllowsSource(nil) {
		t.Error("清單留空應全部拒絕")
	}
}

func TestLoadAuthz_Errors(t *testing.T) {
	for _, c := range [][4]string{
		{"", "c", "", ""}, {"", "", "k", ""}, {"abc", "c", "k", ""}, {"70000", "c", "k", ""},
		{"8090", "c", "k", ""}, {"", "c", "k", "not-an-ip"},
	} {
		setAuthzEnv(t, c[0], c[1], c[2], c[3])
		if _, err := LoadAuthz("8090"); err == nil {
			t.Errorf("%v 應回錯", c)
		}
	}
}
