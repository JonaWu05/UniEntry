package auth

import "testing"

func TestSanitizeRedirect(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "/"},
		{"/", "/"},
		{"/tools", "/tools"},
		{"/tools?x=1&y=2", "/tools?x=1&y=2"},
		{"  /tools  ", "/tools"},
		// open redirect 攻擊型輸入,一律落回 /
		{"//evil.com", "/"},
		{"//evil.com/path", "/"},
		{"http://evil.com", "/"},
		{"https://evil.com/", "/"},
		{"/\\evil.com", "/"},
		{"\\\\evil.com", "/"},
		{"javascript:alert(1)", "/"},
		{"relative/path", "/"},
	}
	for _, c := range cases {
		if got := SanitizeRedirect(c.in); got != c.want {
			t.Errorf("SanitizeRedirect(%q) = %q,應為 %q", c.in, got, c.want)
		}
	}
}

func TestAbsoluteRedirectAllowed(t *testing.T) {
	// 白名單:一個以 / 結尾、一個不以 / 結尾(邊界檢查)
	appURLs := []string{"http://192.168.1.5:8080/", "http://192.168.1.5:8000"}
	cases := []struct {
		in   string
		want bool
	}{
		{"http://192.168.1.5:8080/", true},
		{"http://192.168.1.5:8080/doc/a?x=1", true},
		{"http://192.168.1.5:8000", true},
		{"http://192.168.1.5:8000/radio", true},
		{"http://192.168.1.5:8000?x=1", true},
		// 前綴相同但邊界不對:8000 後面直接接域名字元 → 是別的 host,拒絕
		{"http://192.168.1.5:8000.evil.com/", false},
		{"http://192.168.1.5:8081/", false},  // 未登記的 port
		{"http://evil.com/", false},          // 未登記的 host
		{"ftp://192.168.1.5:8080/", false},   // 非 http/https
		{"//192.168.1.5:8080/", false},       // 無 scheme
		{"http://192.168.1.5:8080/\\x", false}, // 含反斜線
	}
	for _, c := range cases {
		if got := absoluteRedirectAllowed(c.in, appURLs); got != c.want {
			t.Errorf("absoluteRedirectAllowed(%q) = %v,應為 %v", c.in, got, c.want)
		}
	}
}
