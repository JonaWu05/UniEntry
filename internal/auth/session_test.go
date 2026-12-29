package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/JonaWu05/UniEntry/entryauth"
)

func TestRequireCurrentSession(t *testing.T) {
	a := newAuthzAuth(t)
	page := func(token string, onFail http.HandlerFunc) *httptest.ResponseRecorder {
		h := entryauth.Middleware(testSecret, entryauth.Options{})(a.RequireCurrentSession(onFail)(http.HandlerFunc(a.MeHandler)))
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	alice, dc := mustSign(t, a, "local", "local:alice"), mustSign(t, a, "discord", "discord:123")
	for name, tok := range map[string]string{"本地": alice, "Discord": dc} {
		if w := page(tok, nil); w.Code != http.StatusOK {
			t.Errorf("%s 有效登入應通過,得到 %d", name, w.Code)
		}
	}

	hash, err := HashPassword("changed123")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.accounts.SetPassword("alice", hash); err != nil {
		t.Fatal(err)
	}
	if err := a.accounts.RemoveDiscord("123"); err != nil {
		t.Fatal(err)
	}
	for name, tok := range map[string]string{"密碼已更改": alice, "已移出白名單": dc} {
		if w := page(tok, nil); w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "app_roles") {
			t.Errorf("%s:API 應得 401 且不含身分資料,得到 %d %s", name, w.Code, w.Body)
		}
		if w := page(tok, entryauth.RedirectTo("/login")); w.Code != http.StatusFound || !strings.HasPrefix(w.Header().Get("Location"), "/login") {
			t.Errorf("%s:頁面應導向登入頁,得到 %d", name, w.Code)
		}
	}
}

func TestChangeOwnPassword_RateLimited(t *testing.T) {
	a := newAuthzAuth(t)
	alice, root := mustSign(t, a, "local", "local:alice"), mustSign(t, a, "local", "local:root")
	wrong := `{"old_password":"wrong","new_password":"new45678"}`
	for i := 0; i < passwordMaxPerWindow; i++ {
		if w := withToken(a.ChangeOwnPasswordHandler, alice, wrong); w.Code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次應為 401,得到 %d", i+1, w.Code)
		}
	}
	// 達上限後,即使舊密碼正確也須等待
	w := withToken(a.ChangeOwnPasswordHandler, alice, `{"old_password":"pw123456","new_password":"new45678"}`)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Errorf("應為 429 並帶 Retry-After,得到 %d", w.Code)
	}
	if w := withToken(a.ChangeOwnPasswordHandler, root, wrong); w.Code != http.StatusUnauthorized {
		t.Errorf("不應影響其他帳號,得到 %d", w.Code)
	}
}

func TestHashPassword_Length(t *testing.T) {
	for _, tt := range []struct {
		pw string
		ok bool
	}{
		{"", false}, {"1234567", false}, {"12345678", true}, {"密碼密碼密碼密", false}, {"密碼密碼密碼密碼", true},
		{strings.Repeat("a", 72), true}, {strings.Repeat("a", 73), false}, {strings.Repeat("密", 25), false},
	} {
		if _, err := HashPassword(tt.pw); (err == nil) != tt.ok {
			t.Errorf("長度 %d 位元組:可用應為 %v,得到 %v", len(tt.pw), tt.ok, err)
		}
	}
}
