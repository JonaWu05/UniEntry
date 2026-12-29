package auth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/JonaWu05/UniEntry/entryauth"
	"github.com/JonaWu05/UniEntry/internal/config"
	"github.com/JonaWu05/UniEntry/internal/permission"
)

var testSecret = []byte("test-secret")

// newTestAuth 建立測試用 Auth:alice 密碼為 pw123、alice 為管理員。
func newTestAuth(t *testing.T) *Auth {
	t.Helper()
	// MinCost 加速測試(正式流程一律 DefaultCost)
	hash, err := bcrypt.GenerateFromPassword([]byte("pw123"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "accounts.json")
	content := fmt.Sprintf(`{"local": {"alice": %q, "bob": %q}, "admins": ["local:alice"]}`, hash, hash)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	accounts, err := LoadAccounts(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{JWTSecret: testSecret, JWTExpire: time.Hour}
	// appURLs 模擬 apps.yaml 登記了 DocNest,供跨服務導回白名單測試
	return New(cfg, accounts, nil, nil, func() []string { return []string{"http://192.168.1.5:8080/"} })
}

// doLogin 執行一次登入請求。
func doLogin(a *Auth, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/api/login", bytes.NewBufferString(body))
	r.RemoteAddr = "192.168.1.2:12345"
	w := httptest.NewRecorder()
	a.LoginHandler(w, r)
	return w
}

func TestLogin_Success(t *testing.T) {
	a := newTestAuth(t)
	w := doLogin(a, `{"username":"alice","password":"pw123","redirect":"/tools"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("登入應成功,得到 %d:%s", w.Code, w.Body)
	}

	var resp struct {
		Token, Username, Redirect string `json:",omitempty"`
		LoginType                 string `json:"login_type"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Username != "alice" || resp.LoginType != "local" || resp.Redirect != "/tools" {
		t.Errorf("回應內容錯誤:%s", w.Body)
	}

	// token 可被共用套件驗證,subject 格式正確
	claims, err := entryauth.ParseJWT(testSecret, resp.Token)
	if err != nil {
		t.Fatalf("簽出的 token 應可驗證:%v", err)
	}
	if entryauth.SubjectFromClaims(claims) != "local:alice" {
		t.Errorf("subject 應為 local:alice,得到 %s", entryauth.SubjectFromClaims(claims))
	}

	// cookie 規格:auth_token、HttpOnly、SameSite=Lax、path=/
	var authCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == entryauth.CookieName {
			authCookie = c
		}
	}
	if authCookie == nil {
		t.Fatal("應種下認證 cookie")
	}
	if !authCookie.HttpOnly || authCookie.Path != "/" || authCookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie 屬性錯誤:%+v", authCookie)
	}
}

func TestAuthCookie_Domain(t *testing.T) {
	a := newTestAuth(t)
	a.cfg.CookieDomain = "lab.home.arpa"
	c := a.authCookie("token", 3600)
	if c.Domain != "lab.home.arpa" {
		t.Fatalf("cookie domain 應為 lab.home.arpa,得到 %q", c.Domain)
	}
	clear := a.authCookie("", -1)
	if clear.Domain != "lab.home.arpa" || clear.MaxAge != -1 {
		t.Fatalf("清除 cookie 應使用同一 domain 且 MaxAge=-1,得到 %+v", clear)
	}
}

func TestLogin_RedirectSanitize(t *testing.T) {
	a := newTestAuth(t)
	cases := []struct{ in, want string }{
		{"//evil.com", "/"},       // protocol-relative 拒絕
		{"http://evil.com/", "/"}, // 未登記的絕對網址拒絕
		{"http://192.168.1.5:8080/doc?x=1", "http://192.168.1.5:8080/doc?x=1"}, // 登記過的服務放行
	}
	for _, c := range cases {
		w := doLogin(a, fmt.Sprintf(`{"username":"alice","password":"pw123","redirect":%q}`, c.in))
		var resp struct {
			Redirect string `json:"redirect"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		if resp.Redirect != c.want {
			t.Errorf("redirect=%q 應得 %q,得到 %q", c.in, c.want, resp.Redirect)
		}
	}
}

func TestLogin_WrongPasswordThenRateLimit(t *testing.T) {
	a := newTestAuth(t)
	for i := 0; i < loginMaxFailures; i++ {
		w := doLogin(a, `{"username":"alice","password":"wrong"}`)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次錯誤密碼應回 401,得到 %d", i+1, w.Code)
		}
	}
	// 達上限後,即使密碼正確也被限流
	w := doLogin(a, `{"username":"alice","password":"pw123"}`)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("超過失敗上限應回 429,得到 %d", w.Code)
	}
}

func TestVerifyHandler(t *testing.T) {
	a := newTestAuth(t)
	token, err := a.SignJWT("alice", "local", "local:alice")
	if err != nil {
		t.Fatal(err)
	}

	check := func(prep func(r *http.Request), wantCode int, wantSubject string) {
		t.Helper()
		r := httptest.NewRequest("GET", "/api/verify", nil)
		prep(r)
		w := httptest.NewRecorder()
		a.VerifyHandler(w, r)
		if w.Code != wantCode {
			t.Errorf("狀態碼應為 %d,得到 %d", wantCode, w.Code)
		}
		if got := w.Header().Get("X-Auth-Subject"); got != wantSubject {
			t.Errorf("X-Auth-Subject 應為 %q,得到 %q", wantSubject, got)
		}
	}

	check(func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }, http.StatusNoContent, "local:alice")
	check(func(r *http.Request) { r.AddCookie(&http.Cookie{Name: entryauth.CookieName, Value: token}) }, http.StatusNoContent, "local:alice")
	check(func(r *http.Request) {}, http.StatusUnauthorized, "")
	check(func(r *http.Request) { r.Header.Set("Authorization", "Bearer bad.token.here") }, http.StatusUnauthorized, "")
}

// adminRequest 以指定身分呼叫受 entryauth.Middleware 保護的 handler。
func adminRequest(t *testing.T, a *Auth, h http.HandlerFunc, subject, username, body string) *httptest.ResponseRecorder {
	t.Helper()
	token, err := a.SignJWT(username, "local", subject)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/api/admin/x", bytes.NewBufferString(body))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	entryauth.Middleware(testSecret, entryauth.Options{})(h).ServeHTTP(w, r)
	return w
}

func TestAdminGuard_RejectsNonAdmin(t *testing.T) {
	a := newTestAuth(t)
	w := adminRequest(t, a, a.OverviewHandler, "local:bob", "bob", "")
	if w.Code != http.StatusForbidden {
		t.Errorf("非管理員應回 403,得到 %d", w.Code)
	}
}

func TestRemoveAdmin_SelfAndLastProtection(t *testing.T) {
	a := newTestAuth(t)

	// 不可移除自己
	w := adminRequest(t, a, a.RemoveAdminHandler, "local:alice", "alice", `{"subject":"local:alice"}`)
	if w.Code != http.StatusBadRequest {
		t.Errorf("移除自己應回 400,得到 %d:%s", w.Code, w.Body)
	}

	// alice 是唯一管理員:移除任何人都會觸發「最後一位」保護
	w = adminRequest(t, a, a.RemoveAdminHandler, "local:alice", "alice", `{"subject":"local:bob"}`)
	if w.Code != http.StatusBadRequest {
		t.Errorf("僅剩一位管理員時應拒絕移除,得到 %d:%s", w.Code, w.Body)
	}

	// 加入第二位管理員後即可移除
	w = adminRequest(t, a, a.AddAdminHandler, "local:alice", "alice", `{"subject":"local:bob"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("AddAdmin 應成功,得到 %d:%s", w.Code, w.Body)
	}
	w = adminRequest(t, a, a.RemoveAdminHandler, "local:alice", "alice", `{"subject":"local:bob"}`)
	if w.Code != http.StatusOK {
		t.Errorf("有兩位管理員時移除他人應成功,得到 %d:%s", w.Code, w.Body)
	}
}

func TestDeleteUser_LastAdminProtection(t *testing.T) {
	a := newTestAuth(t)
	// alice 是唯一管理員:bob 刪得掉(非管理員),但把 bob 升為管理員前提下刪 alice 不可能(是自己),
	// 這裡驗證:自己不可刪、唯一管理員帳號不可被(另一位管理員)刪。
	w := adminRequest(t, a, a.DeleteUserHandler, "local:alice", "alice", `{"username":"alice"}`)
	if w.Code != http.StatusBadRequest {
		t.Errorf("刪除自己應回 400,得到 %d", w.Code)
	}

	// bob 升為管理員後,由 bob 刪 alice?alice 不是最後一位(有 bob)→ 應成功
	if w := adminRequest(t, a, a.AddAdminHandler, "local:alice", "alice", `{"subject":"local:bob"}`); w.Code != http.StatusOK {
		t.Fatalf("AddAdmin 失敗:%s", w.Body)
	}
	w = adminRequest(t, a, a.DeleteUserHandler, "local:bob", "bob", `{"username":"alice"}`)
	if w.Code != http.StatusOK {
		t.Errorf("兩位管理員時刪另一位應成功,得到 %d:%s", w.Code, w.Body)
	}
	// alice 的管理員身分應連帶消失,bob 成為唯一管理員
	if a.accounts.IsAdmin("local:alice") {
		t.Error("刪除 alice 後其管理員身分應消失")
	}
}

func TestChangeOwnPassword(t *testing.T) {
	a := newTestAuth(t)
	w := adminRequest(t, a, a.ChangeOwnPasswordHandler, "local:alice", "alice",
		`{"old_password":"wrong","new_password":"new45678"}`)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("舊密碼錯誤應回 401,得到 %d", w.Code)
	}

	w = adminRequest(t, a, a.ChangeOwnPasswordHandler, "local:alice", "alice",
		`{"old_password":"pw123","new_password":"new45678"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("改密碼應成功,得到 %d:%s", w.Code, w.Body)
	}
	hash, _ := a.accounts.Lookup("alice")
	if !checkPassword(hash, "new45678") {
		t.Error("新密碼應已生效")
	}
}

func TestSignJWT_IncludesPermissionClaims(t *testing.T) {
	a := newTestAuth(t)
	policyPath := filepath.Join(t.TempDir(), "premission.json")
	if err := os.WriteFile(policyPath, []byte(`{
  "users": [
    { "subject": "local:alice", "name": "Alice Display", "global_roles": ["owner"], "app_roles": { "mucast": ["admin"] } }
  ],
  "apps": {
    "mucast": {
      "roles": {
        "listener": { "permissions": ["stream.listen"] },
        "admin": { "includes": ["listener"], "permissions": ["tracks.delete"] }
      }
    }
  }
}`), 0o644); err != nil {
		t.Fatal(err)
	}
	perms, err := permission.Load(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	a.permissions = perms

	token, err := a.SignJWT("alice", "local", "local:alice")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := entryauth.ParseJWT(testSecret, token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Username != "Alice Display" {
		t.Fatalf("display name should come from premission.json, got %q", claims.Username)
	}
	id := entryauth.Identity{GlobalRoles: claims.GlobalRoles, AppRoles: claims.AppRoles, AppPermissions: claims.AppPermissions}
	if !id.HasGlobalRole("owner") || !id.HasAppRole("mucast", "admin") || !id.HasAppPermission("mucast", "stream.listen") || !id.HasAppPermission("mucast", "tracks.delete") {
		t.Fatalf("missing permission claims: %#v", claims)
	}
}
