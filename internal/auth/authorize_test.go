package auth

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/JonaWu05/UniEntry/entryauth"
	"github.com/JonaWu05/UniEntry/internal/config"
	"github.com/JonaWu05/UniEntry/internal/permission"
)

const controlBody = `{"app":"vigild","permission":"service.control"}`

// newAuthzAuth 建立測試用 Auth:boss 為 premission.json 的 owner 兼 operator、root 為另一位 owner、
// alice 為 accounts.json 的管理員(無 vigild 權限)、discord:123 為 ops 群組的 operator。
func newAuthzAuth(t *testing.T) *Auth {
	t.Helper()
	a, _ := newReloadAuth(t)
	return a
}

// newReloadAuth 同 newAuthzAuth,並回傳權限設定檔的路徑。
func newReloadAuth(t *testing.T) (*Auth, string) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("pw123456"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	accounts, err := LoadAccounts(write("accounts.json", fmt.Sprintf(
		`{"local":{"boss":%q,"alice":%q,"root":%q},"discord_allowed":[{"id":"123","label":"d"}],"admins":["local:alice"]}`, hash, hash, hash)))
	if err != nil {
		t.Fatal(err)
	}
	policy := write("premission.json", `{
  "users": [{"subject":"local:boss","name":"Boss","global_roles":["owner"],"app_roles":{"vigild":["operator"]}},
    {"subject":"local:root","name":"Root","global_roles":["owner"]}],
  "groups": {"ops":{"members":[{"subject":"discord:123","name":"d"},{"subject":"local:boss","name":"Boss"}],"app_roles":{"vigild":["operator"]}}},
  "apps": {"vigild":{"roles":{"viewer":{"permissions":["status.read"]},"operator":{"includes":["viewer"],"permissions":["service.control"]}}}}
}`)
	perms, err := permission.Load(policy)
	if err != nil {
		t.Fatal(err)
	}
	return New(&config.Config{JWTSecret: testSecret, JWTExpire: time.Hour}, accounts, perms, nil, nil), policy
}

func mustSign(t *testing.T, a *Auth, loginType, subject string) string {
	t.Helper()
	tok, err := a.SignJWT(subject, loginType, subject)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// authorize 經完整路由(含來源檢查)查詢一次。
func authorize(a *Auth, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/api/authorize", strings.NewReader(body))
	r.RemoteAddr = "172.24.15.10:5555"
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	a.AuthorizeRoutes(func(ip net.IP) bool { return ip.String() == "172.24.15.10" }).ServeHTTP(w, r)
	return w
}

func wantDeny(t *testing.T, name string, w *httptest.ResponseRecorder, code int, reason string) {
	t.Helper()
	want := fmt.Sprintf(`{"allowed":false,"reason":%q}`, reason)
	if w.Code != code || strings.TrimSpace(w.Body.String()) != want {
		t.Errorf("%s:應為 %d %s,得到 %d %s", name, code, want, w.Code, w.Body)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("%s:應帶 Cache-Control: no-store", name)
	}
}

func TestAuthorize_Allowed(t *testing.T) {
	a := newAuthzAuth(t)
	for subject, loginType := range map[string]string{"local:boss": "local", "discord:123": "discord"} {
		w := authorize(a, mustSign(t, a, loginType, subject), controlBody)
		want := fmt.Sprintf(`{"allowed":true,"app":"vigild","permission":"service.control","subject":%q}`, subject)
		if w.Code != 200 || strings.TrimSpace(w.Body.String()) != want {
			t.Errorf("%s 應允許,得到 %d %s", subject, w.Code, w.Body)
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Error("應帶 Cache-Control: no-store")
		}
	}
}

func TestAuthorize_Forbidden(t *testing.T) {
	a := newAuthzAuth(t)
	wantDeny(t, "無權限", authorize(a, mustSign(t, a, "local", "local:alice"), controlBody), 403, "forbidden")
	boss := mustSign(t, a, "local", "local:boss")
	for _, body := range []string{
		`{"app":"nope","permission":"service.control"}`,
		`{"app":"vigild","permission":"service.*"}`,
		`{"app":"vigild","permission":"SERVICE.CONTROL"}`,
	} {
		wantDeny(t, body, authorize(a, boss, body), 403, "forbidden")
	}
}

// JWT 內仍寫著權限,但目前的設定已移除 → 必須以目前設定為準。
func TestAuthorize_IgnoresPermissionsInJWT(t *testing.T) {
	a := newAuthzAuth(t)
	tok := mustSign(t, a, "discord", "discord:123")
	claims, _ := entryauth.ParseJWT(testSecret, tok)
	if len(claims.AppPermissions["vigild"]) == 0 {
		t.Fatal("前提:JWT 應含 vigild 權限")
	}
	if err := a.permissions.RemoveGroupMember("ops", "discord:123"); err != nil {
		t.Fatal(err)
	}
	wantDeny(t, "權限已移除", authorize(a, tok, controlBody), 403, "forbidden")

	// 反向:登入後才取得權限,不必重新登入即可通過
	alice := mustSign(t, a, "local", "local:alice")
	if err := a.permissions.AddGroupMember("ops", "local:alice", ""); err != nil {
		t.Fatal(err)
	}
	if w := authorize(a, alice, controlBody); w.Code != 200 {
		t.Errorf("新取得權限應立即生效,得到 %d", w.Code)
	}
}

func TestAuthorize_LoginRequired(t *testing.T) {
	a := newAuthzAuth(t)
	hash, _ := a.accounts.Lookup("boss")
	fp := a.credFingerprint("local:boss", hash)
	exp := time.Now().Add(time.Hour).Unix()
	sign := func(secret []byte, c jwt.MapClaims) string {
		s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, c).SignedString(secret)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	none, _ := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{"sub": "local:boss", "cred_fp": fp, "exp": exp}).
		SignedString(jwt.UnsafeAllowNoneSignatureType)
	cases := map[string]string{
		"沒有 token":      "",
		"亂填":            "bad.token.here",
		"密鑰不同":          sign([]byte("other"), jwt.MapClaims{"sub": "local:boss", "cred_fp": fp, "exp": exp}),
		"alg=none":      none,
		"已過期":           sign(testSecret, jwt.MapClaims{"sub": "local:boss", "cred_fp": fp, "exp": time.Now().Add(-time.Minute).Unix()}),
		"缺 exp":         sign(testSecret, jwt.MapClaims{"sub": "local:boss", "cred_fp": fp}),
		"缺 sub":         sign(testSecret, jwt.MapClaims{"username": "boss", "login_type": "local", "cred_fp": fp, "exp": exp}),
		"缺指紋":           sign(testSecret, jwt.MapClaims{"sub": "local:boss", "exp": exp}),
		"別人的指紋":         sign(testSecret, jwt.MapClaims{"sub": "local:alice", "cred_fp": fp, "exp": exp}),
		"未知前綴":          sign(testSecret, jwt.MapClaims{"sub": "svc:boss", "exp": exp}),
		"不在 Discord 名單": sign(testSecret, jwt.MapClaims{"sub": "discord:999", "exp": exp}),
	}
	for name, tok := range cases {
		wantDeny(t, name, authorize(a, tok, controlBody), 401, "login_required")
	}

	// 只在 cookie 帶有效 token:不接受
	r := httptest.NewRequest("POST", "/api/authorize", strings.NewReader(controlBody))
	r.RemoteAddr = "172.24.15.10:5555"
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(&http.Cookie{Name: entryauth.CookieName, Value: mustSign(t, a, "local", "local:boss")})
	w := httptest.NewRecorder()
	a.AuthorizeRoutes(func(net.IP) bool { return true }).ServeHTTP(w, r)
	wantDeny(t, "只有 cookie", w, 401, "login_required")
}

func TestAuthorize_BadRequest(t *testing.T) {
	a := newAuthzAuth(t)
	tok := mustSign(t, a, "local", "local:boss")
	for _, body := range []string{"", "x", "{}", `{"app":"vigild"}`, `{"permission":"service.control"}`,
		`{"app":"` + strings.Repeat("a", authorizeMaxBody) + `","permission":"x"}`} {
		w := authorize(a, tok, body)
		wantDeny(t, "內容錯誤", w, 400, "bad_request")
	}
	r := httptest.NewRequest("POST", "/api/authorize", strings.NewReader(controlBody))
	r.RemoteAddr = "172.24.15.10:5555"
	r.Header.Set("Content-Type", "text/plain")
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	a.AuthorizeRoutes(func(net.IP) bool { return true }).ServeHTTP(w, r)
	wantDeny(t, "Content-Type", w, 415, "bad_request")
}

func TestAuthorizeRoutes_SourceAndPaths(t *testing.T) {
	a := newAuthzAuth(t)
	h := a.AuthorizeRoutes(func(ip net.IP) bool { return ip.String() == "172.24.15.10" })
	do := func(method, path, remote string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(controlBody))
		r.RemoteAddr = remote
		r.Header.Set("X-Forwarded-For", "172.24.15.10")
		r.Header.Set("Authorization", "Bearer "+mustSign(t, a, "local", "local:boss"))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	wantDeny(t, "偽造 XFF", do("POST", "/api/authorize", "172.24.15.99:1"), 403, "source_not_allowed")
	if w := do("GET", "/api/authorize", "172.24.15.10:1"); w.Code != 405 {
		t.Errorf("GET 應回 405,得到 %d", w.Code)
	}
	for _, p := range []string{"/", "/login", "/api/login", "/api/verify", "/api/admin/overview", "/healthz"} {
		if w := do("POST", p, "172.24.15.10:1"); w.Code != 404 {
			t.Errorf("%s 不應在權限查詢埠提供,得到 %d", p, w.Code)
		}
	}
}

func TestAuthorize_RateLimit(t *testing.T) {
	a := newAuthzAuth(t)
	now := time.Now()
	a.authorizeLimit.now = func() time.Time { return now }
	boss, other := mustSign(t, a, "local", "local:boss"), mustSign(t, a, "discord", "discord:123")
	for i := 0; i < authorizeMaxPerWindow; i++ {
		authorize(a, "bad.token.here", controlBody) // 無效 token 不計入
		if w := authorize(a, boss, controlBody); w.Code != 200 {
			t.Fatalf("第 %d 次應允許,得到 %d", i+1, w.Code)
		}
	}
	now = now.Add(20 * time.Second)
	w := authorize(a, boss, controlBody)
	wantDeny(t, "超過上限", w, 429, "rate_limited")
	if got := w.Header().Get("Retry-After"); got != "40" {
		t.Errorf("Retry-After 應為 40,得到 %q", got)
	}
	if w := authorize(a, other, controlBody); w.Code != 200 {
		t.Errorf("他人不應受影響,得到 %d", w.Code)
	}
	now = now.Add(40 * time.Second)
	if w := authorize(a, boss, controlBody); w.Code != 200 {
		t.Errorf("視窗重置後應允許,得到 %d", w.Code)
	}
}

// withToken 以既有 token 呼叫受中介層保護的 handler。
func withToken(h http.HandlerFunc, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	entryauth.Middleware(testSecret, entryauth.Options{})(h).ServeHTTP(w, r)
	return w
}

func verifyCode(a *Auth, token string) int { return withToken(a.VerifyHandler, token, "").Code }

func TestDeletedOwner_LosesEverything(t *testing.T) {
	a := newAuthzAuth(t)
	boss, root := mustSign(t, a, "local", "local:boss"), mustSign(t, a, "local", "local:root")
	if w := withToken(a.OverviewHandler, boss, ""); w.Code != 200 {
		t.Fatalf("前提:owner 應可使用管理 API,得到 %d", w.Code)
	}
	if w := withToken(a.DeleteUserHandler, root, `{"username":"boss"}`); w.Code != 200 {
		t.Fatalf("刪除應成功:%s", w.Body)
	}

	if a.IsAdmin("local:boss") {
		t.Error("已刪除的 owner 不應是管理員")
	}
	if w := withToken(a.OverviewHandler, boss, ""); w.Code != 401 {
		t.Errorf("管理 API 應回 401,得到 %d", w.Code)
	}
	if w := withToken(a.CreateUserHandler, boss, `{"username":"boss","password":"x"}`); w.Code != 401 || a.accounts.HasUser("boss") {
		t.Errorf("不應能重建自己的帳號,得到 %d", w.Code)
	}
	if c := verifyCode(a, boss); c != 401 {
		t.Errorf("/api/verify 應回 401,得到 %d", c)
	}
	wantDeny(t, "authorize", authorize(a, boss, controlBody), 401, "login_required")

	// 權限設定已清理,且重讀檔案後仍是如此
	if err := a.permissions.Reload(); err != nil {
		t.Fatal(err)
	}
	if z := a.permissions.Resolve("local:boss"); len(z.GlobalRoles)+len(z.AppRoles) != 0 {
		t.Errorf("角色應已清除:%+v", z)
	}
	if !a.permissions.HasPermission("discord:123", "vigild", "service.control") {
		t.Error("不應影響其他群組成員")
	}

	// 重建同名帳號:舊 token 不得復活
	if w := withToken(a.CreateUserHandler, root, `{"username":"boss","password":"pw123456"}`); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if c := verifyCode(a, boss); c != 401 {
		t.Errorf("同名帳號重建後舊 token 應仍無效,得到 %d", c)
	}
}

// 檔案由人工編輯、未清理角色時,單靠帳號檢查也必須擋下。
func TestIsAdmin_RequiresExistingAccount(t *testing.T) {
	a := newAuthzAuth(t)
	if err := a.accounts.DeleteUser("boss"); err != nil {
		t.Fatal(err)
	}
	if len(a.permissions.Resolve("local:boss").GlobalRoles) == 0 {
		t.Fatal("前提:premission.json 應仍殘留 owner")
	}
	if a.IsAdmin("local:boss") {
		t.Error("帳號不存在時不應是管理員")
	}
}

func TestRemoveDiscord_PurgesPermissions(t *testing.T) {
	a := newAuthzAuth(t)
	tok, alice := mustSign(t, a, "discord", "discord:123"), mustSign(t, a, "local", "local:alice")
	if w := withToken(a.RemoveDiscordHandler, alice, `{"id":" 123 "}`); w.Code != 200 {
		t.Fatal(w.Body)
	}
	wantDeny(t, "已移出白名單", authorize(a, tok, controlBody), 401, "login_required")
	if verifyCode(a, tok) != 401 {
		t.Error("/api/verify 應回 401")
	}
	if a.permissions.HasPermission("discord:123", "vigild", "service.control") {
		t.Error("群組成員身分應已清除")
	}
}

// 權限設定無法更新時必須中止刪除,使管理員可以重試。
func TestDeleteUser_AbortsWhenPurgeFails(t *testing.T) {
	a := newAuthzAuth(t)
	bad := filepath.Join(t.TempDir(), "premission.json")
	if err := os.WriteFile(bad, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	perms, err := permission.Load(bad)
	if err != nil {
		t.Fatal(err)
	}
	a.permissions = perms
	if err := os.WriteFile(bad, []byte(`{壞掉`), 0o600); err != nil {
		t.Fatal(err)
	}
	if w := withToken(a.DeleteUserHandler, mustSign(t, a, "local", "local:alice"), `{"username":"boss"}`); w.Code != 500 {
		t.Errorf("應回 500,得到 %d", w.Code)
	}
	if !a.accounts.HasUser("boss") {
		t.Error("清理失敗時帳號不應被刪除")
	}
}

// issuedCookie 取出回應中換發的認證 cookie。
func issuedCookie(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == entryauth.CookieName && c.Value != "" {
			return c.Value
		}
	}
	t.Fatal("應換發認證 cookie")
	return ""
}

func TestPasswordChange_InvalidatesOldTokens(t *testing.T) {
	a := newAuthzAuth(t)
	old := mustSign(t, a, "local", "local:boss")
	// 改成同一組密碼也必須使舊 token 失效
	w := withToken(a.ChangeOwnPasswordHandler, old, `{"old_password":"pw123456","new_password":"pw123456"}`)
	if w.Code != 200 {
		t.Fatal(w.Body)
	}
	renewed := issuedCookie(t, w)
	wantDeny(t, "舊 token", authorize(a, old, controlBody), 401, "login_required")
	if verifyCode(a, old) != 401 || withToken(a.OverviewHandler, old, "").Code != 401 {
		t.Error("舊 token 應在 verify 與管理 API 失效")
	}
	if authorize(a, renewed, controlBody).Code != 200 || verifyCode(a, renewed) != 204 {
		t.Error("換發的 token 應有效")
	}

	// 管理員重設他人密碼:對方失效,且不得把對方的 cookie 發給管理員
	w = withToken(a.SetUserPasswordHandler, mustSign(t, a, "local", "local:root"), `{"username":"boss","password":"new45678"}`)
	if w.Code != 200 || len(w.Result().Cookies()) != 0 {
		t.Errorf("重設他人密碼不應換發 cookie,得到 %d", w.Code)
	}
	wantDeny(t, "被重設密碼", authorize(a, renewed, controlBody), 401, "login_required")

	// 管理員重設自己的密碼:換發 cookie
	w = withToken(a.SetUserPasswordHandler, mustSign(t, a, "local", "local:alice"), `{"username":"alice","password":"new45678"}`)
	if withToken(a.OverviewHandler, issuedCookie(t, w), "").Code != 200 {
		t.Error("換發的 cookie 應可繼續使用管理 API")
	}
}

// 升級前簽發、不帶指紋的 token:verify 放行至到期,管理 API 須重新登入。
func TestLegacyToken(t *testing.T) {
	a := newAuthzAuth(t)
	c := entryauth.NewClaims("alice", "local", "local:alice", time.Hour)
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, c).SignedString(testSecret)
	if err != nil {
		t.Fatal(err)
	}
	if got := verifyCode(a, tok); got != 204 {
		t.Errorf("verify 應放行,得到 %d", got)
	}
	if got := withToken(a.OverviewHandler, tok, "").Code; got != 401 {
		t.Errorf("管理 API 應要求重新登入,得到 %d", got)
	}
	if err := a.accounts.DeleteUser("alice"); err != nil {
		t.Fatal(err)
	}
	if got := verifyCode(a, tok); got != 401 {
		t.Errorf("帳號刪除後 verify 應回 401,得到 %d", got)
	}
}
