package entryauth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var secret = []byte("test-secret")

// signToken 以指定有效期簽出一組測試 token。
func signToken(t *testing.T, expire time.Duration) string {
	t.Helper()
	claims := NewClaims("alice", "local", "local:alice", expire)
	s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(secret)
	if err != nil {
		t.Fatalf("簽發失敗: %v", err)
	}
	return s
}

func TestParseJWT_RoundTrip(t *testing.T) {
	claims, err := ParseJWT(secret, signToken(t, time.Hour))
	if err != nil {
		t.Fatalf("ParseJWT: %v", err)
	}
	if claims.Username != "alice" || claims.LoginType != "local" || SubjectFromClaims(claims) != "local:alice" {
		t.Errorf("claims 內容錯誤: %+v", claims)
	}
}

func TestParseJWT_Expired(t *testing.T) {
	if _, err := ParseJWT(secret, signToken(t, -time.Minute)); err == nil {
		t.Fatal("過期 token 應驗證失敗")
	}
}

func TestParseJWT_WrongSecret(t *testing.T) {
	if _, err := ParseJWT([]byte("other-secret"), signToken(t, time.Hour)); err == nil {
		t.Fatal("錯誤密鑰簽的 token 應驗證失敗")
	}
}

func TestParseJWT_RejectsAlgNone(t *testing.T) {
	claims := NewClaims("alice", "local", "local:alice", time.Hour)
	tok, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatalf("產生 none token 失敗: %v", err)
	}
	if _, err := ParseJWT(secret, tok); err == nil {
		t.Fatal("alg=none 的 token 應被拒絕")
	}
}

func TestSubjectFromClaims_LegacyFallback(t *testing.T) {
	// 舊 token 沒有 sub 欄位時,退回 login_type:username
	c := &Claims{Username: "bob", LoginType: "discord"}
	if got := SubjectFromClaims(c); got != "discord:bob" {
		t.Errorf("退化 subject 應為 discord:bob,得到 %s", got)
	}
}

func TestExtractToken_Priority(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	if ExtractToken(r) != "" {
		t.Error("無 token 時應回空字串")
	}

	r.AddCookie(&http.Cookie{Name: CookieName, Value: "cookie-token"})
	if got := ExtractToken(r); got != "cookie-token" {
		t.Errorf("應讀到 cookie token,得到 %q", got)
	}

	// Authorization: Bearer(明確給的)優先於 cookie(環境帶的)
	r.Header.Set("Authorization", "Bearer header-token")
	if got := ExtractToken(r); got != "header-token" {
		t.Errorf("Bearer 應優先於 cookie,得到 %q", got)
	}
}

func TestMiddleware_JSON401(t *testing.T) {
	h := Middleware(secret, Options{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("驗證失敗不應進入 handler")
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/x", nil))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("應回 401,得到 %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Errorf("預設失敗回應應為 JSON,得到 %s", ct)
	}
}

func TestMiddleware_RedirectToLogin(t *testing.T) {
	h := Middleware(secret, Options{Unauthorized: RedirectTo("/login")})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("驗證失敗不應進入 handler")
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/tools?a=b", nil))
	if w.Code != http.StatusFound {
		t.Fatalf("應回 302,得到 %d", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/login?redirect=%2Ftools%3Fa%3Db" {
		t.Errorf("導向網址錯誤: %s", loc)
	}
}

func TestMiddleware_RedirectToPortal_CrossService(t *testing.T) {
	// 其他服務(如 muCast)把未登入者導向 Portal:loginURL 是絕對網址,
	// redirect 參數必須帶本服務的絕對網址(否則會被解析到 Portal host 底下)。
	h := Middleware(secret, Options{Unauthorized: RedirectTo("http://portal:8081/login")})(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("不應進入 handler") }))
	r := httptest.NewRequest("GET", "http://mucast:8000/radio?ch=1", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusFound {
		t.Fatalf("應回 302,得到 %d", w.Code)
	}
	want := "http://portal:8081/login?redirect=" + "http%3A%2F%2Fmucast%3A8000%2Fradio%3Fch%3D1"
	if loc := w.Header().Get("Location"); loc != want {
		t.Errorf("導向網址錯誤:\n got %s\nwant %s", loc, want)
	}
}

func TestMiddleware_RedirectToPortal_BehindTLSProxy(t *testing.T) {
	// 反向代理/隧道終止 TLS 時 r.TLS 為 nil,redirect 的 scheme 需以
	// X-Forwarded-Proto 為準,否則組出 http:// 網址、對不上白名單的 https://。
	h := Middleware(secret, Options{Unauthorized: RedirectTo("https://portal.example.com/login")})(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("不應進入 handler") }))
	r := httptest.NewRequest("GET", "http://mucast.example.com/radio", nil)
	r.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusFound {
		t.Fatalf("應回 302,得到 %d", w.Code)
	}
	want := "https://portal.example.com/login?redirect=" + "https%3A%2F%2Fmucast.example.com%2Fradio"
	if loc := w.Header().Get("Location"); loc != want {
		t.Errorf("導向網址錯誤:\n got %s\nwant %s", loc, want)
	}
}

func TestMiddleware_PassesIdentity(t *testing.T) {
	var got Identity
	h := Middleware(secret, Options{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := FromContext(r.Context())
		if !ok {
			t.Error("context 應含 Identity")
		}
		got = id
	}))
	r := httptest.NewRequest("GET", "/api/me", nil)
	r.AddCookie(&http.Cookie{Name: CookieName, Value: signToken(t, time.Hour)})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("有效 token 應放行,得到 %d", w.Code)
	}
	if got.Subject != "local:alice" || got.Username != "alice" || got.LoginType != "local" {
		t.Errorf("Identity 錯誤: %+v", got)
	}
	if got.ExpiresAt.IsZero() {
		t.Error("Identity 應帶出 token 到期時間")
	}
}

func TestClaimsWithAuthz_RoundTripAndHelpers(t *testing.T) {
	claims := NewClaimsWithAuthz("Jona", "local", "local:jona",
		[]string{"owner"},
		map[string][]string{"mucast": {"admin"}},
		map[string][]string{"mucast": {"stream.listen"}},
		time.Hour,
	)
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(secret)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseJWT(secret, tok)
	if err != nil {
		t.Fatalf("ParseJWT: %v", err)
	}
	if parsed.Username != "Jona" || parsed.GlobalRoles[0] != "owner" {
		t.Fatalf("claims authz round trip failed: %#v", parsed)
	}
	id := Identity{
		GlobalRoles:    parsed.GlobalRoles,
		AppRoles:       parsed.AppRoles,
		AppPermissions: parsed.AppPermissions,
	}
	if !id.HasGlobalRole("owner") || !id.HasAppRole("mucast", "admin") || !id.HasAppPermission("mucast", "stream.listen") {
		t.Fatalf("helpers should see authz: %#v", id)
	}
	if id.HasAppPermission("docnest", "pages.write") {
		t.Fatal("unexpected permission should be false")
	}
}

func TestMiddleware_PassesAuthzIdentity(t *testing.T) {
	claims := NewClaimsWithAuthz("Jona", "local", "local:jona",
		[]string{"admin"},
		map[string][]string{"docnest": {"editor"}},
		map[string][]string{"docnest": {"pages.write"}},
		time.Hour,
	)
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(secret)
	if err != nil {
		t.Fatal(err)
	}
	var got Identity
	h := Middleware(secret, Options{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = FromContext(r.Context())
	}))
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("valid token should pass, got %d", w.Code)
	}
	if !got.HasGlobalRole("admin") || !got.HasAppRole("docnest", "editor") || !got.HasAppPermission("docnest", "pages.write") {
		t.Fatalf("Identity missing authz: %#v", got)
	}
}
