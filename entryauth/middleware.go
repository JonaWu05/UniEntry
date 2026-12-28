package entryauth

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// Identity 為驗證通過後放入 request context 的登入者身分。
type Identity struct {
	Username       string              // 顯示名稱
	LoginType      string              // "local" | "discord"
	Subject        string              // 穩定身分鍵:local:<帳號> / discord:<ID>
	GlobalRoles    []string            // 全域角色
	AppRoles       map[string][]string // app id -> roles
	AppPermissions map[string][]string // app id -> expanded permissions
	ExpiresAt      time.Time           // token 到期時間;舊 token 無 exp 時為 zero value
	CredFP         string              // 密碼指紋,供簽發端判斷 token 是否已因改密碼失效
}

// HasGlobalRole 判斷登入者是否具備指定全域角色。
func (id Identity) HasGlobalRole(role string) bool {
	return hasString(id.GlobalRoles, role)
}

// HasAppRole 判斷登入者是否在指定 app 具備指定角色。
func (id Identity) HasAppRole(app, role string) bool {
	return hasString(id.AppRoles[app], role)
}

// HasAppPermission 判斷登入者是否在指定 app 具備指定權限。
func (id Identity) HasAppPermission(app, permission string) bool {
	return hasString(id.AppPermissions[app], permission)
}

func hasString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

// ctxKey 為 context key 的私有型別,避免與其他套件的 key 相撞。
type ctxKey struct{}

// FromContext 取出 Middleware 放入的登入者身分;ok 為 false 代表請求未經驗證。
func FromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(ctxKey{}).(Identity)
	return id, ok
}

// Options 控制 Middleware 驗證失敗時的行為。
type Options struct {
	// Unauthorized 為驗證失敗時的處理;nil 時回 401 JSON。
	// 頁面路由可用 RedirectTo 改為導向登入頁。
	Unauthorized http.HandlerFunc
}

// RedirectTo 產生「導向登入頁」的驗證失敗處理:302 至 loginURL 並帶上
// ?redirect=<原請求網址>,登入成功後由 Portal 導回。
// loginURL 為絕對網址(跨服務指向 Portal)時,redirect 帶本服務的絕對網址,
// 否則會被解析到 Portal 的 host 底下;該網址須通過 Portal 的導回白名單(apps.yaml)。
func RedirectTo(loginURL string) http.HandlerFunc {
	crossService := false
	if u, err := url.Parse(loginURL); err == nil && u.Host != "" {
		crossService = true
	}
	return func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.RequestURI()
		if crossService {
			// 反向代理/隧道終止 TLS 時 r.TLS 為 nil,以 X-Forwarded-Proto 為準
			// (代理需設定此標頭),否則導回網址會變 http:// 而對不上白名單。
			scheme := "http"
			if proto := r.Header.Get("X-Forwarded-Proto"); proto == "https" {
				scheme = "https"
			} else if r.TLS != nil {
				scheme = "https"
			}
			target = scheme + "://" + r.Host + target
		}
		sep := "?"
		if u, err := url.Parse(loginURL); err == nil && u.RawQuery != "" {
			sep = "&"
		}
		http.Redirect(w, r, loginURL+sep+"redirect="+url.QueryEscape(target), http.StatusFound)
	}
}

// unauthorizedJSON 為預設的驗證失敗回應(401 + JSON)。
func unauthorizedJSON(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"缺少認證 token 或 token 無效"}`))
}

// Middleware 建立 JWT 驗證中介層:自 Authorization: Bearer 或認證 cookie 取出 token,
// 驗證通過時把 Identity 放入 request context(以 FromContext 取用),失敗時依 Options 處理。
func Middleware(secret []byte, opts Options) func(http.Handler) http.Handler {
	onFail := opts.Unauthorized
	if onFail == nil {
		onFail = unauthorizedJSON
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tokenStr := ExtractToken(r)
			if tokenStr == "" {
				onFail(w, r)
				return
			}
			claims, err := ParseJWT(secret, tokenStr)
			if err != nil {
				onFail(w, r)
				return
			}
			id := Identity{
				Username:       claims.Username,
				LoginType:      claims.LoginType,
				Subject:        SubjectFromClaims(claims),
				GlobalRoles:    cloneList(claims.GlobalRoles),
				AppRoles:       cloneMapList(claims.AppRoles),
				AppPermissions: cloneMapList(claims.AppPermissions),
				CredFP:         claims.CredFP,
			}
			if claims.ExpiresAt != nil {
				id.ExpiresAt = claims.ExpiresAt.Time
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, id)))
		})
	}
}
