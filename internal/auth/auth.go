// Package auth 處理登入驗證:JWT 簽發、登入限流、Local/Discord 登入、
// /api/verify 與帳號管理 API。驗證的共用邏輯(ParseJWT / Middleware)在
// 頂層 entryauth 套件,本套件負責簽發與帳號管理。
package auth

import (
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/JonaWu05/UniEntry/entryauth"
	"github.com/JonaWu05/UniEntry/internal/config"
	"github.com/JonaWu05/UniEntry/internal/permission"
)

// ===== 登入速率限制(per-IP,防暴力破解)=====
const (
	loginMaxFailures = 10
	loginWindow      = 15 * time.Minute

	// 自助改密碼的嘗試上限(per-subject,成功與失敗都計)
	passwordMaxPerWindow = 10
	passwordWindow       = 15 * time.Minute
)

type loginAttempt struct {
	failures int
	resetAt  time.Time
}

// Auth 綁定設定與帳號設定,並持有登入限流狀態。
type Auth struct {
	cfg         *config.Config
	accounts    *Accounts
	permissions *permission.Registry

	// reloadApps 為管理員「重載設定」時一併重載工具清單的掛鉤(由 main 注入,
	// 避免本套件依賴 internal/apps);nil 表示不重載。
	reloadApps func() error

	// appURLs 回傳工具清單上所有已登記的服務網址(由 main 注入),
	// 作為登入後導回絕對網址的白名單;nil 表示只接受站內相對路徑。
	appURLs func() []string

	loginMu       sync.Mutex
	loginAttempts map[string]*loginAttempt

	authorizeLimit *rateLimiter // /api/authorize 的 per-subject 限流
	passwordLimit  *rateLimiter // 自助改密碼的 per-subject 限流
}

// New 建立 Auth;需要設定(JWT/Discord)、帳號設定(可熱重載)、
// 工具清單重載掛鉤(供 /api/admin/reload 一併重載 apps.yaml,可為 nil)
// 與已登記服務網址(供跨服務登入導回白名單,可為 nil)。
func New(cfg *config.Config, accounts *Accounts, permissions *permission.Registry, reloadApps func() error, appURLs func() []string) *Auth {
	return &Auth{
		cfg: cfg, accounts: accounts, permissions: permissions, reloadApps: reloadApps, appURLs: appURLs,
		loginAttempts:  map[string]*loginAttempt{},
		authorizeLimit: newRateLimiter(authorizeMaxPerWindow, authorizeWindow),
		passwordLimit:  newRateLimiter(passwordMaxPerWindow, passwordWindow),
	}
}

// IsAdmin 判斷 subject 是否為管理員(供 main 組裝頁面守門)。
// 帳號已不存在時一律 false,不論 premission.json 或 admins 是否仍有其項目。
func (a *Auth) IsAdmin(subject string) bool {
	if _, exists := a.credential(subject); !exists {
		return false
	}
	if a.permissions != nil {
		authz := a.permissions.Resolve(subject)
		for _, role := range authz.GlobalRoles {
			if role == "owner" || role == "admin" {
				return true
			}
		}
	}
	return a.accounts.IsAdmin(subject)
}

// ===== JWT 簽發(驗證統一走 entryauth)=====

// SignJWT 以指定的顯示名稱、登入方式與穩定身分鍵簽發一組 HS256 JWT。
// Claims 型別與 entryauth 共用,確保簽發與驗證一致。
func (a *Auth) SignJWT(username, loginType, subject string) (string, error) {
	fp, _ := a.credential(subject)
	return a.signJWT(username, loginType, subject, fp)
}

// signJWT 同 SignJWT,但由呼叫端指定密碼指紋。以密碼登入時須傳入「實際驗過的那份 hash」
// 的指紋,避免驗證與簽發之間密碼剛好被改,使舊密碼換到新指紋。
func (a *Auth) signJWT(username, loginType, subject, credFP string) (string, error) {
	displayName := username
	var globalRoles []string
	var appRoles map[string][]string
	var appPermissions map[string][]string
	if a.permissions != nil {
		authz := a.permissions.Resolve(subject)
		if authz.Name != "" {
			displayName = authz.Name
		}
		globalRoles = authz.GlobalRoles
		appRoles = authz.AppRoles
		appPermissions = authz.AppPermissions
	}
	claims := entryauth.NewClaimsWithAuthz(displayName, loginType, subject, globalRoles, appRoles, appPermissions, a.cfg.JWTExpire)
	claims.CredFP = credFP
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(a.cfg.JWTSecret)
}

// ===== 認證 cookie =====

// setAuthCookie 種下認證 cookie(內容為 JWT)。
// path=/ 讓同 host 的其他 port / 子路徑服務都收得到;
// SameSite=Lax:同站導覽與直接開網址/書籤的 top-level GET 會帶上,跨站非 GET 不帶。
func (a *Auth) setAuthCookie(w http.ResponseWriter, token string) {
	c := a.authCookie(token, int(a.cfg.JWTExpire.Seconds()))
	http.SetCookie(w, &c)
}

// authCookie 建立認證 cookie。CookieDomain 留空時為 host-only;有設定時可跨同父網域子服務共享。
func (a *Auth) authCookie(value string, maxAge int) http.Cookie {
	c := http.Cookie{
		Name:     entryauth.CookieName,
		Value:    value,
		MaxAge:   maxAge,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   a.cfg.CookieSecure,
	}
	if a.cfg.CookieDomain != "" {
		c.Domain = a.cfg.CookieDomain
	}
	return c
}

// clearAuthCookie 清除認證 cookie(登出時呼叫;HttpOnly cookie 前端 JS 無法自行刪除)。
func (a *Auth) clearAuthCookie(w http.ResponseWriter) {
	c := a.authCookie("", -1)
	http.SetCookie(w, &c)
}

// ===== 登入限流 =====

// loginBlocked 判斷某 IP 是否因連續登入失敗達上限、且仍在封鎖視窗內。
func (a *Auth) loginBlocked(ip string) bool {
	a.loginMu.Lock()
	defer a.loginMu.Unlock()
	at := a.loginAttempts[ip]
	if at == nil || time.Now().After(at.resetAt) {
		return false
	}
	return at.failures >= loginMaxFailures
}

// recordLoginFailure 累計某 IP 的登入失敗次數(視窗過期則重新計);紀錄偏多時機會式清掉已過期項目。
func (a *Auth) recordLoginFailure(ip string) {
	a.loginMu.Lock()
	defer a.loginMu.Unlock()
	now := time.Now()
	at := a.loginAttempts[ip]
	if at == nil || now.After(at.resetAt) {
		at = &loginAttempt{resetAt: now.Add(loginWindow)}
		a.loginAttempts[ip] = at
	}
	at.failures++
	// 機會式清理:紀錄數偏多時掃掉所有已過期項目
	if len(a.loginAttempts) > 256 {
		for k, v := range a.loginAttempts {
			if now.After(v.resetAt) {
				delete(a.loginAttempts, k)
			}
		}
	}
}

// resetLoginFailures 清除某 IP 的登入失敗紀錄(登入成功後呼叫)。
func (a *Auth) resetLoginFailures(ip string) {
	a.loginMu.Lock()
	defer a.loginMu.Unlock()
	delete(a.loginAttempts, ip)
}

// ===== Handlers =====

// LoginHandler 處理 POST /api/login:比對本地帳號(bcrypt),成功則簽發 JWT 並種 cookie。
// 回應含 sanitize 後的 redirect(前端登入成功後導回原網頁)。
func (a *Auth) LoginHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Redirect string `json:"redirect"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}

	ip := a.clientIP(r)
	if a.loginBlocked(ip) {
		slog.Warn("登入被限流", "user", req.Username, "ip", ip)
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "登入嘗試次數過多,請稍後再試"})
		return
	}

	hash, ok := a.accounts.Lookup(req.Username)
	// 帳號不存在或密碼錯誤都回傳相同訊息,避免洩漏帳號是否存在
	if !ok || !checkPassword(hash, req.Password) {
		a.recordLoginFailure(ip)
		slog.Warn("登入失敗", "user", req.Username, "ip", ip)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "帳號或密碼錯誤"})
		return
	}

	subject := localPrefix + req.Username
	token, err := a.signJWT(req.Username, "local", subject, a.credFingerprint(subject, hash))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "簽發 token 失敗"})
		return
	}

	a.resetLoginFailures(ip)
	// 權限設定裡若有這個 subject 的空白 name 欄位,一併補上其帳號名稱。
	if a.permissions != nil {
		if err := a.permissions.NoteLogin("local:"+req.Username, req.Username); err != nil {
			slog.Warn("記錄名稱到權限設定失敗", "user", req.Username, "err", err)
		}
	}
	slog.Info("登入成功", "user", req.Username, "type", "local", "ip", ip)
	a.setAuthCookie(w, token)
	writeJSON(w, http.StatusOK, map[string]any{
		"token":      token,
		"username":   req.Username,
		"login_type": "local",
		"redirect":   a.sanitizeRedirect(req.Redirect),
	})
}

// LogoutHandler 處理 POST /api/logout:清除認證 cookie。
func (a *Auth) LogoutHandler(w http.ResponseWriter, r *http.Request) {
	a.clearAuthCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// VerifyHandler 處理 GET /api/verify:讀 Authorization: Bearer 或認證 cookie → 驗 JWT →
// 有效回 204 並附 X-Auth-* header,無效回 401。供反向代理 forward_auth / auth_request 使用。
// 帳號已不存在或密碼已更改的 token 視為無效;不帶指紋的舊 token 只檢查帳號是否存在。
func (a *Auth) VerifyHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	tokenStr := entryauth.ExtractToken(r)
	if tokenStr == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	claims, err := entryauth.ParseJWT(a.cfg.JWTSecret, tokenStr)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	subject := entryauth.SubjectFromClaims(claims)
	if !a.sessionUsable(subject, claims.CredFP) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.Header().Set("X-Auth-User", claims.Username)
	w.Header().Set("X-Auth-Subject", subject)
	w.Header().Set("X-Auth-Login-Type", claims.LoginType)
	w.WriteHeader(http.StatusNoContent)
}

// MeHandler 處理 GET /api/me:回傳登入者資訊與 JWT 中已展開的授權 claims(需經 entryauth.Middleware)。
func (a *Auth) MeHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := entryauth.FromContext(r.Context())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未登入"})
		return
	}
	var expiresAt any
	if !id.ExpiresAt.IsZero() {
		expiresAt = id.ExpiresAt.Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"username":         id.Username,
		"login_type":       id.LoginType,
		"subject":          id.Subject,
		"is_admin":         a.IsAdmin(id.Subject),
		"global_roles":     id.GlobalRoles,
		"app_roles":        id.AppRoles,
		"app_permissions":  id.AppPermissions,
		"token_expires_at": expiresAt,
		"cookie": map[string]any{
			"name":      entryauth.CookieName,
			"domain":    a.cfg.CookieDomain,
			"host_only": a.cfg.CookieDomain == "",
			"secure":    a.cfg.CookieSecure,
			"same_site": "Lax",
		},
	})
}

// ChangeOwnPasswordHandler 處理 POST /api/me/password:登入者自助修改自己的密碼(僅本地帳號)。
// 需驗舊密碼。Discord 登入者無密碼,一律拒絕。
// 改密碼會使既有 token 的指紋失效,故成功後為目前的瀏覽器換發新 cookie。
func (a *Auth) ChangeOwnPasswordHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := entryauth.FromContext(r.Context())
	localUser, isLocal := strings.CutPrefix(id.Subject, "local:")
	if !ok || id.LoginType != "local" || !isLocal || localUser == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "僅本地帳號可修改密碼"})
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	// 比對舊密碼前先計數,避免持有 cookie 的人無限次猜測密碼
	if ok, wait := a.passwordLimit.allow(id.Subject); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		slog.Warn("修改密碼被限流", "subject", id.Subject)
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "嘗試次數過多,請稍後再試"})
		return
	}
	hash, ok := a.accounts.Lookup(localUser)
	if !ok || !checkPassword(hash, req.OldPassword) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "舊密碼錯誤"})
		return
	}
	newHash, err := HashPassword(req.NewPassword)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if err := a.accounts.SetPassword(localUser, newHash); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	slog.Info("使用者自助修改密碼", "user", id.Username)
	a.renewCookie(w, localUser, newHash)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}
