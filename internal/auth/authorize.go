package auth

import (
	"encoding/json"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/JonaWu05/UniEntry/entryauth"
)

const (
	authorizeMaxPerWindow = 30
	authorizeWindow       = time.Minute
	authorizeMaxBody      = 4 << 10
)

// denyAuthorize 輸出拒絕回應;reason 供呼叫端顯示與除錯。
func denyAuthorize(w http.ResponseWriter, status int, reason string) {
	writeJSON(w, status, map[string]any{"allowed": false, "reason": reason})
}

// AuthorizeRoutes 組出內部權限查詢埠的完整路由,只含 POST /api/authorize。
// allowSource 以 TCP 來源 IP 判斷呼叫端是否在允許清單內,不採信 X-Forwarded-For。
func (a *Auth) AuthorizeRoutes(allowSource func(net.IP) bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/authorize", a.AuthorizeHandler)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || !allowSource(net.ParseIP(host)) {
			slog.Warn("權限查詢來源不在允許清單", "ip", r.RemoteAddr)
			denyAuthorize(w, http.StatusForbidden, "source_not_allowed")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// AuthorizeHandler 處理 POST /api/authorize:以使用者的 JWT 查詢其「目前」是否具備某 app 的某權限。
// JWT 只用來辨識身分,其中的 roles / permissions 一律不採用;帳號與權限每次都查當下快照。
// 只接受 Authorization: Bearer,不讀 cookie。
func (a *Auth) AuthorizeHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := a.bearerIdentity(r)
	if !ok || !a.SessionCurrent(id) {
		denyAuthorize(w, http.StatusUnauthorized, "login_required")
		return
	}
	// 身分確認後才計數:無效 token 不佔用他人額度,key 數量也以現有帳號為上限。
	if ok, wait := a.authorizeLimit.allow(id.Subject); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		slog.Warn("權限查詢被限流", "subject", id.Subject)
		denyAuthorize(w, http.StatusTooManyRequests, "rate_limited")
		return
	}

	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if !strings.HasPrefix(ct, "application/json") {
		denyAuthorize(w, http.StatusUnsupportedMediaType, "bad_request")
		return
	}
	var req struct {
		App        string `json:"app"`
		Permission string `json:"permission"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, authorizeMaxBody)).Decode(&req); err != nil ||
		req.App == "" || req.Permission == "" {
		denyAuthorize(w, http.StatusBadRequest, "bad_request")
		return
	}

	allowed := a.permissions != nil && a.permissions.HasPermission(id.Subject, req.App, req.Permission)
	slog.Info("權限查詢", "subject", id.Subject, "app", req.App, "permission", req.Permission, "allowed", allowed)
	if !allowed {
		denyAuthorize(w, http.StatusForbidden, "forbidden")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"allowed":    true,
		"subject":    id.Subject,
		"app":        req.App,
		"permission": req.Permission,
	})
}

// bearerIdentity 自 Authorization: Bearer 取出並驗證 JWT。缺少 sub 的舊 token 不接受,
// 不以 username 推導身分。
func (a *Auth) bearerIdentity(r *http.Request) (entryauth.Identity, bool) {
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return entryauth.Identity{}, false
	}
	claims, err := entryauth.ParseJWT(a.cfg.JWTSecret, strings.TrimSpace(raw))
	if err != nil || claims.Subject == "" || claims.ExpiresAt == nil {
		return entryauth.Identity{}, false
	}
	return entryauth.Identity{
		Subject:   claims.Subject,
		LoginType: claims.LoginType,
		CredFP:    claims.CredFP,
		ExpiresAt: claims.ExpiresAt.Time,
	}, true
}
