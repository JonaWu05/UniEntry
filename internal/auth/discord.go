package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"
)

// oauth cookie 名稱與有效期:state 防 CSRF、redirect 保存登入後導回目標;
// 皆限定 callback 路徑、10 分鐘有效,callback 處理完即清除。
const (
	oauthStateCookie    = "oauth_state"
	oauthRedirectCookie = "oauth_redirect"
	oauthCookiePath     = "/auth/discord/callback"
	oauthCookieMaxAge   = 600
)

// randomState 產生一段隨機字串,作為 OAuth2 的 state 參數以防 CSRF。
func randomState() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// setOAuthCookie 種下 OAuth 流程用的短效 cookie(HttpOnly、限定 callback 路徑)。
func (a *Auth) setOAuthCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		MaxAge:   maxAge,
		Path:     oauthCookiePath,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   a.cfg.CookieSecure,
	})
}

// DiscordAuthHandler 處理 GET /auth/discord:產生帶 state 的授權 URL 並導向 Discord。
// ?redirect= 參數(登入後導回目標)sanitize 後存入短效 cookie,供 callback 使用。
func (a *Auth) DiscordAuthHandler(w http.ResponseWriter, r *http.Request) {
	if a.cfg.Discord == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "尚未設定 Discord OAuth"})
		return
	}

	state, err := randomState()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "產生 state 失敗"})
		return
	}

	a.setOAuthCookie(w, oauthStateCookie, state, oauthCookieMaxAge)
	if redirect := a.sanitizeRedirect(r.URL.Query().Get("redirect")); redirect != "/" {
		a.setOAuthCookie(w, oauthRedirectCookie, redirect, oauthCookieMaxAge)
	}
	http.Redirect(w, r, a.cfg.Discord.AuthCodeURL(state), http.StatusFound)
}

// DiscordCallbackHandler 處理 GET /auth/discord/callback:
// 驗證 state → 用 code 換 token → 取使用者資料 → 白名單檢查 → 簽發 JWT、
// 種認證 cookie 並導回原網頁(cookie 中 sanitize 過的 redirect,預設 /)。
func (a *Auth) DiscordCallbackHandler(w http.ResponseWriter, r *http.Request) {
	if a.cfg.Discord == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "尚未設定 Discord OAuth"})
		return
	}

	// 1) CSRF 防護:URL 的 state 必須與 cookie 中的 state 一致
	stateParam := r.URL.Query().Get("state")
	stateCookie, err := r.Cookie(oauthStateCookie)
	if err != nil || stateParam == "" || stateParam != stateCookie.Value {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "state 驗證失敗(可能為 CSRF 攻擊或授權逾時)"})
		return
	}
	a.setOAuthCookie(w, oauthStateCookie, "", -1)

	// 登入後導回目標:讀出即清除;再 sanitize 一次(cookie 值不可盡信)。
	redirect := "/"
	if c, err := r.Cookie(oauthRedirectCookie); err == nil {
		redirect = a.sanitizeRedirect(c.Value)
		a.setOAuthCookie(w, oauthRedirectCookie, "", -1)
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少 code 參數"})
		return
	}

	// 2) 用 code 向 Discord 換取 access token(限時 10 秒)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	oauthToken, err := a.cfg.Discord.Exchange(ctx, code)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "向 Discord 換取 token 失敗:" + err.Error()})
		return
	}

	// 3) 用 access token 取得使用者資料
	client := a.cfg.Discord.Client(ctx, oauthToken)
	resp, err := client.Get("https://discord.com/api/users/@me")
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "呼叫 Discord API 失敗:" + err.Error()})
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "Discord API 回應異常(狀態碼 " + resp.Status + ")"})
		return
	}

	var du struct {
		ID       string `json:"id"`
		Username string `json:"username"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&du); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "解析 Discord 使用者資料失敗"})
		return
	}

	// 4) 白名單檢查:只有名單內的 Discord User ID 可登入
	if !a.accounts.IsDiscordAllowed(du.ID) {
		slog.Warn("Discord 登入被拒(未授權)", "id", du.ID, "username", du.Username, "ip", a.clientIP(r))
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "此 Discord 帳號未被授權使用本系統"})
		return
	}

	// 5) 簽發 JWT:顯示名稱用 username,但授權身分鍵用穩定且唯一的 Discord ID
	jwtStr, err := a.SignJWT(du.Username, "discord", "discord:"+du.ID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "簽發 token 失敗"})
		return
	}
	// 顯示備註自動補洞:若該 ID 尚無備註,記下其當下 Discord 用戶名供管理面板辨識。
	// 手動備註優先、僅在空時寫一次;失敗不影響登入。
	if err := a.accounts.NoteDiscordLogin(du.ID, du.Username); err != nil {
		slog.Warn("記錄 Discord 顯示名稱失敗", "id", du.ID, "err", err)
	}
	// 權限設定裡若有這個 subject 的空白 name 欄位,一併補上其 Discord 名稱。
	if a.permissions != nil {
		if err := a.permissions.NoteLogin("discord:"+du.ID, du.Username); err != nil {
			slog.Warn("記錄 Discord 名稱到權限設定失敗", "id", du.ID, "err", err)
		}
	}
	slog.Info("登入成功", "user", du.Username, "type", "discord", "id", du.ID, "ip", a.clientIP(r))

	a.setAuthCookie(w, jwtStr)
	http.Redirect(w, r, redirect, http.StatusFound)
}
