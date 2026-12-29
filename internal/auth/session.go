package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"log/slog"
	"net/http"
	"strings"

	"github.com/JonaWu05/UniEntry/entryauth"
)

// subject 身分鍵的命名空間前綴。
const (
	localPrefix   = "local:"
	discordPrefix = "discord:"
)

// credFingerprint 計算本地帳號的密碼指紋:HMAC(JWTSecret, 用途標記 + subject + bcrypt hash)。
// bcrypt 每次產生都用新的 salt,故改密碼(含改回同一組)或刪除後重建同名帳號,指紋都會改變。
func (a *Auth) credFingerprint(subject, hash string) string {
	m := hmac.New(sha256.New, a.cfg.JWTSecret)
	m.Write([]byte("unientry:cred_fp:v1\x00" + subject + "\x00" + hash))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16])
}

// credential 查詢 subject 對應的帳號現況。exists 為 false 代表帳號已不存在
// (本地帳號被刪、Discord ID 不在白名單、或身分鍵格式不明);
// fp 為目前的密碼指紋,Discord 帳號沒有密碼,固定為空字串。
func (a *Auth) credential(subject string) (fp string, exists bool) {
	if name, ok := strings.CutPrefix(subject, localPrefix); ok {
		hash, ok := a.accounts.Lookup(name)
		if !ok {
			return "", false
		}
		return a.credFingerprint(subject, hash), true
	}
	if id, ok := strings.CutPrefix(subject, discordPrefix); ok {
		return "", a.accounts.IsDiscordAllowed(id)
	}
	return "", false
}

// SessionCurrent 嚴格判斷登入狀態是否仍有效,供頁面、管理功能與 /api/authorize 使用:
// token 須有到期時間、帳號仍存在,且本地帳號的指紋須與目前密碼相符(缺少指紋視為不符)。
func (a *Auth) SessionCurrent(id entryauth.Identity) bool {
	if id.ExpiresAt.IsZero() {
		return false
	}
	fp, exists := a.credential(id.Subject)
	return exists && hmac.Equal([]byte(fp), []byte(id.CredFP))
}

// RequireCurrentSession 建立中介層,以 SessionCurrent 擋下帳號已不存在或密碼已更改的 token。
// 須置於 entryauth.Middleware 之後;onFail 為 nil 時回 401 JSON。
func (a *Auth) RequireCurrentSession(onFail http.HandlerFunc) func(http.Handler) http.Handler {
	if onFail == nil {
		onFail = func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "登入已失效,請重新登入"})
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if id, ok := entryauth.FromContext(r.Context()); !ok || !a.SessionCurrent(id) {
				onFail(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// sessionUsable 為 /api/verify 用的寬鬆判斷:帳號須存在;token 帶指紋時須相符,
// 不帶指紋的舊 token 放行至其自然到期,避免升級當下所有服務的使用者同時被登出。
func (a *Auth) sessionUsable(subject, credFP string) bool {
	fp, exists := a.credential(subject)
	return exists && (credFP == "" || hmac.Equal([]byte(fp), []byte(credFP)))
}

// renewCookie 於本地帳號改密碼後換發認證 cookie,使操作者不必重新登入。
// 失敗只記 log:密碼已更改成功,使用者重新登入即可。
func (a *Auth) renewCookie(w http.ResponseWriter, username, newHash string) {
	subject := localPrefix + username
	token, err := a.signJWT(username, "local", subject, a.credFingerprint(subject, newHash))
	if err != nil {
		slog.Warn("改密碼後換發 token 失敗", "user", username, "err", err)
		return
	}
	a.setAuthCookie(w, token)
}
