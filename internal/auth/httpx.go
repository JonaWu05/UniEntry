package auth

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// writeJSON 以指定狀態碼輸出 JSON 回應。
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// decodeJSON 解析請求 JSON body(上限 64 KB);失敗時回 400 並回傳 false。
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "請求格式錯誤"})
		return false
	}
	return true
}

// checkPassword 比對 bcrypt hash 與明文密碼。
func checkPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// clientIP 取出客戶端 IP 供登入限流:預設用 RemoteAddr;
// 僅當來源是信任的反向代理時,才採信 X-Forwarded-For 的最後一項(最靠近代理的一跳),
// 避免客戶端偽造標頭繞過限流。
func (a *Auth) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if a.cfg.IsTrustedProxy(net.ParseIP(host)) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if last := strings.TrimSpace(parts[len(parts)-1]); last != "" {
				return last
			}
		}
	}
	return host
}

// RequireJSONContentType 要求 POST 請求為 application/json,作為寫入型 API 的 CSRF 防線:
// 跨站表單只能送出 form-urlencoded / multipart / text-plain,送不出 JSON;
// cookie 為 SameSite=Lax 且同 IP 不同 port 視為同站,單靠 Lax 擋不住表單 CSRF。
func RequireJSONContentType(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			ct := r.Header.Get("Content-Type")
			if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "application/json") {
				writeJSON(w, http.StatusUnsupportedMediaType, map[string]any{"error": "Content-Type 須為 application/json"})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
