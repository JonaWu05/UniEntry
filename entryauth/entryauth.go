// Package entryauth 驗證 UniEntry Portal 簽發的 JWT,供其他服務 import:
// 只驗證不簽發,與 Portal 共用同一組 JWT_SECRET(HS256)。
// Subject 身分鍵格式為 local:<帳號> / discord:<Discord ID>。
// 只依賴標準庫與 github.com/golang-jwt/jwt/v5。
package entryauth

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// CookieName 為 Portal 種下的認證 cookie 名稱,內容即 JWT;
// path=/ 發放,同 host 的其他 port / 子路徑服務都收得到。
const CookieName = "auth_token"

// Claims 為 JWT 的內容:username(顯示名稱)、login_type,加上授權用的穩定身分鍵 Subject。
// Subject 與 Username 分離:Discord 顯示名稱可被使用者更改、也可能與本地帳號撞名,
// 不適合當權限對應的 key。
type Claims struct {
	Username       string              `json:"username"`
	LoginType      string              `json:"login_type"`
	Subject        string              `json:"sub"`
	GlobalRoles    []string            `json:"global_roles,omitempty"`
	AppRoles       map[string][]string `json:"app_roles,omitempty"`
	AppPermissions map[string][]string `json:"app_permissions,omitempty"`
	// CredFP 為簽發當下的密碼指紋,只有簽發端能計算與比對;其他服務不需解讀。
	CredFP string `json:"cred_fp,omitempty"`
	jwt.RegisteredClaims
}

// NewClaims 以標準欄位組出一份待簽發的 Claims,供簽發端(Portal)使用,
// 使簽發與驗證共用同一個型別。
func NewClaims(username, loginType, subject string, expire time.Duration) Claims {
	return NewClaimsWithAuthz(username, loginType, subject, nil, nil, nil, expire)
}

// NewClaimsWithAuthz 以標準身分欄位與已展開的授權資料組出 Claims。
func NewClaimsWithAuthz(username, loginType, subject string, globalRoles []string, appRoles, appPermissions map[string][]string, expire time.Duration) Claims {
	now := time.Now()
	return Claims{
		Username:       username,
		LoginType:      loginType,
		Subject:        subject,
		GlobalRoles:    cloneList(globalRoles),
		AppRoles:       cloneMapList(appRoles),
		AppPermissions: cloneMapList(appPermissions),
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(now.Add(expire)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}
}

// ParseJWT 驗證 token 的簽章與有效期,並回傳解析後的 Claims。
func ParseJWT(secret []byte, tokenStr string) (*Claims, error) {
	claims := &Claims{}
	token, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (interface{}, error) {
		// 僅接受 HMAC 簽章,防止 alg=none 之類的攻擊
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("非預期的簽章方法")
		}
		return secret, nil
	})
	if err != nil {
		return nil, err
	}
	if !token.Valid {
		return nil, errors.New("token 無效")
	}
	return claims, nil
}

// SubjectFromClaims 取出穩定身分鍵;舊 token 無 sub 時退而以 login_type:username 推導。
func SubjectFromClaims(claims *Claims) string {
	if claims.Subject != "" {
		return claims.Subject
	}
	return claims.LoginType + ":" + claims.Username
}

func cloneList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneMapList(in map[string][]string) map[string][]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = cloneList(v)
	}
	return out
}

// ExtractToken 從請求取出 JWT:優先讀 Authorization: Bearer,其次讀認證 cookie;
// 皆無時回傳空字串。
func ExtractToken(r *http.Request) string {
	const prefix = "Bearer "
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, prefix) {
		return strings.TrimSpace(h[len(prefix):])
	}
	if c, err := r.Cookie(CookieName); err == nil {
		return c.Value
	}
	return ""
}
