// Package config 載入並保存應用程式的所有設定(由環境變數讀取一次後注入各服務)。
// 內網限定:監聽位址必須是 localhost / 迴環 / 私網 IP,拒絕 0.0.0.0 與公網位址。
package config

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

// discordEndpoint 為 Discord 的 OAuth2 授權與換 token 端點。
// (golang.org/x/oauth2 未內建 Discord,故手動指定)
var discordEndpoint = oauth2.Endpoint{
	AuthURL:  "https://discord.com/api/oauth2/authorize",
	TokenURL: "https://discord.com/api/oauth2/token",
}

// Config 保存全部設定。由 Load() 一次建立並注入各服務。
type Config struct {
	AppTitle       string // 瀏覽器分頁標題與頁面大標
	Host           string // 監聽位址(必為 localhost / 內網 IP)
	Port           string // 監聽埠號
	AccountsFile   string // 帳號設定檔路徑(本地帳號 + Discord 白名單 + 管理員,可熱重載)
	AppsFile       string // 工具清單設定檔路徑(可熱重載)
	PermissionFile string // 權限設定檔路徑(可熱重載)

	JWTSecret []byte         // 簽發 / 驗證 JWT 用的密鑰(與各依賴服務共用)
	JWTExpire time.Duration  // JWT 有效期間
	Discord   *oauth2.Config // Discord OAuth 設定(nil 代表停用)

	// CookieSecure:認證 / OAuth state cookie 是否帶 Secure 旗標。
	// 反向代理終止 TLS 時無法自動判斷,故以設定驅動;正式 https 部署應設 true。
	CookieSecure bool

	// CookieDomain:認證 cookie 的 Domain 屬性。留空時為 host-only cookie;
	// 設為內網 DNS 父網域(如 lab.home.arpa)時,可讓不同子網域服務共享登入 cookie。
	CookieDomain string

	// TrustedProxies:信任的反向代理(IP/CIDR)。請求的 RemoteAddr 在名單內時,
	// 才採信 X-Forwarded-For 作為客戶端 IP(供登入限流);預設不信任任何代理。
	trustedProxies []*net.IPNet
}

// Load 從環境變數建立設定並驗證。JWT_SECRET 為必填、監聽位址必須是內網,違反即回錯,
// 由呼叫端中止啟動。呼叫端應先載入 .env(godotenv)再呼叫本函式。
func Load() (*Config, error) {
	c := &Config{}

	// JWT:密鑰缺少即拒絕啟動,不提供預設值。
	secret := os.Getenv("JWT_SECRET")
	if secret == "" {
		return nil, fmt.Errorf("未設定 JWT_SECRET,請於 .env 設定(可用 `openssl rand -base64 32` 產生隨機密鑰)")
	}
	c.JWTSecret = []byte(secret)

	hours := 24
	if v := os.Getenv("JWT_EXPIRE_HOURS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			hours = n
		}
	}
	c.JWTExpire = time.Duration(hours) * time.Hour

	// 監聽位址:預設僅本機;明確設定時驗證必須是內網位址。
	c.Host = strings.TrimSpace(os.Getenv("HOST"))
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	if err := validateLANHost(c.Host); err != nil {
		return nil, err
	}
	c.Port = strings.TrimSpace(os.Getenv("PORT"))
	if c.Port == "" {
		c.Port = "8081"
	}
	if n, err := strconv.Atoi(c.Port); err != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("PORT %q 不是合法的埠號", c.Port)
	}

	c.AppTitle = strings.TrimSpace(os.Getenv("APP_TITLE"))
	if c.AppTitle == "" {
		c.AppTitle = "UniEntry 入口"
	}
	c.AccountsFile = strings.TrimSpace(os.Getenv("ACCOUNTS_FILE"))
	if c.AccountsFile == "" {
		c.AccountsFile = "./accounts.json"
	}
	c.AppsFile = strings.TrimSpace(os.Getenv("APPS_FILE"))
	if c.AppsFile == "" {
		c.AppsFile = "./apps.yaml"
	}
	c.PermissionFile = strings.TrimSpace(os.Getenv("PERMISSION_FILE"))
	if c.PermissionFile == "" {
		c.PermissionFile = "./premission.json"
	}

	// Discord OAuth(選填):三個必要欄位都齊全才啟用
	cid := os.Getenv("DISCORD_CLIENT_ID")
	csecret := os.Getenv("DISCORD_CLIENT_SECRET")
	redirect := os.Getenv("DISCORD_REDIRECT_URI")
	if cid != "" && csecret != "" && redirect != "" {
		c.Discord = &oauth2.Config{
			ClientID:     cid,
			ClientSecret: csecret,
			RedirectURL:  redirect,
			Scopes:       []string{"identify"},
			Endpoint:     discordEndpoint,
		}
	}

	c.CookieSecure = parseBoolEnv("COOKIE_SECURE")
	var err error
	c.CookieDomain, err = parseCookieDomain(os.Getenv("COOKIE_DOMAIN"))
	if err != nil {
		return nil, err
	}

	c.trustedProxies, err = parseIPList("TRUSTED_PROXIES", os.Getenv("TRUSTED_PROXIES"))
	if err != nil {
		return nil, err
	}

	return c, nil
}

// Addr 回傳 http.Server 用的監聽位址(host:port)。
func (c *Config) Addr() string {
	return net.JoinHostPort(c.Host, c.Port)
}

// IsTrustedProxy 判斷某 IP 是否為信任的反向代理(供決定是否採信 X-Forwarded-For)。
func (c *Config) IsTrustedProxy(ip net.IP) bool {
	return containsIP(c.trustedProxies, ip)
}

// containsIP 判斷 ip 是否落在任一網段內。
func containsIP(nets []*net.IPNet, ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// validateLANHost 執行內網限定檢查:只允許 localhost / 迴環 / 私網 / link-local,
// 拒絕 0.0.0.0、:: 與公網位址。
func validateLANHost(host string) error {
	if host == "0.0.0.0" || host == "::" {
		return fmt.Errorf("HOST %q:請明確指定 localhost 或內網 IP(如 192.168.x.x),不要綁所有介面", host)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		if host == "localhost" {
			return nil
		}
		return fmt.Errorf("HOST %q:無法解析主機位址", host)
	}
	if !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() {
		return fmt.Errorf("HOST %q:%s 不是內網位址,本服務僅供內網使用", host, ip)
	}
	return nil
}

// parseBoolEnv 解析布林環境變數:1/true/yes/on(不分大小寫)視為 true,其餘(含未設定)為 false。
func parseBoolEnv(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// parseCookieDomain 驗證認證 cookie 的 Domain 屬性。空字串代表 host-only cookie。
// 注意:瀏覽器不支援用 Domain 在不同 IP 之間共享 cookie;跨機器請使用共同父網域。
func parseCookieDomain(raw string) (string, error) {
	domain := strings.Trim(strings.TrimSpace(raw), ".")
	if domain == "" {
		return "", nil
	}
	if strings.ContainsAny(domain, ":/\\ \t\n\r") {
		return "", fmt.Errorf("COOKIE_DOMAIN %q 不可包含 scheme、port、路徑或空白", raw)
	}
	if net.ParseIP(domain) != nil {
		return "", fmt.Errorf("COOKIE_DOMAIN %q 是 IP;瀏覽器無法用 cookie domain 跨 IP 分享登入,請改用內網 DNS 網域", raw)
	}
	if !strings.Contains(domain, ".") {
		return "", fmt.Errorf("COOKIE_DOMAIN %q 不是可共享的父網域;請使用例如 lab.home.arpa", raw)
	}
	return strings.ToLower(domain), nil
}

// parseIPList 解析環境變數 key 的值(逗號分隔的 IP 或 CIDR)為網段清單。
// 留空回傳 nil(不含任何 IP);格式錯誤即回錯。
func parseIPList(key, raw string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.Contains(p, "/") {
			// 單一 IP:轉成 /32(IPv4)或 /128(IPv6)網段
			ip := net.ParseIP(p)
			if ip == nil {
				return nil, fmt.Errorf("%s 含無法解析的 IP:%q", key, p)
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, n, err := net.ParseCIDR(p)
		if err != nil {
			return nil, fmt.Errorf("%s 含無法解析的 CIDR %q:%w", key, p, err)
		}
		out = append(out, n)
	}
	return out, nil
}
