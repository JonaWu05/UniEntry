package auth

import (
	"net/url"
	"strings"
)

// SanitizeRedirect 驗證登入後導回的目標,防 open redirect:
// 只接受站內相對路徑——必須以單一 "/" 開頭、拒絕 "//"(protocol-relative)、
// 拒絕反斜線(部分瀏覽器把 "/\evil.com" 當成 "//evil.com"),
// 並確認解析後沒有 scheme / host。任何不合格的輸入一律落回 "/"。
func SanitizeRedirect(raw string) string {
	if isRelativeRedirect(strings.TrimSpace(raw)) {
		return strings.TrimSpace(raw)
	}
	return "/"
}

// sanitizeRedirect 為 Auth 綁定版:除站內相對路徑外,另接受工具清單(apps.yaml)
// 登記過的服務絕對網址,供其他服務把未登入者導來登入後再導回;
// 未登記的絕對網址一律落回 "/",防 open redirect。
func (a *Auth) sanitizeRedirect(raw string) string {
	raw = strings.TrimSpace(raw)
	if isRelativeRedirect(raw) {
		return raw
	}
	if a.appURLs != nil && absoluteRedirectAllowed(raw, a.appURLs()) {
		return raw
	}
	return "/"
}

// isRelativeRedirect 判斷 raw 是否為合格的站內相對路徑。
func isRelativeRedirect(raw string) bool {
	if raw == "" || !strings.HasPrefix(raw, "/") ||
		strings.HasPrefix(raw, "//") || strings.Contains(raw, "\\") {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "" && u.Host == ""
}

// absoluteRedirectAllowed 判斷 raw 是否為登記在工具清單內的絕對網址:
// http/https、且以某個工具 URL 為前綴(前綴後的分界字元必須是 / ? #,
// 避免 http://host:8080 誤放行 http://host:8080.evil.com)。
func absoluteRedirectAllowed(raw string, appURLs []string) bool {
	if strings.Contains(raw, "\\") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	for _, base := range appURLs {
		base = strings.TrimSpace(base)
		if base == "" {
			continue
		}
		if raw == base {
			return true
		}
		if strings.HasPrefix(raw, base) {
			if strings.HasSuffix(base, "/") {
				return true
			}
			switch raw[len(base)] {
			case '/', '?', '#':
				return true
			}
		}
	}
	return false
}
