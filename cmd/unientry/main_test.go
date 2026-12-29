package main

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// captureLog 將預設 logger 暫時導向緩衝區,測試結束後還原。
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func TestAccessLoggerOmitsQuery(t *testing.T) {
	tests := []struct {
		name, target, wantPath string
		status                 int
	}{
		{"OAuth 回呼成功", "/auth/discord/callback?code=SECRETCODE&state=SECRETSTATE", "path=/auth/discord/callback ", http.StatusFound},
		{"OAuth 回呼失敗", "/auth/discord/callback?code=SECRETCODE&state=SECRETSTATE", "path=/auth/discord/callback ", http.StatusBadGateway},
		{"登入頁導回網址", "/login?redirect=https%3A%2F%2FSECRET.example.com%2F", "path=/login ", http.StatusOK},
		{"沒有 query", "/api/verify", "path=/api/verify ", http.StatusUnauthorized},
		{"路徑保留編碼", "/a%0Ab?x=SECRET", "path=/a%0Ab ", http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := captureLog(t)
			var gotQuery string
			h := accessLogger(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotQuery = r.URL.RawQuery
				w.WriteHeader(tt.status)
			}))
			req := httptest.NewRequest(http.MethodGet, tt.target, nil)
			wantQuery := req.URL.RawQuery
			h.ServeHTTP(httptest.NewRecorder(), req)

			out := buf.String()
			if !strings.Contains(out, tt.wantPath) {
				t.Errorf("log 缺少 %q: %s", tt.wantPath, out)
			}
			if strings.Contains(out, "SECRET") || strings.Contains(out, "?") {
				t.Errorf("log 不應包含 query: %s", out)
			}
			if gotQuery != wantQuery {
				t.Errorf("handler 收到的 query = %q,應為 %q", gotQuery, wantQuery)
			}
		})
	}
}

func TestSecurityHeaders(t *testing.T) {
	w := httptest.NewRecorder()
	securityHeaders(http.NotFoundHandler()).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/admin", nil))
	for k, want := range map[string]string{
		"Content-Security-Policy": "frame-ancestors 'none'",
		"X-Frame-Options":         "DENY",
		"X-Content-Type-Options":  "nosniff",
	} {
		if got := w.Header().Get(k); got != want {
			t.Errorf("%s = %q,應為 %q", k, got, want)
		}
	}
	if w.Code != http.StatusNotFound {
		t.Errorf("不應改變狀態碼,得到 %d", w.Code)
	}
}
