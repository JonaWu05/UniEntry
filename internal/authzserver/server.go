// Package authzserver 啟動內部權限查詢用的 HTTPS 埠,並監看憑證到期日。
package authzserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"
)

// expiryWarning 為憑證到期前開始警告的時間。
const expiryWarning = 30 * 24 * time.Hour

// Start 載入憑證並開始監聽;成功時回傳執行中的 http.Server,由呼叫端負責 Shutdown。
// 憑證載入或監聽失敗回傳錯誤。ctx 結束時停止到期監看。
func Start(ctx context.Context, host, port, certFile, keyFile string, h http.Handler) (*http.Server, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("載入憑證失敗:%w", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("解析憑證失敗:%w", err)
	}
	if err := leaf.VerifyHostname(host); err != nil {
		slog.Warn("權限查詢憑證的 SAN 不含監聽位址,呼叫端會驗證失敗", "host", host, "err", err)
	}

	srv := &http.Server{
		Addr:              net.JoinHostPort(host, port),
		Handler:           h,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return nil, fmt.Errorf("監聽失敗:%w", err)
	}
	go func() {
		if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("權限查詢埠異常結束", "err", err)
		}
	}()
	go watchExpiry(ctx, leaf.NotAfter)
	return srv, nil
}

// watchExpiry 啟動時與之後每天檢查一次憑證到期日。
func watchExpiry(ctx context.Context, notAfter time.Time) {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		logExpiry(notAfter, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// logExpiry 依剩餘時間記錄憑證狀態;尚未進入警告期則不輸出。
func logExpiry(notAfter, now time.Time) {
	left := notAfter.Sub(now)
	switch {
	case left <= 0:
		slog.Error("權限查詢憑證已過期,呼叫端會全部拒絕操作", "not_after", notAfter)
	case left <= expiryWarning:
		slog.Warn("權限查詢憑證即將到期,請更換", "not_after", notAfter, "days_left", int(left.Hours()/24))
	}
}
