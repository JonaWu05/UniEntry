package authzserver

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeCert(t *testing.T) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return certFile, keyFile, pool
}

func TestStart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cert, key, pool := writeCert(t)

	// 先占用再釋放,取得可用埠號
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	if _, err := Start(ctx, "127.0.0.1", port, cert, key, h); err == nil {
		t.Error("埠號被占用應回錯")
	}
	ln.Close()

	srv, err := Start(ctx, "127.0.0.1", port, cert, key, h)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	get := func(roots *x509.CertPool) (*http.Response, error) {
		c := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
		return c.Get("https://127.0.0.1:" + port + "/")
	}
	resp, err := get(pool)
	if err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("信任該憑證的客戶端應可連線:%v", err)
	}
	resp.Body.Close()
	if _, err := get(x509.NewCertPool()); err == nil {
		t.Error("不信任該憑證時應連線失敗")
	}

	if _, err := Start(ctx, "127.0.0.1", "0", cert, filepath.Join(t.TempDir(), "none"), h); err == nil {
		t.Error("私鑰不存在應回錯")
	}
}

func TestLogExpiry(t *testing.T) {
	old := slog.Default()
	defer slog.SetDefault(old)
	now := time.Now()
	for _, c := range []struct {
		left time.Duration
		want string
	}{{31 * 24 * time.Hour, ""}, {29 * 24 * time.Hour, "level=WARN"}, {-time.Minute, "level=ERROR"}} {
		var buf bytes.Buffer
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		logExpiry(now.Add(c.left), now)
		if (c.want == "") != (buf.Len() == 0) || !strings.Contains(buf.String(), c.want) {
			t.Errorf("剩餘 %v 應輸出 %q,得到 %q", c.left, c.want, buf.String())
		}
	}
}
