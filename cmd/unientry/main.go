// UniEntry — 自架服務的集中式登入中心(IdP),兼作內網工具入口。
// 本檔僅負責「組裝」:載入設定、建立各服務(依賴注入)、設定路由、啟動與優雅關閉。
// 功能實作分散於各套件:
//   - entryauth        :JWT 驗證(可被其他 Go 服務 import 的共用套件)
//   - internal/config  :設定載入(env)與內網監聽驗證
//   - internal/auth    :JWT 簽發、登入限流、Local/Discord 登入、/api/verify、帳號管理
//   - internal/authzserver :內部權限查詢用的 HTTPS 埠(選用)
//   - internal/apps    :工具清單(apps.yaml)載入與可見性過濾
package main

import (
	"context"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/joho/godotenv"

	"github.com/JonaWu05/UniEntry/entryauth"
	"github.com/JonaWu05/UniEntry/internal/apps"
	"github.com/JonaWu05/UniEntry/internal/auth"
	"github.com/JonaWu05/UniEntry/internal/authzserver"
	"github.com/JonaWu05/UniEntry/internal/config"
	"github.com/JonaWu05/UniEntry/internal/permission"
)

// statusWriter 包住 ResponseWriter 以捕捉回應狀態碼(供存取紀錄)。
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// accessLogger 以 slog 輸出存取紀錄。依狀態分級:5xx→Error、4xx→Warn;
// 靜態資源降為 Debug(預設等級下隱藏);健康檢查不記錄以免灌爆日誌。
// 只記路徑、不記 query:OAuth 回呼的 query 帶有 code 與 state,不可落入日誌。
func accessLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		if r.URL.Path == "/healthz" {
			return
		}
		level := slog.LevelInfo
		switch {
		case sw.status >= 500:
			level = slog.LevelError
		case sw.status >= 400:
			level = slog.LevelWarn
		case strings.HasPrefix(r.URL.Path, "/static/"):
			level = slog.LevelDebug
		}
		slog.Log(r.Context(), level, "request",
			"status", sw.status,
			"method", r.Method,
			"path", r.URL.EscapedPath(),
			"ip", r.RemoteAddr,
			"latency", time.Since(start).String(),
		)
	})
}

// securityHeaders 禁止其他網頁嵌入本站頁面,避免管理頁被疊在別的畫面下誘導點擊。
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "frame-ancestors 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

func avatarInitial(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "U"
	}
	for _, r := range name {
		return strings.ToUpper(string(r))
	}
	return "U"
}

// startAuthz 依設定啟動內部權限查詢埠;未設定或啟動失敗時回傳 nil。
func startAuthz(ctx context.Context, cfg *config.Config, au *auth.Auth) *http.Server {
	z, err := config.LoadAuthz(cfg.Port)
	if err != nil {
		slog.Error("權限查詢設定錯誤,未啟用", "err", err)
		return nil
	}
	if z == nil {
		return nil
	}
	srv, err := authzserver.Start(ctx, cfg.Host, z.Port, z.CertFile, z.KeyFile, accessLogger(au.AuthorizeRoutes(z.AllowsSource)))
	if err != nil {
		slog.Error("權限查詢埠啟動失敗,未啟用", "err", err)
		return nil
	}
	if z.AllowedCount() == 0 {
		slog.Warn("AUTHZ_ALLOWED_IPS 未設定,所有權限查詢都會被拒絕")
	}
	slog.Info("權限查詢埠啟動", "addr", "https://"+srv.Addr, "allowed_sources", z.AllowedCount())
	return srv
}

func main() {
	// 結構化日誌:slog 文字格式輸出到 stderr(是否落檔由部署環境決定,程式不自管 log 檔)。
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))

	// 載入 .env(不存在則略過,改用系統環境變數)
	_ = godotenv.Load()

	// ===== 載入設定並建立各服務(依賴注入)=====
	cfg, err := config.Load()
	if err != nil {
		slog.Error("載入設定失敗", "err", err)
		os.Exit(1)
	}

	accounts, err := auth.LoadAccounts(cfg.AccountsFile)
	if err != nil {
		slog.Error("載入帳號設定檔失敗", "err", err)
		os.Exit(1)
	}

	appsReg, err := apps.Load(cfg.AppsFile)
	if err != nil {
		slog.Error("載入工具清單失敗", "err", err)
		os.Exit(1)
	}

	permissions, err := permission.Load(cfg.PermissionFile)
	if err != nil {
		slog.Error("載入權限設定檔失敗", "err", err)
		os.Exit(1)
	}

	au := auth.New(cfg, accounts, permissions, appsReg.Reload, appsReg.URLs)

	// ===== 頁面模板 =====
	loginTpl := template.Must(template.ParseFiles("./web/login.html"))
	homeTpl := template.Must(template.ParseFiles("./web/home.html"))
	adminTpl := template.Must(template.ParseFiles("./web/admin.html"))

	// ===== 中介層 =====
	// API 用:驗證失敗回 401 JSON;頁面用:驗證失敗導向登入頁(帶 ?redirect= 回得來)。
	// 兩者都會再確認帳號仍存在、密碼未更改,失效的 token 視同未登入。
	jwtAPI := entryauth.Middleware(cfg.JWTSecret, entryauth.Options{})
	currentAPI := au.RequireCurrentSession(nil)
	apiAuth := func(h http.Handler) http.Handler { return jwtAPI(currentAPI(h)) }
	toLogin := entryauth.RedirectTo("/login")
	jwtPage := entryauth.Middleware(cfg.JWTSecret, entryauth.Options{Unauthorized: toLogin})
	currentPage := au.RequireCurrentSession(toLogin)
	pageAuth := func(h http.Handler) http.Handler { return jwtPage(currentPage(h)) }
	// 寫入型 API 的輕量 CSRF 防線:POST 一律要求 application/json
	protectedAPI := func(h http.HandlerFunc) http.Handler { return auth.RequireJSONContentType(apiAuth(h)) }
	publicAPI := func(h http.HandlerFunc) http.Handler { return auth.RequireJSONContentType(h) }

	mux := http.NewServeMux()

	// ===== 公開路由(無需登入)=====
	// 健康檢查:供反向代理 / 容器探活。僅回報行程存活。
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.Dir("./web/static"))))

	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		_ = loginTpl.Execute(w, map[string]any{
			"Title":          cfg.AppTitle,
			"DiscordEnabled": cfg.Discord != nil,
		})
	})
	mux.Handle("POST /api/login", publicAPI(au.LoginHandler))
	mux.Handle("POST /api/logout", publicAPI(au.LogoutHandler)) // 公開:過期 session 也能清 cookie
	mux.HandleFunc("GET /auth/discord", au.DiscordAuthHandler)
	mux.HandleFunc("GET /auth/discord/callback", au.DiscordCallbackHandler)

	// 給其他服務 / 反向代理 forward_auth 用的驗證端點(自行讀 cookie 或 Bearer)
	mux.HandleFunc("GET /api/verify", au.VerifyHandler)

	// ===== 頁面(cookie 守門,未登入導向登入頁)=====
	mux.Handle("GET /{$}", pageAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := entryauth.FromContext(r.Context())
		_ = homeTpl.Execute(w, map[string]any{
			"Title":         cfg.AppTitle,
			"Username":      id.Username,
			"AvatarInitial": avatarInitial(id.Username),
			"IsAdmin":       au.IsAdmin(id.Subject),
			"Apps":          appsReg.VisibleTo(id.Subject),
		})
	})))

	// 管理頁:登入守門 + 管理員檢查,非管理員導回首頁(連頁面骨架都拿不到)。
	// 真正的資料防線仍在各 API endpoint(handler 內的 adminGuard)。
	mux.Handle("GET /admin", pageAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := entryauth.FromContext(r.Context())
		if !au.IsAdmin(id.Subject) {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		_ = adminTpl.Execute(w, map[string]any{"Title": cfg.AppTitle, "Username": id.Username})
	})))

	// ===== 受保護 API(需 JWT;管理權限在各 handler 內再驗)=====
	mux.Handle("GET /api/me", protectedAPI(au.MeHandler))
	mux.Handle("POST /api/me/password", protectedAPI(au.ChangeOwnPasswordHandler))
	mux.Handle("POST /api/admin/reload", protectedAPI(au.ReloadHandler))
	mux.Handle("GET /api/admin/overview", protectedAPI(au.OverviewHandler))
	mux.Handle("POST /api/admin/user/create", protectedAPI(au.CreateUserHandler))
	mux.Handle("POST /api/admin/user/password", protectedAPI(au.SetUserPasswordHandler))
	mux.Handle("POST /api/admin/user/delete", protectedAPI(au.DeleteUserHandler))
	mux.Handle("POST /api/admin/discord/add", protectedAPI(au.AddDiscordHandler))
	mux.Handle("POST /api/admin/discord/label", protectedAPI(au.SetDiscordLabelHandler))
	mux.Handle("POST /api/admin/discord/remove", protectedAPI(au.RemoveDiscordHandler))
	mux.Handle("POST /api/admin/admin/add", protectedAPI(au.AddAdminHandler))
	mux.Handle("POST /api/admin/admin/remove", protectedAPI(au.RemoveAdminHandler))
	mux.Handle("POST /api/admin/group/member/add", protectedAPI(au.AddGroupMemberHandler))
	mux.Handle("POST /api/admin/group/member/remove", protectedAPI(au.RemoveGroupMemberHandler))

	// ===== 啟動服務並支援優雅關閉 =====
	srv := &http.Server{
		Addr:    cfg.Addr(),
		Handler: accessLogger(securityHeaders(mux)),
		// ReadHeaderTimeout 是 slowloris(慢速送標頭佔住連線)的主要防線。
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("伺服器啟動失敗", "err", err)
			os.Exit(1)
		}
	}()
	slog.Info("UniEntry 啟動", "addr", "http://"+srv.Addr)

	// 內部權限查詢埠(選用):任何設定或憑證問題都只停用此埠,登入服務照常運作。
	authzSrv := startAuthz(ctx, cfg, au)

	<-ctx.Done()
	stop() // 還原預設訊號處理,讓再按一次 Ctrl-C 可強制結束
	slog.Info("收到結束訊號,停止接收新連線並等待既有請求收尾")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if authzSrv != nil {
		if err := authzSrv.Shutdown(shutdownCtx); err != nil {
			slog.Error("權限查詢埠關閉逾時", "err", err)
		}
	}
	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Error("HTTP 關閉逾時,強制結束", "err", err)
	}
	slog.Info("正常結束")
}
