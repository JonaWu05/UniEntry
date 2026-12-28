# entryauth 接入指南

本文給 DocNest、muCast 或其他內網 Go 服務接入 UniEntry 使用。

## 依賴方式

Go 服務可以直接引用 UniEntry repo 裡的公開驗證套件:

```go
import "github.com/JonaWu05/UniEntry/entryauth"
```

```bash
go get github.com/JonaWu05/UniEntry
```

這只是編譯期依賴。服務 runtime 不需要讀 UniEntry 的資料檔,也不需要連 UniEntry 的資料庫或 API 來查權限。

## Runtime 設定

服務端通常需要:

```env
JWT_SECRET=<與 UniEntry 相同>
PORTAL_URL=https://gcentry.jonawu55.com
AUTH_MODE=portal
```

`JWT_SECRET` 必須與 UniEntry 簽發 JWT 用的密鑰一致。`PORTAL_URL` 是瀏覽器可以開到的 UniEntry 網址。

## JWT Claims

UniEntry 簽發的 JWT 會包含身分與已展開的授權資訊:

```json
{
  "username": "Jona",
  "login_type": "local",
  "sub": "local:jona",
  "global_roles": ["owner"],
  "app_roles": {"docnest": ["admin"]},
  "app_permissions": {"docnest": ["pages.read", "settings.write"]}
}
```

相容規則:舊 JWT 可能只有 `username`、`login_type`、`sub`。這類 token 仍可驗證,但 roles / permissions 會是空集合,permission check 應 fail closed。

## net/http 範例

```go
const appID = "docnest"

pageAuth := entryauth.Middleware(jwtSecret, entryauth.Options{
    Unauthorized: entryauth.RedirectTo(portalURL + "/login"),
})

mux.Handle("/", pageAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    id, ok := entryauth.FromContext(r.Context())
    if !ok {
        http.Error(w, "unauthorized", http.StatusUnauthorized)
        return
    }
    if !id.HasAppPermission(appID, "pages.read") {
        http.Error(w, "forbidden", http.StatusForbidden)
        return
    }
    // handler body
})))
```

API 可使用預設 401:

```go
apiAuth := entryauth.Middleware(jwtSecret, entryauth.Options{})
```

## Framework Adapter

Gin、Echo 或其他 framework 不一定要改成標準 `net/http` middleware,可以寫薄 adapter 呼叫:

```go
token := entryauth.ExtractToken(r)
claims, err := entryauth.ParseJWT(secret, token)
id := entryauth.SubjectFromClaims(claims)
```

然後把 `id` 存入該 framework 的 context。

## 權限規則

- 服務只檢查自己的 app id,例如 `docnest` 或 `mucast`。
- 不要在服務內保存角色/權限設定。
- 不要在服務內展開 role includes;UniEntry 簽發 JWT 前已展開完成。
- `owner` 不自動擁有所有 app permissions。需要 app 權限時,在 UniEntry 的 `premission.json` 明確設定角色。
- 權限不足時回 403,未登入或 token 無效時回 401 或導回 UniEntry login。
- JWT 內的權限是登入當下的快照;會造成實際影響的操作,執行前應以[即時權限查詢 API](authorize.md) 再確認一次。

## Cookie 與 Redirect

跨服務自動登入依賴瀏覽器把 `auth_token` cookie 送到目標服務。

正式子網域部署建議:

```env
COOKIE_SECURE=true
COOKIE_DOMAIN=jonawu55.com
```

服務 URL 應使用同一父網域:

```text
https://gcentry.jonawu55.com
https://docnest.jonawu55.com
```

nginx / reverse proxy 需保留瀏覽器看到的 host 與 scheme:

```nginx
proxy_set_header Host $host;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header X-Forwarded-Host $host;
```

未登入時,DocNest 這類服務應導向:

```text
https://gcentry.jonawu55.com/login?redirect=https%3A%2F%2Fdocnest.jonawu55.com%2F
```

不要讓 redirect 出現 backend IP、內部 port,或錯誤的 `http://`。

## 部署檢查

改 UniEntry 程式或 `COOKIE_DOMAIN` 支援後,必須重新 build 並重啟:

```bash
make build
```

確認:

- `bin/unientry` 修改時間晚於原本 binary。
- 目前 running process 的 start time 晚於 build time。
- 登入後瀏覽器中的 `auth_token` cookie domain 是 `jonawu55.com` 或 `.jonawu55.com`,不是 `gcentry.jonawu55.com`。
- 開 `https://docnest.jonawu55.com/` 時 request header 有 `Cookie: auth_token=...`。

如果瀏覽器仍拿不到 cookie,先清掉 `jonawu55.com` 相關 cookie 後重新登入。
