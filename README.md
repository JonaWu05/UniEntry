# UniEntry — 集中式登入中心

自架服務的統一入口:登入一次,首頁列出所有內網工具;同時作為集中式登入中心(IdP),
帳號管理與 JWT 簽發都在這裡,其他服務只驗證、不簽發。
**僅供內網使用**:服務拒絕綁定非內網位址。

> 自用練習專案,開發測試中,介面與設定格式仍可能變動。

## 架構

```
瀏覽器 ── 登入(本地帳號 / Discord OAuth)──→ UniEntry(:8081)
              簽發 JWT → auth_token cookie(HttpOnly、path=/;預設同 host 跨 port 共享,可用 COOKIE_DOMAIN 跨子網域)
                                   │
        ┌──────────────────────────┼──────────────────────────┐
        ↓                          ↓                          ↓
   DocNest(:8080)            muCast(:8000)              未來工具
   import entryauth 驗證     import entryauth 驗證      或反向代理 forward_auth
                                                        (GET /api/verify)
```

- 「你是誰」與「你在各 app 有哪些角色/權限」歸這裡;身分鍵格式 `local:<帳號>` / `discord:<Discord ID>`。
  各服務只驗 JWT 並讀自己的 app roles / permissions,不保存權限設定。
- [entryauth](entryauth/) 為可被其他 Go 專案 import 的共用驗證套件(標準庫 + golang-jwt),
  與本服務共用同一組 `JWT_SECRET`。

## 功能

- **本地帳號登入**(bcrypt)+ **Discord OAuth 白名單登入**,per-IP 登入限流
- **首頁工具清單**:apps.yaml 設定名稱/說明/連結,可依 subject 限制可見性
- **帳號管理頁**:管理員增刪帳號、Discord 白名單、管理員名單,熱重載設定(免重啟)
- **`GET /api/verify`**:給反向代理 forward_auth / auth_request 用的驗證端點
- **`POST /api/authorize`**:在獨立的內網 HTTPS 埠即時查詢目前權限,供高風險操作執行前確認(選用)
- 登入後 `?redirect=` 導回原網頁(站內路徑或 apps.yaml 登記過的服務網址)

## 快速開始

需求:Go 1.26+(amd64)。

```bash
# 1. 建立設定檔
cp config_examples/env.example .env                        # 填 JWT_SECRET(openssl rand -base64 32)
cp config_examples/accounts.example.json accounts.json      # 密碼 hash 用 go run ./cmd/hashpw '密碼' 產生
cp config_examples/apps.example.yaml apps.yaml              # 填入自己的工具清單
cp config_examples/premission.example.json premission.json  # 填入集中式角色與權限設定

# 2. 建置並啟動(預設 127.0.0.1:8081)
make build
make run
```

第一個管理員:在 accounts.json 的 `admins` 填入自己的 subject(如 `local:alice`),
之後的帳號都可以在 `/admin` 頁面管理。

## 設定

環境變數(`.env`):

| 變數 | 說明 |
|---|---|
| `JWT_SECRET` | 必填;所有依賴本服務驗證的服務共用同一組 |
| `HOST` / `PORT` | 監聽位址(僅接受 localhost / 內網 IP)/ 埠號,預設 `127.0.0.1:8081` |
| `JWT_EXPIRE_HOURS` | JWT 有效期,預設 24 |
| `ACCOUNTS_FILE` / `APPS_FILE` / `PERMISSION_FILE` | 設定檔路徑,預設 `./accounts.json` / `./apps.yaml` / `./premission.json` |
| `DISCORD_CLIENT_ID/SECRET/REDIRECT_URI` | 三項齊備才啟用 Discord 登入 |
| `COOKIE_SECURE` | https 部署時設 true |
| `COOKIE_DOMAIN` | 選填;認證 cookie 的共享父網域,如 `lab.home.arpa`;裸 IP 不可用 |
| `TRUSTED_PROXIES` | 信任的反向代理(IP/CIDR),來源在名單內才採信 X-Forwarded-For |
| `AUTHZ_TLS_CERT` / `AUTHZ_TLS_KEY` | 選填;權限查詢埠的憑證與私鑰路徑,兩者皆設定才啟用 |
| `AUTHZ_ALLOWED_IPS` / `AUTHZ_PORT` | 可查詢權限的來源(IP/CIDR,留空全部拒絕)/ 埠號,預設 8443 |


## 集中式授權

`premission.json` 管理 users、groups、每個 app 的 roles 與 permissions。UniEntry 在簽發 JWT 時會合併 user/group 的 app roles,遞迴展開 role includes,並把結果放進 `global_roles`、`app_roles`、`app_permissions` claims。

`owner` / `admin` 可作為 UniEntry 管理頁權限來源,但 **owner 不會自動擁有所有 app permissions**;app 權限仍需透過 `app_roles` 明確設定,避免全域最高權限意外變成所有服務的萬用通行證。

只有 owner 可以變更 owner 的帳號、密碼、Discord 白名單、管理員身分與群組;一般管理員(`accounts.json` 的 `admins` 或全域角色 `admin`)操作時會得到 403。把人加入群組時,一般管理員只能選擇角色不超過自己的群組(含經 `includes` 取得的角色),其餘由 owner 指派。

一般管理員仍可重設其他非 owner 帳號的密碼,因此高風險權限請只指派給 owner。

管理頁的「重載設定」會讓 `accounts.json` 與 `premission.json` 一起生效,任一份有錯時兩份都維持原設定;`apps.yaml` 有錯只會提示工具清單未更新,不影響帳號與權限。

舊 JWT 只有 `username` / `login_type` / `sub` 時仍可驗證,只是 roles / permissions 會是空集合。

## 其他服務接入

```go
import "github.com/JonaWu05/UniEntry/entryauth"

// API:驗證失敗回 401
mux.Handle("/api/", entryauth.Middleware(secret, entryauth.Options{})(apiHandler))

// 頁面:未登入導向入口登入頁,登入後自動導回
mux.Handle("/", entryauth.Middleware(secret, entryauth.Options{
    Unauthorized: entryauth.RedirectTo("http://<入口IP>:8081/login"),
})(pageHandler))

// handler 內取登入者身分與授權
id, _ := entryauth.FromContext(r.Context())
if !id.HasAppPermission("mucast", "stream.listen") {
    http.Error(w, "forbidden", http.StatusForbidden)
    return
}
```

Cookie 共享有兩種安全部署方式:

- **同 host 不同 port**:例如都用 `http://172.24.15.21:<port>` 存取,host-only cookie 會共享。
- **不同內網主機**:不要用裸 IP。請建立共同父網域的 DNS 名稱,例如 `unientry.lab.home.arpa`、`mucast.lab.home.arpa`,並設定 `COOKIE_DOMAIN=lab.home.arpa`。瀏覽器不支援用 cookie domain 在不同 IP literal 之間共享登入。

服務網址仍需登記在 apps.yaml(兼作登入導回白名單)。

更多接入細節:

- [entryauth 接入指南](docs/integration/entryauth.md)
- [即時權限查詢 API](docs/integration/authorize.md)
- [nginx 反向代理與跨子網域 SSO](docs/integration/nginx-reverse-proxy-sso.md)

## 目錄結構

```text
cmd/           可執行程式入口:unientry / hashpw
internal/      UniEntry server 內部套件
entryauth/     給其他 Go 服務 import 的 JWT 驗證套件
web/           內建頁面與靜態檔
config_examples/       可提交的範例設定檔
docs/          穩定文件;docs/progress 為本機工作紀錄
bin/           建置產物,不進版控
```

實際部署設定仍預設放在專案根目錄的 `.env`、`accounts.json`、`apps.yaml`、`premission.json`。
這些檔案含密鑰或環境狀態,不進版控。

## 開發

```bash
make test    # 單元測試
make tidy    # go mod tidy
```