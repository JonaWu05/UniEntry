# 即時權限查詢 API

JWT 內的權限是登入當下的快照,到期前不會更新。會造成實際影響的操作(例如啟動 / 停止服務)
應在執行前向 UniEntry 查詢目前的帳號與權限。

此 API 只在獨立的內網 HTTPS 埠提供(預設 8443),該埠沒有其他路徑;主要埠不提供此 API。

## 請求

```http
POST /api/authorize
Authorization: Bearer <使用者的 JWT>
Content-Type: application/json

{"app":"vigild","permission":"service.control"}
```

只接受 Bearer,不讀 cookie。`app` 與 `permission` 為完全相符比對,不支援萬用字元。

## 回應

| 狀態 | 內容 | 意義 |
|---|---|---|
| 200 | `{"allowed":true,"app":"…","permission":"…","subject":"…"}` | 允許 |
| 401 | `{"allowed":false,"reason":"login_required"}` | JWT 無效或過期、帳號已不存在、密碼已更改、JWT 缺少必要欄位 |
| 403 | `{"allowed":false,"reason":"forbidden"}` | 沒有權限,或 app / permission 不存在 |
| 403 | `{"allowed":false,"reason":"source_not_allowed"}` | 來源 IP 不在允許清單 |
| 429 | `{"allowed":false,"reason":"rate_limited"}` | 超過每個 subject 每分鐘 30 次,`Retry-After` 為需等待的秒數 |
| 400 / 415 | `{"allowed":false,"reason":"bad_request"}` | 請求格式錯誤 |

所有回應都帶 `Cache-Control: no-store`。

## 呼叫端要求

- 只有狀態為 200、`allowed` 為 `true`,且 `app`、`permission`、`subject` 都與請求相符才放行;
  逾時、連線失敗與其他任何回應一律拒絕。
- 不跟隨轉址、不快取結果、不自動重試。
- 只信任指定的憑證檔,不使用系統信任清單,也不可關閉憑證驗證。
- `reason` 只供顯示與除錯,不作為放行依據。

## 啟用

產生自簽憑證(SAN 必須是 `HOST` 的 IP,私鑰放在 repo 外):

```bash
install -d -m 700 ~/.config/unientry
( umask 077; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 730 \
  -subj "/CN=unientry-authz" -addext "subjectAltName=IP:172.24.15.21" \
  -keyout ~/.config/unientry/authz.key -out ~/.config/unientry/authz.crt )
```

`.env`(路徑須為絕對路徑,不支援 `~`):

```env
AUTHZ_TLS_CERT=/home/<user>/.config/unientry/authz.crt
AUTHZ_TLS_KEY=/home/<user>/.config/unientry/authz.key
AUTHZ_ALLOWED_IPS=172.24.15.21,172.24.15.10
#AUTHZ_PORT=8443
```

- 憑證與私鑰都未設定時不監聽此埠。
- 設定不完整、憑證無法載入或埠號被占用時,記錄 Error 並停用此埠,登入服務照常運作。
- `AUTHZ_ALLOWED_IPS` 留空時拒絕所有來源。只看 TCP 來源 IP,不採信 `X-Forwarded-For`。
- 修改 `.env` 或憑證後須重新啟動 UniEntry。
- 只把 `authz.crt` 交給呼叫端,`authz.key` 不可離開本機。

## 更換憑證

UniEntry 在到期前 30 天起,每天記錄一次警告。過期後呼叫端會拒絕所有操作。

1. 產生新的憑證與私鑰(使用新檔名)。
2. 呼叫端的信任檔同時放入新、舊兩張憑證。
3. UniEntry 改用新憑證並重新啟動。
4. 確認查詢正常後,呼叫端移除舊憑證。

## 登入狀態何時失效

本地帳號的 JWT 帶有 `cred_fp`(由密碼 hash 計算的指紋),改密碼或刪除後重建同名帳號都會使舊 JWT 失效。

| 情況 | `/api/authorize`、管理 API | `/api/verify` | 只在本地驗 JWT 的服務 |
|---|---|---|---|
| 帳號已刪除 / 移出 Discord 白名單 | 拒絕 | 拒絕 | 至到期前仍有效 |
| 密碼已更改 | 拒絕 | 拒絕 | 至到期前仍有效 |
| 升級前簽發、沒有 `cred_fp` 的本地帳號 JWT | 拒絕,需重新登入 | 帳號存在即放行 | 有效 |
| 登出 | 只清除 cookie,JWT 至到期前仍有效 | 同左 | 同左 |

Discord 帳號沒有密碼指紋,移出白名單後再加回,未到期的舊 JWT 會恢復有效。
