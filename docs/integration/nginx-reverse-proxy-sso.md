# nginx 反向代理測試 UniEntry SSO

目的:測試期不架 DNS,也不改 Windows hosts。讓瀏覽器永遠看到同一個 Linux host/IP,用 host-only `auth_token` cookie 完成 UniEntry 與其他服務共享登入。

## 建議架構

假設:

- Linux UniEntry IP:`192.168.1.10`
- UniEntry 本機服務:`127.0.0.1:8081`
- Windows DocNest IP:`192.168.1.20`
- Windows DocNest port:`8080`

瀏覽器只打 Linux IP:

```text
http://192.168.1.10:8081/  -> UniEntry
http://192.168.1.10:8080/  -> nginx proxy -> Windows DocNest
```

這樣兩個網址的 host 都是 `192.168.1.10`,只是 port 不同。UniEntry 種的 host-only cookie 會被瀏覽器送到 `192.168.1.10:8080`,DocNest 的 `entryauth` middleware 就能驗到 `auth_token`。

## UniEntry 設定

`.env` 建議:

```env
COOKIE_DOMAIN=
COOKIE_SECURE=false
```

重點:

- `COOKIE_DOMAIN` 留空,使用 host-only cookie。
- HTTP 測試時 `COOKIE_SECURE=false`。
- 不要用 `COOKIE_DOMAIN=192.168.1.10`;cookie domain 不支援 IP。

`apps.yaml` 裡 DocNest URL 要填瀏覽器看到的 Linux 入口網址,不是 Windows 真實 IP:

```yaml
apps:
  - name: DocNest
    desc: 文件協作編輯器
    url: http://192.168.1.10:8080/
    icon: "📝"
```

原因:UniEntry 的 redirect 白名單會檢查 apps.yaml。未登入從 DocNest 跳 UniEntry 後,登入成功要導回 `http://192.168.1.10:8080/...`。

## nginx 設定:不同 port 方案(推薦)

建立檔案,例如 `/etc/nginx/conf.d/unientry-sso-test.conf`:

```nginx
# DocNest via Linux entry host.
# Browser URL: http://192.168.1.10:8080/
server {
    listen 8080;
    server_name _;

    location / {
        proxy_pass http://192.168.1.20:8080;

        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # WebSocket support, useful if DocNest has ws endpoints.
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }
}
```

如果 UniEntry 也要由 nginx 對外提供,可以再加:

```nginx
# UniEntry via nginx.
# Browser URL: http://192.168.1.10:8081/
server {
    listen 8081;
    server_name _;

    location / {
        proxy_pass http://127.0.0.1:8081;

        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

注意:如果 UniEntry 程式本身已直接 listen `192.168.1.10:8081`,就不要讓 nginx 也 listen 8081,會撞 port。二選一即可。

## 套用 nginx

```bash
sudo nginx -t
sudo systemctl reload nginx
```

如果 nginx 沒在跑:

```bash
sudo systemctl enable --now nginx
```

## 防火牆

Linux 需要允許外部連到 nginx 的 port,例如 8080 / 8081。

Ubuntu ufw 範例:

```bash
sudo ufw allow 8080/tcp
sudo ufw allow 8081/tcp
```

## DocNest portal 模式設定

DocNest 要把 Portal 指到瀏覽器可達的 Linux 入口網址:

```env
PORTAL_URL=http://192.168.1.10:8081
JWT_SECRET=<與 UniEntry 相同>
```

如果 DocNest 有自己的 base URL / public URL 設定,也要用:

```text
http://192.168.1.10:8080
```

不要用 Windows IP `192.168.1.20:8080` 當瀏覽器入口,否則 host 變了,cookie 不會共享。

## 測試流程

1. 開 UniEntry:

```text
http://192.168.1.10:8081
```

2. 登入成功後,確認瀏覽器有 `auth_token` cookie,Domain 應該是 host-only 或顯示為 `192.168.1.10`。

3. 開 DocNest proxy:

```text
http://192.168.1.10:8080
```

4. 如果 DocNest 已接 entryauth,它應該收到同一顆 `auth_token` cookie。

## 常見問題

### 1. 還是被導回登入

檢查瀏覽器 DevTools -> Network -> DocNest request 是否有帶 Cookie:`auth_token=...`。

沒有 cookie 通常是:

- 你開了 Windows IP:`http://192.168.1.20:8080`,不是 Linux IP。
- UniEntry 設了 `COOKIE_SECURE=true`,但你用 HTTP 測試。
- UniEntry cookie 還是舊的,先清掉瀏覽器 cookie 後重登。

### 2. 登入後沒有導回 DocNest

檢查 UniEntry `apps.yaml` 是否登記:

```yaml
url: http://192.168.1.10:8080/
```

redirect 白名單看的是瀏覽器看到的 URL,不是 Windows 後端真實 URL。

### 3. WebSocket 失敗

確認 nginx 有這兩行:

```nginx
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection "upgrade";
```

### 4. DocNest 產生的絕對連結跑回 Windows IP

DocNest 若有 public base URL 設定,要改成 `http://192.168.1.10:8080`。如果沒有,通常 `Host` header 保留 `$host` 就夠。

## 可選:path proxy 方案

也可以做成:

```text
http://192.168.1.10:8081/         -> UniEntry
http://192.168.1.10:8081/docnest/ -> DocNest
```

但這通常要求 DocNest 支援 base path `/docnest/`,否則前端 asset、API、WebSocket 路徑容易壞。除非 app 本身支援 subpath 部署,否則不建議測試期使用。
