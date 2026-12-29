package auth

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
)

// discordEntry 為 Discord 白名單的一筆:穩定身分鍵 ID + 給人辨識用的顯示備註 Label。
// 為相容早期「純字串陣列」格式,UnmarshalJSON 同時接受裸字串(視為只有 ID、無 Label)。
type discordEntry struct {
	ID    string `json:"id"`
	Label string `json:"label,omitempty"`
}

// UnmarshalJSON 接受兩種寫法:裸字串 "123"(舊格式)或物件 {"id":"123","label":"小明"}。
func (d *discordEntry) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil { // 舊格式:裸字串
		d.ID, d.Label = strings.TrimSpace(s), ""
		return nil
	}
	type alias discordEntry // 避免遞迴呼叫本方法
	var a alias
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	d.ID, d.Label = strings.TrimSpace(a.ID), strings.TrimSpace(a.Label)
	return nil
}

// accountsFile 對應 accounts.json 的整體結構:本地帳號、Discord 登入白名單與管理員名單。
// 密碼一律以 bcrypt hash 儲存(不存明文);Discord 白名單以 ID 為身分鍵、Label 僅供辨識。
// admins 為 subject 身分鍵(local:<帳號> / discord:<ID>);名單空 = 沒有任何管理員,
// 管理員身分須明確授予。
type accountsFile struct {
	Local          map[string]string `json:"local"`           // username -> bcrypt hash
	DiscordAllowed []discordEntry    `json:"discord_allowed"` // 允許登入的 Discord User ID + 顯示備註
	Admins         []string          `json:"admins"`          // 管理員 subject 身分鍵
}

// accountsSnapshot 為一份「載入完成後即不可變」的帳號設定,供熱重載整份替換(swap 指標)。
type accountsSnapshot struct {
	users          map[string]string // username -> bcrypt hash
	discordAllowed map[string]string // Discord User ID -> 顯示備註(可為空字串)
	admins         map[string]bool   // subject 身分鍵 -> 是否為管理員
}

// Accounts 保存一份可熱重載的帳號設定(本地帳號 + Discord 白名單 + 管理員)。
// 以 RWMutex 保護 snap 指標:查詢取當下快照,Reload / 變動只在替換指標的瞬間持寫鎖。
type Accounts struct {
	mu   sync.RWMutex
	snap *accountsSnapshot
	path string // 設定檔來源路徑(供變動時 read-modify-write)
}

// LoadAccounts 從設定檔建立 Accounts。
// 檔案不存在時以「空帳號」啟動並警告(無人可用本地登入、Discord 一律拒絕);
// 待管理員放入 accounts.json 後由 Reload 即時生效。存在但解析失敗則回傳錯誤。
func LoadAccounts(path string) (*Accounts, error) {
	s, err := parseAccounts(path)
	if err != nil {
		return nil, err
	}
	return &Accounts{snap: s, path: path}, nil
}

// Reload 重新讀取設定檔並就地替換快照;供管理員手動觸發、免重啟。
// 解析失敗時回傳錯誤且不動既有設定(避免半形檔打斷登入)。
func (a *Accounts) Reload() error {
	return a.reloadThen(func() error { return nil })
}

// reloadThen 解析設定檔成功後先執行 next,next 成功才替換快照,使兩份設定一起生效;
// 任一步失敗都不動既有設定。next 於持寫鎖時執行,不可再存取 Accounts。
func (a *Accounts) reloadThen(next func() error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, err := parseAccounts(a.path)
	if err != nil {
		return fmt.Errorf("帳號設定:%w", err)
	}
	if err := next(); err != nil {
		return err
	}
	a.snap = s
	return nil
}

// parseAccounts 讀取設定檔並解析為一份不可變快照;檔案不存在時回傳空帳號快照並警告。
func parseAccounts(path string) (*accountsSnapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			slog.Warn("找不到帳號設定檔,以空帳號啟動(無法本地登入、Discord 一律拒絕);放入設定檔後可經管理員重新載入生效", "path", path)
			return &accountsSnapshot{users: map[string]string{}, discordAllowed: map[string]string{}, admins: map[string]bool{}}, nil
		}
		return nil, err
	}
	s, err := parseAccountsData(data)
	if err != nil {
		return nil, err
	}
	slog.Info("已載入帳號設定", "path", path, "local", len(s.users), "discord_allowed", len(s.discordAllowed), "admins", len(s.admins))
	return s, nil
}

// parseAccountsData 將 accounts.json 內容(JSON bytes)解析為一份不可變快照。
// 與 parseAccounts 分離,讓變動寫回後可直接以新 bytes 重建快照,不必再讀一次磁碟。
func parseAccountsData(data []byte) (*accountsSnapshot, error) {
	var f accountsFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}

	s := &accountsSnapshot{
		users:          make(map[string]string, len(f.Local)),
		discordAllowed: make(map[string]string, len(f.DiscordAllowed)),
		admins:         make(map[string]bool, len(f.Admins)),
	}
	for name, hash := range f.Local {
		name = strings.TrimSpace(name)
		hash = strings.TrimSpace(hash)
		if name == "" {
			continue
		}
		// 安全性:一律要求 bcrypt hash(以 $2 開頭);填入明文者忽略並警告。
		if !strings.HasPrefix(hash, "$2") {
			slog.Warn("使用者密碼不是 bcrypt hash,已忽略(請用 go run ./cmd/hashpw '密碼' 產生後填入 accounts.json)", "user", name)
			continue
		}
		s.users[name] = hash
	}
	for _, e := range f.DiscordAllowed {
		if id := strings.TrimSpace(e.ID); id != "" {
			s.discordAllowed[id] = strings.TrimSpace(e.Label)
		}
	}
	for _, subj := range f.Admins {
		if subj = strings.TrimSpace(subj); subj != "" {
			s.admins[subj] = true
		}
	}
	return s, nil
}

// current 取出當下的帳號快照(取後即可脫離鎖使用,因為快照載入後不再變動)。
func (a *Accounts) current() *accountsSnapshot {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.snap
}

// Lookup 依使用者名稱取出 bcrypt hash;ok 為 false 代表帳號不存在。
func (a *Accounts) Lookup(username string) (hash string, ok bool) {
	hash, ok = a.current().users[username]
	return
}

// HasUser 判斷本地帳號是否存在。
func (a *Accounts) HasUser(username string) bool {
	_, ok := a.Lookup(username)
	return ok
}

// IsDiscordAllowed 判斷某 Discord User ID 是否在登入白名單內。
func (a *Accounts) IsDiscordAllowed(id string) bool {
	_, ok := a.current().discordAllowed[id]
	return ok
}

// IsAdmin 判斷 subject 是否為管理員。刻意「嚴格」:admins 名單空時沒有任何管理員。
func (a *Accounts) IsAdmin(subject string) bool {
	return a.current().admins[subject]
}

// AdminSubjects 回傳目前所有管理員的身分鍵,供自我保護(防鎖死)判斷與管理面板列出。
func (a *Accounts) AdminSubjects() []string {
	s := a.current()
	out := make([]string, 0, len(s.admins))
	for subj := range s.admins {
		out = append(out, subj)
	}
	return out
}

// LocalUsernames 回傳所有本地帳號名稱(供管理面板列出;不含密碼 hash)。
func (a *Accounts) LocalUsernames() []string {
	s := a.current()
	out := make([]string, 0, len(s.users))
	for name := range s.users {
		out = append(out, name)
	}
	return out
}

// DiscordItem 為對外回報的一筆 Discord 白名單(ID + 顯示備註)。
type DiscordItem struct {
	ID    string
	Label string
}

// DiscordList 回傳所有 Discord 白名單(含備註),供管理面板列出。
func (a *Accounts) DiscordList() []DiscordItem {
	s := a.current()
	out := make([]DiscordItem, 0, len(s.discordAllowed))
	for id, label := range s.discordAllowed {
		out = append(out, DiscordItem{ID: id, Label: label})
	}
	return out
}
