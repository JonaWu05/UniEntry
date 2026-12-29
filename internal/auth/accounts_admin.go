package auth

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"

	"github.com/JonaWu05/UniEntry/internal/fsutil"
)

// maxUsernameLen 為本地帳號名稱長度上限(避免異常長的輸入)。
const maxUsernameLen = 64

// hasUnsafeRune 判斷字串是否含控制字元或 HTML/JS context 的危險字元。
// 這些值最終會被前端管理頁塞進 innerHTML,雖已改用 data-* 屬性 + 事件委派根除
// XSS,仍在此收緊字元集作縱深防禦(避免哪天前端改寫又踩回字串拼接的坑)。
func hasUnsafeRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f { // 控制字元
			return true
		}
		switch r {
		case '<', '>', '"', '\'', '&', '\\', '`':
			return true
		}
	}
	return false
}

// ValidateUsername 檢查本地帳號名稱是否合法:非空、長度合理、不含冒號
// (冒號用於身分鍵命名空間 local:/discord:,帳號名含冒號會破壞比對),
// 且不含控制字元或 HTML/JS 危險字元。
func ValidateUsername(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("帳號名稱不可為空")
	}
	if len(name) > maxUsernameLen {
		return fmt.Errorf("帳號名稱過長(上限 %d 字元)", maxUsernameLen)
	}
	if strings.ContainsAny(name, ":") {
		return fmt.Errorf("帳號名稱不可含冒號")
	}
	if hasUnsafeRune(name) {
		return fmt.Errorf("帳號名稱含不允許的字元")
	}
	return nil
}

// ValidateDiscordID 檢查 Discord User ID 格式:Discord snowflake 為純數字,
// 限定數字既符合實際格式,也徹底排除注入用的特殊字元。
func ValidateDiscordID(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("Discord User ID 不可為空")
	}
	if len(id) > 32 {
		return fmt.Errorf("Discord User ID 過長")
	}
	for _, r := range id {
		if r < '0' || r > '9' {
			return fmt.Errorf("Discord User ID 只能是數字")
		}
	}
	return nil
}

// ValidateSubject 檢查管理員身分鍵格式:必須是 local:<帳號> 或 discord:<ID>,
// 且 <帳號> / <ID> 部分各自符合對應的字元規則。
func ValidateSubject(subject string) error {
	if rest, ok := strings.CutPrefix(subject, "local:"); ok {
		return ValidateUsername(rest)
	}
	if rest, ok := strings.CutPrefix(subject, "discord:"); ok {
		return ValidateDiscordID(rest)
	}
	return fmt.Errorf("身分鍵格式錯誤,須為 local:<帳號> 或 discord:<ID>:%s", subject)
}

// 新密碼長度限制。上限為 bcrypt 的輸入上限,以位元組計。
const (
	minPasswordLen   = 8
	maxPasswordBytes = 72
)

// HashPassword 檢查新密碼長度並轉成 bcrypt hash(CPU 密集,刻意在鎖外呼叫)。
// 只在設定密碼時使用,既有的較短密碼仍可登入。
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", fmt.Errorf("密碼不可為空")
	}
	if utf8.RuneCountInString(password) < minPasswordLen {
		return "", fmt.Errorf("密碼至少需要 %d 個字元", minPasswordLen)
	}
	if len(password) > maxPasswordBytes {
		return "", fmt.Errorf("密碼過長(上限 %d 位元組)", maxPasswordBytes)
	}
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// mutate 以 read-modify-write 更新 accounts.json:讀檔 → fn 修改 → 原子寫回 → 就地重載快照。
// 整個過程持寫鎖以序列化並發變動;accounts.json 含密碼 hash,故以 0o600 權限寫入。
func (a *Accounts) mutate(fn func(*accountsFile) error) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	var f accountsFile
	data, err := os.ReadFile(a.path)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		// 檔案不存在:從空白開始(讓首個帳號建立能自動產生檔案)
	} else if err := json.Unmarshal(data, &f); err != nil {
		return err
	}
	if f.Local == nil {
		f.Local = map[string]string{}
	}

	if err := fn(&f); err != nil {
		return err
	}

	out, err := json.MarshalIndent(&f, "", "  ")
	if err != nil {
		return err
	}
	if err := fsutil.AtomicWrite(a.path, out, 0o600); err != nil {
		return err
	}
	s, err := parseAccountsData(out)
	if err != nil {
		return err
	}
	a.snap = s
	return nil
}

// CreateUser 新增一個本地帳號(帳號已存在則回錯)。hash 須為呼叫端先算好的 bcrypt hash。
// 名稱先去除前後空白:載入時會 trim,不處理會使 " a" 與既有的 "a" 成為同一帳號。
func (a *Accounts) CreateUser(username, hash string) error {
	username = strings.TrimSpace(username)
	if err := ValidateUsername(username); err != nil {
		return err
	}
	return a.mutate(func(f *accountsFile) error {
		if _, ok := f.Local[username]; ok {
			return fmt.Errorf("帳號已存在:%s", username)
		}
		f.Local[username] = hash
		return nil
	})
}

// SetPassword 重設既有本地帳號的密碼(帳號不存在則回錯)。hash 須為先算好的 bcrypt hash。
func (a *Accounts) SetPassword(username, hash string) error {
	return a.mutate(func(f *accountsFile) error {
		if _, ok := f.Local[username]; !ok {
			return fmt.Errorf("帳號不存在:%s", username)
		}
		f.Local[username] = hash
		return nil
	})
}

// DeleteUser 刪除一個本地帳號(帳號不存在則回錯)。
// 帳號若在管理員名單內會一併移除(避免留下無主的管理員項目);
// 防鎖死(不可刪最後一位管理員)由 handler 在呼叫前檢查。
func (a *Accounts) DeleteUser(username string) error {
	return a.mutate(func(f *accountsFile) error {
		if _, ok := f.Local[username]; !ok {
			return fmt.Errorf("帳號不存在:%s", username)
		}
		delete(f.Local, username)
		f.Admins = removeString(f.Admins, "local:"+username)
		return nil
	})
}

// AddDiscord 把一個 Discord User ID 加入登入白名單(冪等 upsert)。
// 已存在時:僅在有提供非空 label 時更新其備註,否則不動(不覆蓋既有備註)。
func (a *Accounts) AddDiscord(id, label string) error {
	id = strings.TrimSpace(id)
	label = strings.TrimSpace(label)
	if err := ValidateDiscordID(id); err != nil {
		return err
	}
	if hasUnsafeRune(label) {
		return fmt.Errorf("備註含不允許的字元")
	}
	return a.mutate(func(f *accountsFile) error {
		for i := range f.DiscordAllowed {
			if strings.TrimSpace(f.DiscordAllowed[i].ID) == id {
				if label != "" {
					f.DiscordAllowed[i].Label = label
				}
				return nil // 已存在,冪等
			}
		}
		f.DiscordAllowed = append(f.DiscordAllowed, discordEntry{ID: id, Label: label})
		return nil
	})
}

// SetDiscordLabel 更新既有 Discord 白名單項目的顯示備註(ID 不存在則回錯)。
func (a *Accounts) SetDiscordLabel(id, label string) error {
	id = strings.TrimSpace(id)
	label = strings.TrimSpace(label)
	if hasUnsafeRune(label) {
		return fmt.Errorf("備註含不允許的字元")
	}
	return a.mutate(func(f *accountsFile) error {
		for i := range f.DiscordAllowed {
			if strings.TrimSpace(f.DiscordAllowed[i].ID) == id {
				f.DiscordAllowed[i].Label = label
				return nil
			}
		}
		return fmt.Errorf("Discord ID 不存在:%s", id)
	})
}

// NoteDiscordLogin 於 Discord 登入通過白名單後呼叫:若該 ID 的備註仍為空,
// 自動補上其當下的 Discord 用戶名(手動備註優先,不覆蓋;已有備註則不寫檔)。
func (a *Accounts) NoteDiscordLogin(id, username string) error {
	id = strings.TrimSpace(id)
	username = strings.TrimSpace(username)
	if id == "" || username == "" {
		return nil
	}
	// 先讀當下快照:不在白名單或已有備註就不動(避免每次登入都寫檔)。
	s := a.current()
	label, ok := s.discordAllowed[id]
	if !ok || label != "" {
		return nil
	}
	return a.mutate(func(f *accountsFile) error {
		for i := range f.DiscordAllowed {
			if strings.TrimSpace(f.DiscordAllowed[i].ID) == id && strings.TrimSpace(f.DiscordAllowed[i].Label) == "" {
				f.DiscordAllowed[i].Label = username
			}
		}
		return nil
	})
}

// RemoveDiscord 把一個 Discord User ID 移出登入白名單。
// 該 ID 若在管理員名單內會一併移除(避免留下已無法登入的管理員項目);
// 防鎖死由 handler 在呼叫前檢查。
func (a *Accounts) RemoveDiscord(id string) error {
	id = strings.TrimSpace(id)
	return a.mutate(func(f *accountsFile) error {
		filtered := f.DiscordAllowed[:0:0]
		for _, existing := range f.DiscordAllowed {
			if strings.TrimSpace(existing.ID) != id {
				filtered = append(filtered, existing)
			}
		}
		f.DiscordAllowed = filtered
		f.Admins = removeString(f.Admins, "discord:"+id)
		return nil
	})
}

// AddAdmin 把一個 subject 身分鍵加入管理員名單(冪等)。
// 只驗格式不驗存在性:允許先授權、帳號 / 白名單後補。
func (a *Accounts) AddAdmin(subject string) error {
	subject = strings.TrimSpace(subject)
	if err := ValidateSubject(subject); err != nil {
		return err
	}
	return a.mutate(func(f *accountsFile) error {
		for _, s := range f.Admins {
			if strings.TrimSpace(s) == subject {
				return nil // 已存在,冪等
			}
		}
		f.Admins = append(f.Admins, subject)
		return nil
	})
}

// RemoveAdmin 把一個 subject 身分鍵移出管理員名單。
// 「不可移除自己 / 最後一位管理員」的防鎖死檢查由 handler 在呼叫前執行。
func (a *Accounts) RemoveAdmin(subject string) error {
	subject = strings.TrimSpace(subject)
	return a.mutate(func(f *accountsFile) error {
		next := removeString(f.Admins, subject)
		if len(next) == len(f.Admins) {
			return fmt.Errorf("不在管理員名單內:%s", subject)
		}
		f.Admins = next
		return nil
	})
}

// removeString 回傳把 target 全數剔除後的新切片(比對前先 TrimSpace)。
func removeString(list []string, target string) []string {
	out := list[:0:0]
	for _, s := range list {
		if strings.TrimSpace(s) != target {
			out = append(out, s)
		}
	}
	return out
}
