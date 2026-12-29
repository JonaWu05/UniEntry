package auth

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// writeAccounts 在暫存目錄寫一份 accounts.json 並載入。
func writeAccounts(t *testing.T, content string) *Accounts {
	t.Helper()
	path := filepath.Join(t.TempDir(), "accounts.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := LoadAccounts(path)
	if err != nil {
		t.Fatalf("LoadAccounts: %v", err)
	}
	return a
}

func TestParseAccounts_WithAdmins(t *testing.T) {
	a := writeAccounts(t, `{
		"local": {"alice": "$2a$10$fakehash", "bob": "明文密碼應被忽略"},
		"discord_allowed": ["111", {"id": "222", "label": "小明"}],
		"admins": ["local:alice", "discord:222"]
	}`)

	if !a.HasUser("alice") {
		t.Error("alice 應存在")
	}
	if a.HasUser("bob") {
		t.Error("bob 密碼非 bcrypt hash,應被忽略")
	}
	// 舊格式(裸字串)與新格式(物件)白名單都要吃
	if !a.IsDiscordAllowed("111") || !a.IsDiscordAllowed("222") {
		t.Error("discord 白名單解析錯誤")
	}
	if !a.IsAdmin("local:alice") || !a.IsAdmin("discord:222") {
		t.Error("admins 解析錯誤")
	}
	if a.IsAdmin("local:bob") {
		t.Error("bob 不是管理員")
	}
}

func TestLoadAccounts_MissingFileStartsEmpty(t *testing.T) {
	a, err := LoadAccounts(filepath.Join(t.TempDir(), "nope.json"))
	if err != nil {
		t.Fatalf("檔案不存在應以空帳號啟動:%v", err)
	}
	if a.HasUser("anyone") || a.IsAdmin("local:anyone") {
		t.Error("空帳號啟動不應有任何帳號 / 管理員")
	}
}

func TestCreateAndDeleteUser_SyncsAdmins(t *testing.T) {
	a := writeAccounts(t, `{
		"local": {"alice": "$2a$10$fakehash", "bob": "$2a$10$fakehash"},
		"admins": ["local:alice", "local:bob"]
	}`)

	hash, err := HashPassword("pw123456")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.CreateUser("carol", hash); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if !a.HasUser("carol") {
		t.Error("carol 應已建立")
	}
	if err := a.CreateUser("carol", hash); err == nil {
		t.Error("重複建立應回錯")
	}

	// 刪除 bob:帳號消失,且其管理員身分連帶移除
	if err := a.DeleteUser("bob"); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if a.HasUser("bob") || a.IsAdmin("local:bob") {
		t.Error("刪除 bob 後帳號與管理員身分都應消失")
	}
	if !a.IsAdmin("local:alice") {
		t.Error("alice 的管理員身分不應受影響")
	}
}

func TestAdminAddRemove(t *testing.T) {
	a := writeAccounts(t, `{"local": {"alice": "$2a$10$fakehash"}, "admins": ["local:alice"]}`)

	if err := a.AddAdmin("bad-subject"); err == nil {
		t.Error("非 local:/discord: 前綴的 subject 應被拒絕")
	}
	if err := a.AddAdmin("discord:999"); err != nil {
		t.Fatalf("AddAdmin: %v", err)
	}
	if err := a.AddAdmin("discord:999"); err != nil {
		t.Errorf("重複加入應冪等:%v", err)
	}
	if !a.IsAdmin("discord:999") {
		t.Error("discord:999 應為管理員")
	}

	if err := a.RemoveAdmin("discord:999"); err != nil {
		t.Fatalf("RemoveAdmin: %v", err)
	}
	if a.IsAdmin("discord:999") {
		t.Error("discord:999 應已移出")
	}
	if err := a.RemoveAdmin("discord:999"); err == nil {
		t.Error("移除不存在的管理員應回錯")
	}
}

func TestRemoveDiscord_SyncsAdmins(t *testing.T) {
	a := writeAccounts(t, `{
		"discord_allowed": [{"id": "111"}, {"id": "222"}],
		"admins": ["discord:111", "discord:222"]
	}`)
	if err := a.RemoveDiscord("111"); err != nil {
		t.Fatalf("RemoveDiscord: %v", err)
	}
	if a.IsDiscordAllowed("111") || a.IsAdmin("discord:111") {
		t.Error("移出白名單後其管理員身分也應移除")
	}
	if !slices.Contains(a.AdminSubjects(), "discord:222") {
		t.Error("其他管理員不應受影響")
	}
}

func TestReload_KeepsOldOnParseError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts.json")
	if err := os.WriteFile(path, []byte(`{"local": {"alice": "$2a$10$fakehash"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := LoadAccounts(path)
	if err != nil {
		t.Fatal(err)
	}

	// 寫入壞 JSON → Reload 應回錯且保留舊設定
	if err := os.WriteFile(path, []byte(`{壞掉的}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Reload(); err == nil {
		t.Fatal("壞 JSON 應使 Reload 回錯")
	}
	if !a.HasUser("alice") {
		t.Error("Reload 失敗後應保留舊設定")
	}

	// 修好後 Reload 生效
	if err := os.WriteFile(path, []byte(`{"local": {"bob": "$2a$10$fakehash"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if a.HasUser("alice") || !a.HasUser("bob") {
		t.Error("Reload 後應以新檔為準")
	}
}
