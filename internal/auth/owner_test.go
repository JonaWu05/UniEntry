package auth

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/JonaWu05/UniEntry/internal/permission"
)

// newOwnerAuth 在 newAuthzAuth 之上改用另一份權限設定:boss 與 discord:123 為 owner,
// alice 為一般管理員;ghost 與 discord:999 已指派 owner,但帳號尚未建立。
func newOwnerAuth(t *testing.T) *Auth {
	t.Helper()
	a := newAuthzAuth(t)
	p := filepath.Join(t.TempDir(), "premission.json")
	if err := os.WriteFile(p, []byte(`{
  "users": [
    {"subject":"local:boss","name":"Boss","global_roles":["owner"],"app_roles":{"vigild":["operator"]}},
    {"subject":"local:ghost","name":"Ghost","global_roles":["owner"]},
    {"subject":"discord:999","name":"Ghost2","global_roles":["owner"]}
  ],
  "groups": {
    "owners": {"members":[{"subject":"discord:123","name":"d"}],"global_roles":["owner"]},
    "friends": {"members":[{"subject":"local:boss","name":"Boss"},{"subject":"local:alice","name":"A"}],"app_roles":{"vigild":["viewer"]}}
  },
  "apps": {"vigild":{"roles":{"viewer":{"permissions":["status.read"]},"operator":{"includes":["viewer"],"permissions":["service.control"]}}}}
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	perms, err := permission.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	a.permissions = perms
	if err := a.accounts.AddAdmin("local:boss"); err != nil {
		t.Fatal(err)
	}
	return a
}

// ownerTargets 列出所有會變更 owner 帳號、或使他人成為 owner 的管理操作。
func ownerTargets(a *Auth) []struct {
	name string
	h    http.HandlerFunc
	body string
} {
	return []struct {
		name string
		h    http.HandlerFunc
		body string
	}{
		{"重設密碼", a.SetUserPasswordHandler, `{"username":"boss","password":"hacked123"}`},
		{"重設密碼(含空白)", a.SetUserPasswordHandler, `{"username":" boss ","password":"hacked123"}`},
		{"刪除帳號", a.DeleteUserHandler, `{"username":"boss"}`},
		{"建立已指派 owner 的帳號", a.CreateUserHandler, `{"username":"ghost","password":"hacked123"}`},
		{"建立同名帳號(含空白)", a.CreateUserHandler, `{"username":" boss","password":"hacked123"}`},
		{"加入已指派 owner 的 Discord", a.AddDiscordHandler, `{"id":" 999 "}`},
		{"更新 Discord 備註", a.SetDiscordLabelHandler, `{"id":"123","label":"x"}`},
		{"移除 Discord", a.RemoveDiscordHandler, `{"id":"123"}`},
		{"加入管理員", a.AddAdminHandler, `{"subject":"discord:123"}`},
		{"移除管理員", a.RemoveAdminHandler, `{"subject":" local:boss "}`},
		{"owner 加入群組", a.AddGroupMemberHandler, `{"group":"friends","subject":"discord:123"}`},
		{"owner 移出群組", a.RemoveGroupMemberHandler, `{"group":"friends","subject":"local:boss"}`},
		{"自己加入 owner 群組", a.AddGroupMemberHandler, `{"group":" owners ","subject":"local:alice"}`},
	}
}

func TestOwnerProtected_FromOrdinaryAdmin(t *testing.T) {
	a := newOwnerAuth(t)
	alice := mustSign(t, a, "local", "local:alice")
	boss := mustSign(t, a, "local", "local:boss")
	read := func() string {
		acc, err := os.ReadFile(a.accounts.path)
		if err != nil {
			t.Fatal(err)
		}
		return string(acc)
	}
	before, groups := read(), a.permissions.GroupList()
	for _, tt := range ownerTargets(a) {
		if w := withToken(tt.h, alice, tt.body); w.Code != http.StatusForbidden {
			t.Errorf("%s:一般管理員應得 403,得到 %d %s", tt.name, w.Code, w.Body)
		}
	}
	if read() != before {
		t.Error("被拒絕的操作不應變更帳號設定")
	}
	after := a.permissions.GroupList()
	for i := range groups {
		if len(groups[i].Members) != len(after[i].Members) {
			t.Errorf("被拒絕的操作不應變更群組 %s", groups[i].Name)
		}
	}
	if a.isOwner("local:alice") {
		t.Error("一般管理員不應成為 owner")
	}
	if authorize(a, boss, controlBody).Code != http.StatusOK {
		t.Error("owner 的登入與權限應不受影響")
	}
}

func TestOwnerProtected_OwnerMayManageOwners(t *testing.T) {
	for i, name := range ownerTargets(newOwnerAuth(t)) {
		a := newOwnerAuth(t)
		// 由另一位 owner 操作,避開「不可操作自己」的保護
		subject, loginType := "discord:123", "discord"
		switch name.name {
		case "更新 Discord 備註", "移除 Discord", "加入管理員", "owner 加入群組":
			subject, loginType = "local:boss", "local"
		}
		tt := ownerTargets(a)[i]
		w := withToken(tt.h, mustSign(t, a, loginType, subject), tt.body)
		want := http.StatusOK
		if tt.name == "建立同名帳號(含空白)" {
			want = http.StatusBadRequest // 視為帳號已存在
		}
		if w.Code != want {
			t.Errorf("%s:owner 應得 %d,得到 %d %s", tt.name, want, w.Code, w.Body)
		}
	}
}

func TestOwnerProtected_OrdinaryAdminKeepsOtherDuties(t *testing.T) {
	a := newOwnerAuth(t)
	alice := mustSign(t, a, "local", "local:alice")
	for _, tt := range []struct {
		name string
		h    http.HandlerFunc
		body string
	}{
		{"建立帳號", a.CreateUserHandler, `{"username":"bob","password":"password1"}`},
		{"重設密碼", a.SetUserPasswordHandler, `{"username":"bob","password":"password2"}`},
		{"加入群組", a.AddGroupMemberHandler, `{"group":"friends","subject":"local:bob"}`},
		{"移出群組", a.RemoveGroupMemberHandler, `{"group":"friends","subject":"local:bob"}`},
		{"加入管理員", a.AddAdminHandler, `{"subject":"local:bob"}`},
		{"移除管理員", a.RemoveAdminHandler, `{"subject":"local:bob"}`},
		{"刪除帳號", a.DeleteUserHandler, `{"username":"bob"}`},
		{"加入 Discord", a.AddDiscordHandler, `{"id":"456"}`},
		{"更新備註", a.SetDiscordLabelHandler, `{"id":"456","label":"y"}`},
		{"移除 Discord", a.RemoveDiscordHandler, `{"id":"456"}`},
		{"重設自己密碼", a.SetUserPasswordHandler, `{"username":"alice","password":"password3"}`},
	} {
		if w := withToken(tt.h, alice, tt.body); w.Code != http.StatusOK {
			t.Errorf("%s:應成功,得到 %d %s", tt.name, w.Code, w.Body)
		}
	}
}

// 帳號名稱前後的空白必須先去除:載入時會 trim,否則 " boss" 會與 "boss" 變成同一帳號。
func TestCreateUser_TrimsName(t *testing.T) {
	a := newAuthzAuth(t)
	if err := a.accounts.CreateUser(" boss", "$2a$04$x"); err == nil {
		t.Error("與既有帳號只差空白時應視為重複")
	}
	w := withToken(a.CreateUserHandler, mustSign(t, a, "local", "local:boss"), `{"username":" carol ","password":"password1"}`)
	if w.Code != http.StatusOK || !a.accounts.HasUser("carol") {
		t.Errorf("應以去除空白後的名稱建立,得到 %d", w.Code)
	}
}

// 一般管理員只能把人加入角色不超過自己的群組。
func TestAddGroupMember_LimitedToOwnRoles(t *testing.T) {
	a := newAuthzAuth(t)
	alice, root := mustSign(t, a, "local", "local:alice"), mustSign(t, a, "local", "local:root")
	body := `{"group":"ops","subject":"local:alice"}`
	if w := withToken(a.AddGroupMemberHandler, alice, body); w.Code != http.StatusForbidden {
		t.Errorf("加入權限較高的群組應得 403,得到 %d %s", w.Code, w.Body)
	}
	wantDeny(t, "未取得權限", authorize(a, alice, controlBody), 403, "forbidden")
	if w := withToken(a.AddGroupMemberHandler, alice, `{"group":"nope","subject":"local:alice"}`); w.Code != http.StatusBadRequest {
		t.Errorf("群組不存在應得 400,得到 %d", w.Code)
	}
	// root 是 owner 但沒有 vigild 角色,仍可指派
	if w := withToken(a.AddGroupMemberHandler, root, body); w.Code != http.StatusOK {
		t.Errorf("owner 應可加入成員,得到 %d %s", w.Code, w.Body)
	}
	if authorize(a, alice, controlBody).Code != http.StatusOK {
		t.Error("owner 指派後應取得權限")
	}
}
