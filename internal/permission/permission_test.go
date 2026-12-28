package permission

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func writePolicy(t *testing.T, content string) *Registry {
	t.Helper()
	path := filepath.Join(t.TempDir(), "premission.json")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return r
}

func TestResolve_MergesUserAndGroupsAndExpandsPermissions(t *testing.T) {
	r := writePolicy(t, `{
  "users": [
    { "subject": "local:jona", "name": "Jona", "global_roles": ["owner"], "groups": ["friends"], "app_roles": { "mucast": ["editor"] } }
  ],
  "groups": {
    "friends": {
      "members": ["discord:123", "local:jona"],
      "global_roles": ["user"],
      "app_roles": { "mucast": ["listener"], "docnest": ["viewer"] }
    }
  },
  "apps": {
    "mucast": {
      "roles": {
        "listener": { "permissions": ["stream.listen", "channels.read"] },
        "editor": { "includes": ["listener"], "permissions": ["channels.write"] }
      }
    },
    "docnest": {
      "roles": { "viewer": { "permissions": ["pages.read"] } }
    }
  }
}`)

	authz := r.Resolve("local:jona")
	if authz.Name != "Jona" {
		t.Fatalf("Name = %q", authz.Name)
	}
	if !reflect.DeepEqual(authz.GlobalRoles, []string{"owner", "user"}) {
		t.Fatalf("GlobalRoles = %#v", authz.GlobalRoles)
	}
	if !reflect.DeepEqual(authz.AppRoles["mucast"], []string{"editor", "listener"}) {
		t.Fatalf("mucast roles = %#v", authz.AppRoles["mucast"])
	}
	if !reflect.DeepEqual(authz.AppPermissions["mucast"], []string{"channels.read", "channels.write", "stream.listen"}) {
		t.Fatalf("mucast permissions = %#v", authz.AppPermissions["mucast"])
	}
}

func TestLoad_RejectsRoleCycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "premission.json")
	if err := os.WriteFile(path, []byte(`{
  "apps": {
    "mucast": {
      "roles": {
        "a": { "includes": ["b"] },
        "b": { "includes": ["a"] }
      }
    }
  }
}`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "循環") {
		t.Fatalf("循環 includes 應回錯,得到 %v", err)
	}
}

func TestLoad_MissingFileStartsEmpty(t *testing.T) {
	r, err := Load(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil {
		t.Fatalf("missing file should start empty: %v", err)
	}
	authz := r.Resolve("local:anyone")
	if len(authz.GlobalRoles) != 0 || len(authz.AppRoles) != 0 || len(authz.AppPermissions) != 0 {
		t.Fatalf("empty policy should resolve empty authz: %#v", authz)
	}
}

func TestLoad_RejectsUnknownRole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "premission.json")
	if err := os.WriteFile(path, []byte(`{
  "users": [
    { "subject": "local:jona", "app_roles": { "mucast": ["admin"] } }
  ],
  "apps": {
    "mucast": { "roles": { "listener": { "permissions": ["stream.listen"] } } }
  }
}`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "不存在的 role") {
		t.Fatalf("未知 role 應回錯,得到 %v", err)
	}
}

// TestMember_ParsesBareStringAndObject 確認 members 同時接受裸字串與 {subject,name} 物件,
// 兩種寫法解析出的授權一致。
func TestMember_ParsesBareStringAndObject(t *testing.T) {
	r := writePolicy(t, `{
  "groups": {
    "g": {
      "members": ["discord:1", { "subject": "discord:2", "name": "小明" }],
      "app_roles": { "app": ["role"] }
    }
  },
  "apps": {
    "app": { "roles": { "role": { "permissions": ["p"] } } }
  }
}`)
	for _, subj := range []string{"discord:1", "discord:2"} {
		if got := r.Resolve(subj).AppRoles["app"]; !reflect.DeepEqual(got, []string{"role"}) {
			t.Fatalf("%s app roles = %#v", subj, got)
		}
	}
}

// TestNoteLogin_FillsEmptyNameOnce 確認登入自動補名:空 name 會被補上,
// 已有名稱者不被覆蓋(手動優先)。
func TestNoteLogin_FillsEmptyNameOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "premission.json")
	content := `{
  "groups": {
    "g": {
      "members": [{ "subject": "discord:1", "name": "" }],
      "app_roles": { "app": ["role"] }
    }
  },
  "apps": {
    "app": { "roles": { "role": { "permissions": ["p"] } } }
  }
}`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := r.NoteLogin("discord:1", "小明"); err != nil {
		t.Fatalf("NoteLogin: %v", err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "小明") {
		t.Fatalf("name 未被補上:%s", data)
	}

	// 已有名稱者:再次登入(名稱不同)不應覆蓋。
	if err := r.NoteLogin("discord:1", "改名"); err != nil {
		t.Fatalf("NoteLogin 2: %v", err)
	}
	data2, _ := os.ReadFile(path)
	if strings.Contains(string(data2), "改名") {
		t.Fatalf("既有名稱不應被覆蓋:%s", data2)
	}
}

// groupMemberFixture 提供一個含 g 群組(初始一名成員)的權限檔,回傳 Registry 與檔案路徑。
func groupMemberFixture(t *testing.T) (*Registry, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "premission.json")
	content := `{
  "groups": {
    "g": {
      "members": [{ "subject": "discord:1", "name": "小明" }],
      "app_roles": { "app": ["role"] }
    }
  },
  "apps": {
    "app": { "roles": { "role": { "permissions": ["p"] } } }
  }
}`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return r, path
}

// TestAddGroupMember 確認加入既有群組會即時生效(resolve 拿得到)、name 留空、冪等,且未知群組回錯。
func TestAddGroupMember(t *testing.T) {
	r, _ := groupMemberFixture(t)

	if err := r.AddGroupMember("g", "local:bob", ""); err != nil {
		t.Fatalf("AddGroupMember: %v", err)
	}
	if got := r.Resolve("local:bob").AppRoles["app"]; !reflect.DeepEqual(got, []string{"role"}) {
		t.Fatalf("加入後 local:bob 應取得群組權限,得到 %#v", got)
	}

	// 冪等:重複加入不報錯,成員數不變。
	if err := r.AddGroupMember("g", "local:bob", ""); err != nil {
		t.Fatalf("重複 AddGroupMember 不應報錯: %v", err)
	}
	members := r.GroupList()[0].Members
	if len(members) != 2 {
		t.Fatalf("成員應為 2 位(discord:1 + local:bob),得到 %#v", members)
	}

	// 未知群組回錯。
	if err := r.AddGroupMember("nope", "local:bob", ""); err == nil {
		t.Fatal("加入不存在的群組應回錯")
	}
}

// TestRemoveGroupMember 確認移出群組後 resolve 不再包含該權限,未知群組回錯。
func TestRemoveGroupMember(t *testing.T) {
	r, _ := groupMemberFixture(t)

	if err := r.RemoveGroupMember("g", "discord:1"); err != nil {
		t.Fatalf("RemoveGroupMember: %v", err)
	}
	if got := r.Resolve("discord:1").AppRoles["app"]; len(got) != 0 {
		t.Fatalf("移出後 discord:1 不應再有群組權限,得到 %#v", got)
	}
	if len(r.GroupList()[0].Members) != 0 {
		t.Fatalf("群組應無成員,得到 %#v", r.GroupList()[0].Members)
	}

	// 未知群組回錯。
	if err := r.RemoveGroupMember("nope", "discord:1"); err == nil {
		t.Fatal("移出不存在的群組應回錯")
	}
}

func TestRemoveSubject(t *testing.T) {
	path := filepath.Join(t.TempDir(), "premission.json")
	if err := os.WriteFile(path, []byte(`{
  "users": [{"subject":"local:a","name":"A","global_roles":["owner"]},{"subject":"local:b","name":"B","app_roles":{"x":["r"]}}],
  "groups": {"g1":{"members":["local:a","local:b"],"app_roles":{"x":["r"]}},"g2":{"members":["local:a"],"global_roles":["admin"]}},
  "apps": {"x":{"roles":{"r":{"permissions":["p"]}}}}
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveSubject("local:a"); err != nil {
		t.Fatal(err)
	}
	if err := r.Reload(); err != nil {
		t.Fatal(err)
	}
	if z := r.Resolve("local:a"); len(z.GlobalRoles)+len(z.AppRoles) != 0 {
		t.Errorf("local:a 應已完全清除:%+v", z)
	}
	if !r.HasPermission("local:b", "x", "p") {
		t.Error("local:b 不應受影響")
	}
	before, _ := os.Stat(path)
	if err := r.RemoveSubject("local:none"); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.Stat(path); !os.SameFile(before, after) {
		t.Error("沒有相關項目時不應寫檔")
	}
}
