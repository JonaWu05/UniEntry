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
	path := filepath.Join(t.TempDir(), "premission.yml")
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
	r := writePolicy(t, `
users:
  - subject: local:jona
    name: Jona
    global_roles: [owner]
    groups: [friends]
    app_roles:
      mucast: [editor]
groups:
  friends:
    members: [discord:123, local:jona]
    global_roles: [user]
    app_roles:
      mucast: [listener]
      docnest: [viewer]
apps:
  mucast:
    roles:
      listener:
        permissions: [stream.listen, channels.read]
      editor:
        includes: [listener]
        permissions: [channels.write]
  docnest:
    roles:
      viewer:
        permissions: [pages.read]
`)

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
	path := filepath.Join(t.TempDir(), "premission.yml")
	if err := os.WriteFile(path, []byte(`
apps:
  mucast:
    roles:
      a:
        includes: [b]
      b:
        includes: [a]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "循環") {
		t.Fatalf("循環 includes 應回錯,得到 %v", err)
	}
}

func TestLoad_MissingFileStartsEmpty(t *testing.T) {
	r, err := Load(filepath.Join(t.TempDir(), "missing.yml"))
	if err != nil {
		t.Fatalf("missing file should start empty: %v", err)
	}
	authz := r.Resolve("local:anyone")
	if len(authz.GlobalRoles) != 0 || len(authz.AppRoles) != 0 || len(authz.AppPermissions) != 0 {
		t.Fatalf("empty policy should resolve empty authz: %#v", authz)
	}
}

func TestLoad_RejectsUnknownRole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "premission.yml")
	if err := os.WriteFile(path, []byte(`
users:
  - subject: local:jona
    app_roles:
      mucast: [admin]
apps:
  mucast:
    roles:
      listener:
        permissions: [stream.listen]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "不存在的 role") {
		t.Fatalf("未知 role 應回錯,得到 %v", err)
	}
}
