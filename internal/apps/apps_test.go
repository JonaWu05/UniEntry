package apps

import (
	"os"
	"path/filepath"
	"testing"
)

func writeApps(t *testing.T, content string) *Registry {
	t.Helper()
	path := filepath.Join(t.TempDir(), "apps.yaml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return r
}

func TestVisibleTo(t *testing.T) {
	r := writeApps(t, `
apps:
  - name: DocNest
    desc: 文件協作
    url: http://example/docnest
  - name: muCast
    desc: 音樂電台
    url: http://example/mucast
    allow: ["local:alice", "discord:123"]
`)
	// allow 空的工具人人可見;有 allow 的只給名單內
	if got := r.VisibleTo("local:alice"); len(got) != 2 {
		t.Errorf("alice 應看到 2 個工具,得到 %d", len(got))
	}
	if got := r.VisibleTo("local:bob"); len(got) != 1 || got[0].Name != "DocNest" {
		t.Errorf("bob 應只看到 DocNest,得到 %+v", got)
	}
	if got := r.VisibleTo("discord:123"); len(got) != 2 {
		t.Errorf("discord:123 應看到 2 個工具,得到 %d", len(got))
	}
}

func TestLoad_MissingFileStartsEmpty(t *testing.T) {
	r, err := Load(filepath.Join(t.TempDir(), "nope.yaml"))
	if err != nil {
		t.Fatalf("檔案不存在應以空清單啟動:%v", err)
	}
	if got := r.VisibleTo("local:alice"); len(got) != 0 {
		t.Errorf("空清單不應有工具,得到 %d", len(got))
	}
}

func TestLoad_RejectsMissingNameOrURL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "apps.yaml")
	if err := os.WriteFile(path, []byte("apps:\n  - desc: 沒名字\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Error("缺 name/url 應回錯")
	}
}

func TestReload_KeepsOldOnParseError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "apps.yaml")
	if err := os.WriteFile(path, []byte("apps:\n  - name: A\n    url: http://a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte("apps: [壞掉"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := r.Reload(); err == nil {
		t.Fatal("壞 YAML 應使 Reload 回錯")
	}
	if got := r.VisibleTo("local:x"); len(got) != 1 || got[0].Name != "A" {
		t.Error("Reload 失敗後應保留舊清單")
	}
}
