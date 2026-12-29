package auth

import (
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
)

// writeFile 覆寫設定檔內容。
func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// revokedPolicy 為撤銷 boss 的 operator 後的權限設定。
const revokedPolicy = `{"users":[{"subject":"local:boss","name":"Boss","global_roles":["owner"]}],"apps":{"vigild":{"roles":{"operator":{"permissions":["service.control"]}}}}}`

// 工具清單寫錯不得阻擋權限撤銷。
func TestReload_BadAppsStillAppliesRevocation(t *testing.T) {
	a, policy := newReloadAuth(t)
	boss := mustSign(t, a, "local", "local:boss")
	a.reloadApps = func() error { return errors.New("yaml 壞掉") }
	writeFile(t, policy, revokedPolicy)

	w := withToken(a.ReloadHandler, boss, `{}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"warning"`) || !strings.Contains(w.Body.String(), "yaml 壞掉") {
		t.Errorf("應回 200 並說明工具清單未更新,得到 %d %s", w.Code, w.Body)
	}
	wantDeny(t, "撤銷後", authorize(a, boss, controlBody), 403, "forbidden")
}

// 帳號與權限任一份寫錯,兩份都不得套用。
func TestReload_AccountsAndPolicyAreAllOrNothing(t *testing.T) {
	for _, tt := range []struct{ name, accounts, policy, want string }{
		{"權限寫錯", `{"local":{},"discord_allowed":[],"admins":[]}`, `{壞掉`, "權限設定"},
		{"權限參照不存在的角色", `{"local":{}}`, `{"users":[{"subject":"local:boss","app_roles":{"nope":["x"]}}]}`, "權限設定"},
		{"帳號寫錯", `{壞掉`, revokedPolicy, "帳號設定"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a, policy := newReloadAuth(t)
			boss := mustSign(t, a, "local", "local:boss")
			appsCalled := false
			a.reloadApps = func() error { appsCalled = true; return nil }
			writeFile(t, a.accounts.path, tt.accounts)
			writeFile(t, policy, tt.policy)

			w := withToken(a.ReloadHandler, boss, `{}`)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tt.want) {
				t.Errorf("應回 400 並指出 %s,得到 %d %s", tt.want, w.Code, w.Body)
			}
			if !a.accounts.HasUser("alice") {
				t.Error("帳號設定應維持原樣")
			}
			if authorize(a, boss, controlBody).Code != http.StatusOK {
				t.Error("權限設定應維持原樣")
			}
			if appsCalled {
				t.Error("主要設定失敗時不應更新工具清單")
			}
		})
	}
}

func TestReload_AllGood(t *testing.T) {
	a, policy := newReloadAuth(t)
	boss := mustSign(t, a, "local", "local:boss")
	a.reloadApps = func() error { return nil }
	writeFile(t, policy, revokedPolicy)
	w := withToken(a.ReloadHandler, boss, `{}`)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "warning") {
		t.Errorf("應成功且沒有警告,得到 %d %s", w.Code, w.Body)
	}
	wantDeny(t, "撤銷後", authorize(a, boss, controlBody), 403, "forbidden")
}
