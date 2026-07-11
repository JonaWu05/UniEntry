// Package apps 載入並保存工具清單(apps.yaml),供首頁列出、依 subject 過濾可見性。
// 與帳號設定一樣採「不可變快照 + 熱重載」:管理員按重載時整份替換。
package apps

import (
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// App 為一個工具項目。Allow 為選配的簡單存取控制:
// 省略(空)= 所有登入者可見;否則僅列出的 subject 身分鍵可見。
type App struct {
	Name  string   `yaml:"name"`
	Desc  string   `yaml:"desc"`
	URL   string   `yaml:"url"`
	Icon  string   `yaml:"icon"`
	Allow []string `yaml:"allow"`
}

// appsFile 對應 apps.yaml 的整體結構。
type appsFile struct {
	Apps []App `yaml:"apps"`
}

// Registry 保存一份可熱重載的工具清單。
type Registry struct {
	mu   sync.RWMutex
	snap []App
	path string
}

// Load 從設定檔建立 Registry。
// 檔案不存在時以空清單啟動並警告(首頁沒有工具可列);存在但解析失敗則回傳錯誤。
func Load(path string) (*Registry, error) {
	s, err := parse(path)
	if err != nil {
		return nil, err
	}
	return &Registry{snap: s, path: path}, nil
}

// Reload 重新讀取設定檔並就地替換快照;解析失敗時回傳錯誤且不動既有清單。
func (r *Registry) Reload() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, err := parse(r.path)
	if err != nil {
		return err
	}
	r.snap = s
	return nil
}

// parse 讀取並驗證 apps.yaml;檔案不存在回空清單並警告。
func parse(path string) ([]App, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			slog.Warn("找不到工具清單設定檔,首頁將沒有工具可列;放入設定檔後可經管理員重新載入生效", "path", path)
			return nil, nil
		}
		return nil, err
	}
	var f appsFile
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("解析 %s 失敗:%w", path, err)
	}
	for i, a := range f.Apps {
		if strings.TrimSpace(a.Name) == "" || strings.TrimSpace(a.URL) == "" {
			return nil, fmt.Errorf("%s:第 %d 個工具缺少 name 或 url", path, i+1)
		}
	}
	slog.Info("已載入工具清單", "path", path, "apps", len(f.Apps))
	return f.Apps, nil
}

// URLs 回傳所有已登記工具的網址,作為登入後導回絕對網址的白名單。
func (r *Registry) URLs() []string {
	r.mu.RLock()
	snap := r.snap
	r.mu.RUnlock()

	out := make([]string, 0, len(snap))
	for _, a := range snap {
		out = append(out, a.URL)
	}
	return out
}

// VisibleTo 回傳 subject 可見的工具(Allow 空 = 所有登入者可見)。
// 回傳非 nil 空切片,方便模板直接 range。
func (r *Registry) VisibleTo(subject string) []App {
	r.mu.RLock()
	snap := r.snap
	r.mu.RUnlock()

	out := []App{}
	for _, a := range snap {
		if len(a.Allow) == 0 {
			out = append(out, a)
			continue
		}
		for _, s := range a.Allow {
			if strings.TrimSpace(s) == subject {
				out = append(out, a)
				break
			}
		}
	}
	return out
}
