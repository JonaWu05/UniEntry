// Package permission loads UniEntry's centralized authorization settings.
package permission

import (
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// IdentityAuthz is the fully expanded authorization data that goes into JWTs.
type IdentityAuthz struct {
	Name           string
	GlobalRoles    []string
	AppRoles       map[string][]string
	AppPermissions map[string][]string
}

type Role struct {
	Includes    []string `yaml:"includes"`
	Permissions []string `yaml:"permissions"`
}

type App struct {
	Roles map[string]Role `yaml:"roles"`
}

type User struct {
	Subject     string              `yaml:"subject"`
	Name        string              `yaml:"name"`
	GlobalRoles []string            `yaml:"global_roles"`
	Groups      []string            `yaml:"groups"`
	AppRoles    map[string][]string `yaml:"app_roles"`
}

type Group struct {
	Members     []string            `yaml:"members"`
	GlobalRoles []string            `yaml:"global_roles"`
	AppRoles    map[string][]string `yaml:"app_roles"`
}

type file struct {
	Users  []User           `yaml:"users"`
	Groups map[string]Group `yaml:"groups"`
	Apps   map[string]App   `yaml:"apps"`
}

type snapshot struct {
	users  map[string]User
	groups map[string]Group
	apps   map[string]App
}

// Registry stores a hot-reloadable authorization snapshot.
type Registry struct {
	mu   sync.RWMutex
	snap *snapshot
	path string
}

// Load creates a Registry from path. A missing file starts with an empty policy
// so existing UniEntry deployments keep working until premission.yml is added.
func Load(path string) (*Registry, error) {
	s, err := parse(path)
	if err != nil {
		return nil, err
	}
	return &Registry{snap: s, path: path}, nil
}

// Reload reparses the policy and swaps the snapshot only on success.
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

// Resolve returns the expanded authorization data for subject.
func (r *Registry) Resolve(subject string) IdentityAuthz {
	r.mu.RLock()
	s := r.snap
	r.mu.RUnlock()
	return s.resolve(subject)
}

func parse(path string) (*snapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			slog.Warn("找不到權限設定檔,以空權限啟動;放入設定檔後可經管理員重新載入生效", "path", path)
			return emptySnapshot(), nil
		}
		return nil, err
	}
	var f file
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("解析 %s 失敗:%w", path, err)
	}
	s, err := buildSnapshot(f)
	if err != nil {
		return nil, fmt.Errorf("%s:%w", path, err)
	}
	slog.Info("已載入權限設定", "path", path, "users", len(s.users), "groups", len(s.groups), "apps", len(s.apps))
	return s, nil
}

func emptySnapshot() *snapshot {
	return &snapshot{
		users:  map[string]User{},
		groups: map[string]Group{},
		apps:   map[string]App{},
	}
}

func buildSnapshot(f file) (*snapshot, error) {
	s := emptySnapshot()
	for _, u := range f.Users {
		u.Subject = strings.TrimSpace(u.Subject)
		if u.Subject == "" {
			return nil, fmt.Errorf("users 含空 subject")
		}
		if _, ok := s.users[u.Subject]; ok {
			return nil, fmt.Errorf("users subject 重複:%s", u.Subject)
		}
		u.Name = strings.TrimSpace(u.Name)
		u.GlobalRoles = cleanList(u.GlobalRoles)
		u.Groups = cleanList(u.Groups)
		u.AppRoles = cleanMapList(u.AppRoles)
		s.users[u.Subject] = u
	}
	for name, g := range f.Groups {
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, fmt.Errorf("groups 含空名稱")
		}
		g.Members = cleanList(g.Members)
		g.GlobalRoles = cleanList(g.GlobalRoles)
		g.AppRoles = cleanMapList(g.AppRoles)
		s.groups[name] = g
	}
	for appID, app := range f.Apps {
		appID = strings.TrimSpace(appID)
		if appID == "" {
			return nil, fmt.Errorf("apps 含空 id")
		}
		if app.Roles == nil {
			app.Roles = map[string]Role{}
		}
		cleanRoles := map[string]Role{}
		for roleName, role := range app.Roles {
			roleName = strings.TrimSpace(roleName)
			if roleName == "" {
				return nil, fmt.Errorf("app %s 含空 role", appID)
			}
			role.Includes = cleanList(role.Includes)
			role.Permissions = cleanList(role.Permissions)
			cleanRoles[roleName] = role
		}
		app.Roles = cleanRoles
		s.apps[appID] = app
	}
	if err := s.validateReferences(); err != nil {
		return nil, err
	}
	if err := s.validateRoleGraphs(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *snapshot) validateReferences() error {
	for subject, u := range s.users {
		for _, group := range u.Groups {
			if _, ok := s.groups[group]; !ok {
				return fmt.Errorf("user %s 參照不存在的 group:%s", subject, group)
			}
		}
		if err := s.validateAppRoles("user "+subject, u.AppRoles); err != nil {
			return err
		}
	}
	for name, g := range s.groups {
		if err := s.validateAppRoles("group "+name, g.AppRoles); err != nil {
			return err
		}
	}
	return nil
}

func (s *snapshot) validateAppRoles(owner string, appRoles map[string][]string) error {
	for appID, roles := range appRoles {
		app, ok := s.apps[appID]
		if !ok {
			return fmt.Errorf("%s 參照不存在的 app:%s", owner, appID)
		}
		for _, role := range roles {
			if _, ok := app.Roles[role]; !ok {
				return fmt.Errorf("%s 參照不存在的 role:%s.%s", owner, appID, role)
			}
		}
	}
	return nil
}

func (s *snapshot) validateRoleGraphs() error {
	for appID, app := range s.apps {
		for role := range app.Roles {
			if _, err := s.expandRolePermissions(appID, role, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *snapshot) resolve(subject string) IdentityAuthz {
	out := IdentityAuthz{
		AppRoles:       map[string][]string{},
		AppPermissions: map[string][]string{},
	}
	global := stringSet{}
	appRoles := map[string]stringSet{}

	if u, ok := s.users[subject]; ok {
		out.Name = u.Name
		global.addAll(u.GlobalRoles)
		mergeAppRoles(appRoles, u.AppRoles)
		for _, groupName := range u.Groups {
			if g, ok := s.groups[groupName]; ok {
				global.addAll(g.GlobalRoles)
				mergeAppRoles(appRoles, g.AppRoles)
			}
		}
	}
	for _, g := range s.groups {
		if contains(g.Members, subject) {
			global.addAll(g.GlobalRoles)
			mergeAppRoles(appRoles, g.AppRoles)
		}
	}

	out.GlobalRoles = global.sorted()
	for appID, roles := range appRoles {
		out.AppRoles[appID] = roles.sorted()
		perms := stringSet{}
		for _, role := range out.AppRoles[appID] {
			expanded, err := s.expandRolePermissions(appID, role, nil)
			if err == nil {
				perms.addAll(expanded)
			}
		}
		out.AppPermissions[appID] = perms.sorted()
	}
	return out
}

func (s *snapshot) expandRolePermissions(appID, role string, stack []string) ([]string, error) {
	app, ok := s.apps[appID]
	if !ok {
		return nil, fmt.Errorf("不存在的 app:%s", appID)
	}
	def, ok := app.Roles[role]
	if !ok {
		return nil, fmt.Errorf("不存在的 role:%s.%s", appID, role)
	}
	key := appID + "." + role
	if contains(stack, key) {
		return nil, fmt.Errorf("role includes 循環:%s -> %s", strings.Join(stack, " -> "), key)
	}
	perms := stringSet{}
	perms.addAll(def.Permissions)
	stack = append(stack, key)
	for _, included := range def.Includes {
		if _, ok := app.Roles[included]; !ok {
			return nil, fmt.Errorf("role %s.%s includes 不存在的 role:%s", appID, role, included)
		}
		expanded, err := s.expandRolePermissions(appID, included, stack)
		if err != nil {
			return nil, err
		}
		perms.addAll(expanded)
	}
	return perms.sorted(), nil
}

func cleanList(in []string) []string {
	set := stringSet{}
	set.addAll(in)
	return set.sorted()
}

func cleanMapList(in map[string][]string) map[string][]string {
	out := map[string][]string{}
	for k, v := range in {
		k = strings.TrimSpace(k)
		if k != "" {
			out[k] = cleanList(v)
		}
	}
	return out
}

func mergeAppRoles(dst map[string]stringSet, src map[string][]string) {
	for appID, roles := range src {
		set := dst[appID]
		if set == nil {
			set = stringSet{}
			dst[appID] = set
		}
		set.addAll(roles)
	}
}

func contains(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

type stringSet map[string]struct{}

func (s stringSet) addAll(list []string) {
	for _, v := range list {
		if v = strings.TrimSpace(v); v != "" {
			s[v] = struct{}{}
		}
	}
}

func (s stringSet) sorted() []string {
	out := make([]string, 0, len(s))
	for v := range s {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
