// Package permission loads UniEntry's centralized authorization settings.
package permission

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/JonaWu05/UniEntry/internal/fsutil"
)

// IdentityAuthz is the fully expanded authorization data that goes into JWTs.
type IdentityAuthz struct {
	Name           string
	GlobalRoles    []string
	AppRoles       map[string][]string
	AppPermissions map[string][]string
}

type Role struct {
	Includes    []string `json:"includes,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
}

type App struct {
	Roles map[string]Role `json:"roles"`
}

type User struct {
	Subject     string              `json:"subject"`
	Name        string              `json:"name"`
	GlobalRoles []string            `json:"global_roles,omitempty"`
	Groups      []string            `json:"groups,omitempty"`
	AppRoles    map[string][]string `json:"app_roles,omitempty"`
}

// Member 為 group 的一名成員:穩定身分鍵 Subject + 給人辨識用的顯示名稱 Name。
// Name 純供人閱讀,resolve 只依 Subject 比對;留空時會在該使用者登入後由
// NoteLogin 自動補上其當下的登入名稱(手動填的優先,不覆蓋)。
// 為相容早期「純字串陣列」寫法,UnmarshalJSON 同時接受裸字串(視為只有 Subject)。
type Member struct {
	Subject string `json:"subject"`
	Name    string `json:"name"`
}

// UnmarshalJSON 接受兩種寫法:裸字串 "discord:123"(舊格式)或物件
// {"subject":"discord:123","name":"小明"}。
func (m *Member) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil { // 舊格式:裸字串
		m.Subject, m.Name = strings.TrimSpace(s), ""
		return nil
	}
	type alias Member // 避免遞迴呼叫本方法
	var a alias
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	m.Subject, m.Name = strings.TrimSpace(a.Subject), strings.TrimSpace(a.Name)
	return nil
}

type Group struct {
	Members     []Member            `json:"members"`
	GlobalRoles []string            `json:"global_roles,omitempty"`
	AppRoles    map[string][]string `json:"app_roles,omitempty"`
}

type file struct {
	Users  []User           `json:"users,omitempty"`
	Groups map[string]Group `json:"groups,omitempty"`
	Apps   map[string]App   `json:"apps,omitempty"`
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
// so existing UniEntry deployments keep working until premission.json is added.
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

// NoteLogin 於使用者登入通過後呼叫:若設定檔中該 subject 的顯示名稱仍為空
// (users 條目或任一 group 的 member),自動補上其當下登入名稱。
// 手動填的名稱優先、不覆蓋;沒有可補的欄位就不寫檔(先讀快照做快速判斷,
// 避免每次登入都動磁碟)。寫檔失敗回錯,由呼叫端記 log、不影響登入。
func (r *Registry) NoteLogin(subject, username string) error {
	subject = strings.TrimSpace(subject)
	username = strings.TrimSpace(username)
	if subject == "" || username == "" {
		return nil
	}
	r.mu.RLock()
	need := r.snap != nil && r.snap.hasEmptyName(subject)
	r.mu.RUnlock()
	if !need {
		return nil
	}
	return r.mutate(func(f *file) (bool, error) {
		changed := false
		for i := range f.Users {
			if strings.TrimSpace(f.Users[i].Subject) == subject && strings.TrimSpace(f.Users[i].Name) == "" {
				f.Users[i].Name = username
				changed = true
			}
		}
		for name, g := range f.Groups {
			for i := range g.Members {
				if strings.TrimSpace(g.Members[i].Subject) == subject && strings.TrimSpace(g.Members[i].Name) == "" {
					g.Members[i].Name = username
					changed = true
				}
			}
			f.Groups[name] = g
		}
		return changed, nil
	})
}

// GroupView 為某 group 的唯讀快照:名稱 + 依 subject 排序的成員清單,供管理總覽顯示。
type GroupView struct {
	Name    string   `json:"name"`
	Members []Member `json:"members"`
}

// GroupList 回傳目前所有 group 及其成員(依 group 名稱、成員 subject 排序),供管理介面列出。
func (r *Registry) GroupList() []GroupView {
	r.mu.RLock()
	s := r.snap
	r.mu.RUnlock()
	out := make([]GroupView, 0, len(s.groups))
	for name, g := range s.groups {
		members := make([]Member, len(g.Members))
		copy(members, g.Members)
		sort.Slice(members, func(i, j int) bool { return members[i].Subject < members[j].Subject })
		out = append(out, GroupView{Name: name, Members: members})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// AddGroupMember 把一個 subject 加入既有 group(冪等 upsert)。group 不存在則回錯
// (只指派到既有 group,不在此建立 group)。name 通常留空,待該人登入後由 NoteLogin 補上;
// 若既有成員名稱為空且此次提供了非空 name,則補上(不覆蓋已有名稱)。
func (r *Registry) AddGroupMember(group, subject, name string) error {
	return r.addGroupMember("", group, subject, name)
}

// ErrGrantExceeds 表示 group 帶有操作者自己沒有的角色,不可由其加入成員。
var ErrGrantExceeds = errors.New("此群組的權限超過操作者")

// AddGroupMemberAs 同 AddGroupMember,但 group 的角色不得超過 grantor 目前擁有的角色,
// 否則回傳 ErrGrantExceeds。判斷以磁碟上的設定為準,因為寫入後生效的就是那一份。
func (r *Registry) AddGroupMemberAs(grantor, group, subject string) error {
	return r.addGroupMember(grantor, group, subject, "")
}

// addGroupMember 為上述兩者的共同實作;grantor 為空字串時不檢查角色範圍。
func (r *Registry) addGroupMember(grantor, group, subject, name string) error {
	group = strings.TrimSpace(group)
	subject = strings.TrimSpace(subject)
	name = strings.TrimSpace(name)
	if group == "" {
		return fmt.Errorf("group 不可為空")
	}
	if subject == "" {
		return fmt.Errorf("subject 不可為空")
	}
	return r.mutate(func(f *file) (bool, error) {
		g, ok := f.Groups[group]
		if !ok {
			return false, fmt.Errorf("group 不存在:%s", group)
		}
		if grantor != "" {
			s, err := buildSnapshot(*f)
			if err != nil {
				return false, err
			}
			if !s.canGrant(grantor, g) {
				return false, ErrGrantExceeds
			}
		}
		for i := range g.Members {
			if strings.TrimSpace(g.Members[i].Subject) == subject {
				if strings.TrimSpace(g.Members[i].Name) == "" && name != "" {
					g.Members[i].Name = name
					f.Groups[group] = g
					return true, nil
				}
				return false, nil // 已是成員,冪等
			}
		}
		g.Members = append(g.Members, Member{Subject: subject, Name: name})
		f.Groups[group] = g
		return true, nil
	})
}

// RemoveGroupMember 把一個 subject 移出既有 group。group 不存在則回錯;
// 該 subject 本就不在 group 內則為無操作(不寫檔)。
func (r *Registry) RemoveGroupMember(group, subject string) error {
	group = strings.TrimSpace(group)
	subject = strings.TrimSpace(subject)
	return r.mutate(func(f *file) (bool, error) {
		g, ok := f.Groups[group]
		if !ok {
			return false, fmt.Errorf("group 不存在:%s", group)
		}
		filtered := g.Members[:0:0]
		removed := false
		for _, m := range g.Members {
			if strings.TrimSpace(m.Subject) == subject {
				removed = true
				continue
			}
			filtered = append(filtered, m)
		}
		g.Members = filtered
		f.Groups[group] = g
		return removed, nil
	})
}

// RemoveSubject 移除 subject 的 users 項目與所有 group 成員身分,供刪除帳號時呼叫。
// 沒有任何相關項目時為無操作(不寫檔)。
func (r *Registry) RemoveSubject(subject string) error {
	subject = strings.TrimSpace(subject)
	return r.mutate(func(f *file) (bool, error) {
		changed := false
		users := f.Users[:0:0]
		for _, u := range f.Users {
			if strings.TrimSpace(u.Subject) == subject {
				changed = true
				continue
			}
			users = append(users, u)
		}
		f.Users = users
		for name, g := range f.Groups {
			members := g.Members[:0:0]
			for _, m := range g.Members {
				if strings.TrimSpace(m.Subject) != subject {
					members = append(members, m)
				}
			}
			if len(members) != len(g.Members) {
				g.Members = members
				f.Groups[name] = g
				changed = true
			}
		}
		return changed, nil
	})
}

// HasPermission 判斷 subject 目前在 app 是否具備 permission(完全相符,不支援萬用字元)。
func (r *Registry) HasPermission(subject, app, permission string) bool {
	return contains(r.Resolve(subject).AppPermissions[app], permission)
}

// mutate 以 read-modify-write 更新 premission.json:讀檔 → fn 修改(回傳是否有變動與錯誤)
// → 有變動才驗證、原子寫回並就地替換快照;驗證不通過時檔案保持原樣。整個過程持寫鎖以序列化並發變動。
// 與 internal/auth 的 Accounts.mutate 同一套路(此檔無密鑰,故權限用 0o644)。
func (r *Registry) mutate(fn func(*file) (bool, error)) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	data, err := os.ReadFile(r.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // 沒有設定檔,沒有可補的東西
		}
		return err
	}
	var f file
	if err := json.Unmarshal(data, &f); err != nil {
		return err
	}
	changed, err := fn(&f)
	if err != nil {
		return err
	}
	if !changed {
		return nil // 無變動,不寫檔
	}
	s, err := buildSnapshot(f)
	if err != nil {
		return err
	}
	out, err := json.MarshalIndent(&f, "", "  ")
	if err != nil {
		return err
	}
	if err := fsutil.AtomicWrite(r.path, out, 0o644); err != nil {
		return err
	}
	r.snap = s
	return nil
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
	if err := json.Unmarshal(data, &f); err != nil {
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
		g.Members = cleanMembers(g.Members)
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

// hasEmptyName 判斷設定檔中是否有屬於 subject、但顯示名稱仍為空的欄位
// (users 條目或任一 group member);供 NoteLogin 快速判斷是否需要寫檔。
func (s *snapshot) hasEmptyName(subject string) bool {
	if u, ok := s.users[subject]; ok && strings.TrimSpace(u.Name) == "" {
		return true
	}
	for _, g := range s.groups {
		for _, m := range g.Members {
			if m.Subject == subject && strings.TrimSpace(m.Name) == "" {
				return true
			}
		}
	}
	return false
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
		if membersContain(g.Members, subject) {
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

// canGrant 判斷 grantor 是否擁有 g 帶來的每一個角色。app 角色包含經 includes 取得者;
// 以角色而非權限比對,因為其他服務可能直接依角色名稱授權。
// 呼叫端須先確認 grantor 是管理員,因此全域角色 admin 視為已擁有。
func (s *snapshot) canGrant(grantor string, g Group) bool {
	have := s.resolve(grantor)
	for _, role := range cleanList(g.GlobalRoles) {
		if role != "admin" && !contains(have.GlobalRoles, role) {
			return false
		}
	}
	for appID, roles := range cleanMapList(g.AppRoles) {
		held := stringSet{}
		for _, role := range have.AppRoles[appID] {
			s.collectRoles(appID, role, held)
		}
		for _, role := range roles {
			if _, ok := held[role]; !ok {
				return false
			}
		}
	}
	return true
}

// collectRoles 把 role 與其 includes 的所有角色加入 out。
func (s *snapshot) collectRoles(appID, role string, out stringSet) {
	if _, ok := out[role]; ok {
		return
	}
	out[role] = struct{}{}
	for _, included := range s.apps[appID].Roles[role].Includes {
		s.collectRoles(appID, included, out)
	}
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

// cleanMembers 整理 group 成員:trim subject、丟棄空 subject、依 subject 去重
// (保留第一筆,若後出現的重複項帶有名稱而先前為空則補上)。
func cleanMembers(in []Member) []Member {
	seen := map[string]int{} // subject -> index in out
	out := make([]Member, 0, len(in))
	for _, m := range in {
		subj := strings.TrimSpace(m.Subject)
		if subj == "" {
			continue
		}
		name := strings.TrimSpace(m.Name)
		if idx, ok := seen[subj]; ok {
			if out[idx].Name == "" && name != "" {
				out[idx].Name = name
			}
			continue
		}
		seen[subj] = len(out)
		out = append(out, Member{Subject: subj, Name: name})
	}
	return out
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

func membersContain(members []Member, subject string) bool {
	for _, m := range members {
		if m.Subject == subject {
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
