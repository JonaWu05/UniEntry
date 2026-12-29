package auth

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"

	"github.com/JonaWu05/UniEntry/entryauth"
	"github.com/JonaWu05/UniEntry/internal/permission"
)

// adminGuard 確認呼叫者為管理員,並回傳其身分。
// 中介層(entryauth.Middleware)只驗 JWT,帳號現況與管理權限一律在此再驗一次:
// 帳號不存在、密碼已更改或 token 不帶指紋回 401(需重新登入),非管理員回 403。
func (a *Auth) adminGuard(w http.ResponseWriter, r *http.Request) (entryauth.Identity, bool) {
	id, ok := entryauth.FromContext(r.Context())
	if !ok || !a.SessionCurrent(id) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "登入已失效,請重新登入"})
		return entryauth.Identity{}, false
	}
	if !a.IsAdmin(id.Subject) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "需要管理員權限"})
		return entryauth.Identity{}, false
	}
	return id, true
}

// purgePermissions 清除 subject 在權限設定中的角色與群組成員身分。
// 於刪除帳號「之前」呼叫:清理失敗就中止刪除,管理員可直接重試;
// 若順序相反,失敗時帳號已不存在而無法重試,殘留角色會被之後的同名帳號繼承。
func (a *Auth) purgePermissions(w http.ResponseWriter, subject string) bool {
	if a.permissions == nil {
		return true
	}
	if err := a.permissions.RemoveSubject(subject); err != nil {
		slog.Error("清除權限設定失敗,已中止刪除", "subject", subject, "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "清除權限設定失敗,帳號未刪除:" + err.Error()})
		return false
	}
	return true
}

// ReloadHandler 處理 POST /api/admin/reload:重新載入帳號、權限設定與工具清單(免重啟)。
// 帳號與權限一起生效:任一檔解析失敗即回 400,兩者都保留原有設定。
// 工具清單不影響授權,失敗時仍回 200 並以 warning 說明,不阻擋權限變更生效。
func (a *Auth) ReloadHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := a.adminGuard(w, r)
	if !ok {
		return
	}
	err := a.accounts.reloadThen(func() error {
		if a.permissions == nil {
			return nil
		}
		if err := a.permissions.Reload(); err != nil {
			return fmt.Errorf("權限設定:%w", err)
		}
		return nil
	})
	if err != nil {
		slog.Warn("重新載入失敗,保留原有設定", "by", id.Username, "err", err)
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "重新載入失敗,帳號與權限都維持原設定。" + err.Error()})
		return
	}
	resp := map[string]any{"status": "ok"}
	if a.reloadApps != nil {
		if err := a.reloadApps(); err != nil {
			slog.Warn("工具清單重新載入失敗,保留原有清單", "by", id.Username, "err", err)
			resp["warning"] = "帳號與權限已重新載入,但工具清單未更新:" + err.Error()
		}
	}
	slog.Info("設定已由管理員手動重新載入", "by", id.Username)
	writeJSON(w, http.StatusOK, resp)
}

// OverviewHandler 處理 GET /api/admin/overview:回傳帳號 / 白名單 / 管理員總覽(不含任何密碼 hash)。
func (a *Auth) OverviewHandler(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.adminGuard(w, r); !ok {
		return
	}

	locals := a.accounts.LocalUsernames()
	sort.Strings(locals)

	dlist := a.accounts.DiscordList()
	sort.Slice(dlist, func(i, j int) bool { return dlist[i].ID < dlist[j].ID })
	discordOut := make([]map[string]any, 0, len(dlist))
	for _, d := range dlist {
		discordOut = append(discordOut, map[string]any{"id": d.ID, "label": d.Label})
	}

	admins := a.accounts.AdminSubjects()
	sort.Strings(admins)

	// groups:各 group 及其成員(名稱 + 身分鍵),供「群組成員」指派用;未啟用權限設定時為空陣列。
	groups := []map[string]any{}
	if a.permissions != nil {
		for _, g := range a.permissions.GroupList() {
			members := make([]map[string]any, 0, len(g.Members))
			for _, m := range g.Members {
				members = append(members, map[string]any{"subject": m.Subject, "name": m.Name})
			}
			groups = append(groups, map[string]any{"name": g.Name, "members": members})
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"local":   locals,
		"discord": discordOut,
		"admins":  admins,
		"groups":  groups,
	})
}

// AddGroupMemberHandler 處理 POST /api/admin/group/member/add:把一個身分鍵加入既有 group。
// 只指派到既有 group;name 留空由對方登入後自動補上。
// 非 owner 只能加入角色不超過自己的 group。
func (a *Auth) AddGroupMemberHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := a.adminGuard(w, r)
	if !ok {
		return
	}
	if a.permissions == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "未啟用權限設定"})
		return
	}
	var req struct {
		Group   string `json:"group"`
		Subject string `json:"subject"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Group, req.Subject = strings.TrimSpace(req.Group), strings.TrimSpace(req.Subject)
	if !a.guardOwner(w, id, req.Subject) {
		return
	}
	if err := ValidateSubject(req.Subject); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	add := func() error { return a.permissions.AddGroupMemberAs(id.Subject, req.Group, req.Subject) }
	if a.isOwner(id.Subject) {
		add = func() error { return a.permissions.AddGroupMember(req.Group, req.Subject, "") }
	}
	err := add()
	if errors.Is(err, permission.ErrGrantExceeds) {
		slog.Warn("拒絕一般管理員加入權限較高的群組成員", "by", id.Subject, "group", req.Group, "subject", req.Subject)
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "此群組的權限超過你的權限,只有 owner 可以加入成員"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	slog.Info("管理員新增群組成員", "by", id.Username, "group", req.Group, "subject", req.Subject)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// RemoveGroupMemberHandler 處理 POST /api/admin/group/member/remove:把一個身分鍵移出既有 group。
func (a *Auth) RemoveGroupMemberHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := a.adminGuard(w, r)
	if !ok {
		return
	}
	if a.permissions == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "未啟用權限設定"})
		return
	}
	var req struct {
		Group   string `json:"group"`
		Subject string `json:"subject"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Group, req.Subject = strings.TrimSpace(req.Group), strings.TrimSpace(req.Subject)
	if !a.guardOwner(w, id, req.Subject) {
		return
	}
	if err := a.permissions.RemoveGroupMember(req.Group, req.Subject); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	slog.Info("管理員移除群組成員", "by", id.Username, "group", req.Group, "subject", req.Subject)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// CreateUserHandler 處理 POST /api/admin/user/create:新增本地帳號。
func (a *Auth) CreateUserHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := a.adminGuard(w, r)
	if !ok {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if !a.guardOwner(w, id, localPrefix+req.Username) {
		return
	}
	if err := ValidateUsername(req.Username); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	hash, err := HashPassword(req.Password)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if err := a.accounts.CreateUser(req.Username, hash); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	slog.Info("管理員新增本地帳號", "by", id.Username, "user", req.Username)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// SetUserPasswordHandler 處理 POST /api/admin/user/password:管理員重設某本地帳號密碼。
func (a *Auth) SetUserPasswordHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := a.adminGuard(w, r)
	if !ok {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if !a.guardOwner(w, id, localPrefix+req.Username) {
		return
	}
	hash, err := HashPassword(req.Password)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if err := a.accounts.SetPassword(req.Username, hash); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	slog.Info("管理員重設帳號密碼", "by", id.Username, "user", req.Username)
	if id.Subject == localPrefix+req.Username {
		a.renewCookie(w, req.Username, hash)
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// DeleteUserHandler 處理 POST /api/admin/user/delete:刪除本地帳號及其角色與群組成員身分。
// 自我保護:不可刪除自己(避免把自己鎖在外面);
// 若該帳號是「最後一位管理員」也拒絕(刪除會連帶移除其管理員身分,造成鎖死)。
func (a *Auth) DeleteUserHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := a.adminGuard(w, r)
	if !ok {
		return
	}
	var req struct {
		Username string `json:"username"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	subject := localPrefix + req.Username
	if !a.guardOwner(w, id, subject) {
		return
	}
	if subject == id.Subject {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "不可刪除自己的帳號"})
		return
	}
	if a.accounts.IsAdmin(subject) && len(a.accounts.AdminSubjects()) <= 1 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "不可刪除最後一位管理員的帳號"})
		return
	}
	if !a.accounts.HasUser(req.Username) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "帳號不存在:" + req.Username})
		return
	}
	if !a.purgePermissions(w, subject) {
		return
	}
	if err := a.accounts.DeleteUser(req.Username); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	slog.Info("管理員刪除本地帳號", "by", id.Username, "user", req.Username)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// AddDiscordHandler 處理 POST /api/admin/discord/add:加入 Discord 登入白名單(label 為選填備註)。
func (a *Auth) AddDiscordHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := a.adminGuard(w, r)
	if !ok {
		return
	}
	var req struct {
		ID    string `json:"id"`
		Label string `json:"label"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.ID = strings.TrimSpace(req.ID)
	if !a.guardOwner(w, id, discordPrefix+req.ID) {
		return
	}
	if err := a.accounts.AddDiscord(req.ID, req.Label); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	slog.Info("管理員新增 Discord 白名單", "by", id.Username, "id", req.ID)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// SetDiscordLabelHandler 處理 POST /api/admin/discord/label:更新某 Discord 白名單項目的顯示備註。
func (a *Auth) SetDiscordLabelHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := a.adminGuard(w, r)
	if !ok {
		return
	}
	var req struct {
		ID    string `json:"id"`
		Label string `json:"label"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.ID = strings.TrimSpace(req.ID)
	if !a.guardOwner(w, id, discordPrefix+req.ID) {
		return
	}
	if err := a.accounts.SetDiscordLabel(req.ID, req.Label); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	slog.Info("管理員更新 Discord 備註", "by", id.Username, "id", req.ID, "label", req.Label)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// RemoveDiscordHandler 處理 POST /api/admin/discord/remove:移出 Discord 登入白名單,
// 並清除其角色與群組成員身分。
// 自我保護:不可移除自己;若該 ID 是最後一位管理員也拒絕(移除白名單會連帶移除管理員身分)。
func (a *Auth) RemoveDiscordHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := a.adminGuard(w, r)
	if !ok {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.ID = strings.TrimSpace(req.ID)
	subject := discordPrefix + req.ID
	if !a.guardOwner(w, id, subject) {
		return
	}
	if subject == id.Subject {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "不可移除自己"})
		return
	}
	if a.accounts.IsAdmin(subject) && len(a.accounts.AdminSubjects()) <= 1 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "不可移除最後一位管理員"})
		return
	}
	if !a.purgePermissions(w, subject) {
		return
	}
	if err := a.accounts.RemoveDiscord(req.ID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	slog.Info("管理員移除 Discord 白名單", "by", id.Username, "id", req.ID)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// AddAdminHandler 處理 POST /api/admin/admin/add:把 subject 身分鍵加入管理員名單。
func (a *Auth) AddAdminHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := a.adminGuard(w, r)
	if !ok {
		return
	}
	var req struct {
		Subject string `json:"subject"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Subject = strings.TrimSpace(req.Subject)
	if !a.guardOwner(w, id, req.Subject) {
		return
	}
	if err := a.accounts.AddAdmin(req.Subject); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	slog.Info("管理員新增管理員", "by", id.Username, "subject", req.Subject)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// RemoveAdminHandler 處理 POST /api/admin/admin/remove:把 subject 移出管理員名單。
// 自我保護:不可把自己移出、不可移除最後一位管理員(避免鎖死)。
func (a *Auth) RemoveAdminHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := a.adminGuard(w, r)
	if !ok {
		return
	}
	var req struct {
		Subject string `json:"subject"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Subject = strings.TrimSpace(req.Subject)
	if !a.guardOwner(w, id, req.Subject) {
		return
	}
	if req.Subject == id.Subject {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "不可把自己移出管理員名單"})
		return
	}
	if len(a.accounts.AdminSubjects()) <= 1 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "不可移除最後一位管理員"})
		return
	}
	if err := a.accounts.RemoveAdmin(req.Subject); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	slog.Info("管理員移除管理員", "by", id.Username, "subject", req.Subject)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}
