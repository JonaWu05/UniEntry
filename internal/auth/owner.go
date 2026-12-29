package auth

import (
	"log/slog"
	"net/http"

	"github.com/JonaWu05/UniEntry/entryauth"
)

// ownerRole 為最高的全域角色,只能在 premission.json 直接指派或經由群組取得。
const ownerRole = "owner"

// isOwner 判斷 subject 目前是否被指派 owner,不要求帳號已存在:
// 預先指派但尚未建立的帳號同樣受保護,避免一般管理員建立該帳號而取得 owner。
func (a *Auth) isOwner(subject string) bool {
	if a.permissions == nil {
		return false
	}
	for _, role := range a.permissions.Resolve(subject).GlobalRoles {
		if role == ownerRole {
			return true
		}
	}
	return false
}

// guardOwner 限制只有 owner 可以變更 owner 的帳號、白名單、管理員身分與群組。
// subject 須已正規化(去除前後空白)。拒絕時回 403 並回傳 false。
func (a *Auth) guardOwner(w http.ResponseWriter, actor entryauth.Identity, subject string) bool {
	if !a.isOwner(subject) || a.isOwner(actor.Subject) {
		return true
	}
	slog.Warn("拒絕一般管理員變更 owner", "by", actor.Subject, "subject", subject)
	writeJSON(w, http.StatusForbidden, map[string]any{"error": "只有 owner 可以變更 owner 的帳號"})
	return false
}

// guardOwnerGroup 限制只有 owner 可以把成員加入帶有 owner 角色的群組。
func (a *Auth) guardOwnerGroup(w http.ResponseWriter, actor entryauth.Identity, group string) bool {
	if !a.permissions.GroupHasGlobalRole(group, ownerRole) || a.isOwner(actor.Subject) {
		return true
	}
	slog.Warn("拒絕一般管理員加入 owner 群組成員", "by", actor.Subject, "group", group)
	writeJSON(w, http.StatusForbidden, map[string]any{"error": "只有 owner 可以變更 owner 群組的成員"})
	return false
}
