package server

import (
	"appcenter/internal/store"
	"appcenter/pkg/iam/session"
)

func storeAudit(kind, action string, s *session.SessionState) store.AuditEntry {
	e := store.AuditEntry{ActionType: kind, Action: action}
	if s != nil {
		e.ActorUserID, e.ActorUsername, e.AuthLevel = s.UserID, s.Username, s.AuthenticationLevel.String()
	}
	return e
}
