package server

import (
	"context"
	"time"

	"github.com/bytedance/sonic"

	"authz/pkg/event"
)

// SLOEvent is broadcast on the iam.slo topic whenever a user is signed out everywhere.
type SLOEvent struct {
	UserID  string    `json:"user_id"`
	Reason  string    `json:"reason"`
	Revoked int       `json:"revoked_sessions"`
	Time    time.Time `json:"time"`
}

// RevokeAllSessions signs a user out of every session (sessions are deleted from Redis, so every
// instance rejects them on the next request) and broadcasts an iam.slo event for subscribers.
func (a *App) RevokeAllSessions(ctx context.Context, userID, reason string) (int, error) {
	n, err := a.Sessions.RevokeAll(ctx, userID)
	if err != nil {
		return n, err
	}
	if a.Bus != nil {
		b, _ := sonic.Marshal(SLOEvent{UserID: userID, Reason: reason, Revoked: n, Time: time.Now()})
		_, _ = a.Bus.Publish(event.TopicIAMLogout, b, map[string]string{"reason": reason})
	}
	return n, nil
}
