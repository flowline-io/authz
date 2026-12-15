package store

import (
	"context"
	"sync"
	"time"

	"authz/internal/ent"
	"authz/internal/ent/auditlog"
	"authz/pkg/redact"
)

func nowFn() time.Time { return time.Now() }

// AuditEntry is a redacted audit entry.
type AuditEntry struct {
	ActionType    string
	Action        string
	ProjectID     string
	ConnectionID  string
	ActorUserID   string
	ActorUsername string
	AuthLevel     string
	MatchedRuleID string
	ClientIP      string
	Summary       map[string]any
	StatusCode    int
	LatencyMS     int64
}

// AuditRepo writes audit logs asynchronously in batches.
type AuditRepo struct {
	c     *ent.Client
	ch    chan AuditEntry
	wg    sync.WaitGroup
	once  sync.Once
	stopC chan struct{}
}

func NewAuditRepo(c *ent.Client) *AuditRepo {
	a := &AuditRepo{c: c, ch: make(chan AuditEntry, 4096), stopC: make(chan struct{})}
	a.wg.Add(1)
	go a.loop()
	return a
}

// Write enqueues without blocking; drops when the queue is full (audit must not block the main path).
func (a *AuditRepo) Write(e AuditEntry) {
	if e.Summary != nil {
		clean := make(map[string]any, len(e.Summary))
		for k, v := range e.Summary {
			if redact.IsSensitiveKey(k) {
				clean[k] = redact.Mask
				continue
			}
			if s, ok := v.(string); ok {
				clean[k] = redact.String(s)
			} else {
				clean[k] = v
			}
		}
		e.Summary = clean
	}
	select {
	case a.ch <- e:
	default:
	}
}

func (a *AuditRepo) loop() {
	defer a.wg.Done()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	batch := make([]AuditEntry, 0, 64)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		builders := make([]*ent.AuditLogCreate, 0, len(batch))
		for _, e := range batch {
			b := a.c.AuditLog.Create().
				SetActionType(auditlog.ActionType(validAction(e.ActionType))).
				SetAction(e.Action).SetProjectID(e.ProjectID).SetConnectionID(e.ConnectionID).
				SetActorUserID(e.ActorUserID).SetActorUsername(e.ActorUsername).
				SetAuthLevel(auditlog.AuthLevel(validLevel(e.AuthLevel))).
				SetMatchedRuleID(e.MatchedRuleID).SetClientIP(e.ClientIP).
				SetStatusCode(e.StatusCode).SetLatencyMs(e.LatencyMS)
			if e.Summary != nil {
				b.SetRequestSummary(e.Summary)
			}
			builders = append(builders, b)
		}
		_ = a.c.AuditLog.CreateBulk(builders...).Exec(ctx)
		cancel()
		batch = batch[:0]
	}
	for {
		select {
		case e := <-a.ch:
			batch = append(batch, e)
			if len(batch) >= 64 {
				flush()
			}
		case <-t.C:
			flush()
		case <-a.stopC:
			for {
				select {
				case e := <-a.ch:
					batch = append(batch, e)
				default:
					flush()
					return
				}
			}
		}
	}
}

func validAction(s string) string {
	switch s {
	case "proxy", "admin_op", "auth", "oidc":
		return s
	}
	return "admin_op"
}

func validLevel(s string) string {
	switch s {
	case "1FA", "2FA", "api_token":
		return s
	}
	return "none"
}

// Close flushes remaining logs.
func (a *AuditRepo) Close() {
	a.once.Do(func() { close(a.stopC) })
	a.wg.Wait()
}
