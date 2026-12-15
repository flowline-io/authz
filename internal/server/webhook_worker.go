package server

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ThreeDotsLabs/watermill/message"
	"github.com/bytedance/sonic"
	"github.com/google/uuid"

	"authz/internal/ent/webhookevent"
	"authz/internal/store"
	"authz/pkg/event"
	"authz/pkg/webhook"
)

// RunWebhookWorker consumes webhook.inbound and delivers only to projects subscribed to that connection; failed retries go to the DLQ.
func (a *App) RunWebhookWorker(ctx context.Context) error {
	msgs, err := a.Bus.Subscribe(ctx, "authz-webhook", "worker-1", event.TopicWebhookInbound)
	if err != nil {
		return err
	}
	// Do not follow redirects: a subscriber endpoint must not be able to bounce a signed
	// delivery (and its body) to another host, including internal addresses.
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case m, ok := <-msgs:
				if !ok {
					return
				}
				a.handleInbound(ctx, client, m)
				m.Ack()
			}
		}
	}()
	return nil
}

func matchEvent(types []string, t string) bool {
	if len(types) == 0 {
		return true
	}
	for _, x := range types {
		if x == "*" || x == t {
			return true
		}
	}
	return false
}

func (a *App) handleInbound(ctx context.Context, client *http.Client, m *message.Message) {
	var in webhook.InboundMessage
	if err := sonic.Unmarshal(m.Payload, &in); err != nil {
		return
	}
	connID, err := uuid.Parse(in.ConnectionID)
	if err != nil {
		return
	}
	subs, err := a.Webhooks.Subscriptions(ctx, connID)
	if err != nil {
		return
	}
	for _, s := range subs {
		if in.OnlyProject != "" && s.ProjectID != in.OnlyProject {
			continue
		}
		if !matchEvent(s.EventTypes, in.EventType) {
			continue
		}
		cid := connID
		appID, err := uuid.Parse(in.AppID)
		if err != nil {
			return
		}
		_, _ = a.Webhooks.RecordEvent(ctx, store.EventRecord{EventID: in.EventID, AppID: appID, ConnectionID: &cid,
			ProjectID: s.ProjectID, EventType: in.EventType, ExternalAccountID: in.ExternalAccountID, Payload: in.Payload,
			ForwardURL: s.ForwardURL, Status: webhookevent.DeliveryStatusPending})
		a.deliver(ctx, client, in, s.ProjectID, s.ForwardURL)
	}
}

func (a *App) deliver(ctx context.Context, client *http.Client, in webhook.InboundMessage, projectID, forwardURL string) {
	secret, err := a.Webhooks.ProjectSigningSecret(ctx, projectID)
	if err != nil {
		secret = ""
	}
	var lastErr string
	attempts := 0
	for attempts < 3 {
		attempts++
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, forwardURL, bytes.NewReader(in.Payload))
		if err != nil {
			lastErr = err.Error()
			break
		}
		req.Header.Set("Content-Type", "application/json")
		for k, vs := range webhook.SignHeaders(secret, in.EventID, in.Payload, time.Now()) {
			req.Header[k] = vs
		}
		req.Header.Set("X-Authz-Connection-ID", in.ConnectionID)
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				_ = a.Webhooks.UpdateDelivery(ctx, in.EventID, projectID, forwardURL, webhookevent.DeliveryStatusDelivered, attempts, "")
				return
			}
			lastErr = fmt.Sprintf("status %d", resp.StatusCode)
		} else {
			lastErr = err.Error()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(attempts) * 500 * time.Millisecond):
		}
	}
	_ = a.Webhooks.UpdateDelivery(ctx, in.EventID, projectID, forwardURL, webhookevent.DeliveryStatusDead, attempts, lastErr)
	dlq := webhook.DeliveryMessage{InboundMessage: in, ProjectID: projectID, ForwardURL: forwardURL, Attempts: attempts, LastError: lastErr}
	b, _ := sonic.Marshal(dlq)
	_, _ = a.Bus.Publish(event.TopicWebhookDLQ, b, nil)
}

var _ = strings.TrimSpace
