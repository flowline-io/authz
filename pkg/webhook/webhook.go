// Package webhook implements third-party signature verification, Redis idempotency, routing by external_account_id, and unified internal HMAC signing.
package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	HeaderSignature = "X-Authz-Signature"
	HeaderEventTime = "X-Authz-Event-Time"
	HeaderEventID   = "X-Authz-Event-ID"
	MaxSkew         = 5 * time.Minute
)

var ErrBadSignature = errors.New("webhook: signature verification failed")

// VerifyUpstream verifies a third-party signature. style: github_sha256 | slack_v0 | plain | none.
func VerifyUpstream(style, secret string, h http.Header, body []byte, now time.Time) error {
	switch style {
	case "", "none":
		if secret == "" {
			return nil
		}
		style = "github_sha256"
	}
	if secret == "" {
		// Only the explicit "none" style allows unsigned webhooks. Any other style
		// without a configured secret would silently accept forged events.
		if style == "none" {
			return nil
		}
		return ErrBadSignature
	}
	switch style {
	case "github_sha256":
		name := h.Get("X-Hub-Signature-256")
		if name == "" {
			name = h.Get("X-Signature-256")
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if subtle.ConstantTimeCompare([]byte(want), []byte(name)) != 1 {
			return ErrBadSignature
		}
		return nil
	case "plain":
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		want := hex.EncodeToString(mac.Sum(nil))
		got := strings.TrimPrefix(h.Get("X-Webhook-Signature"), "sha256=")
		if subtle.ConstantTimeCompare([]byte(want), []byte(got)) != 1 {
			return ErrBadSignature
		}
		return nil
	case "slack_v0":
		ts := h.Get("X-Slack-Request-Timestamp")
		sec, err := strconv.ParseInt(ts, 10, 64)
		if err != nil || absDur(now.Sub(time.Unix(sec, 0))) > MaxSkew {
			return ErrBadSignature
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte("v0:" + ts + ":"))
		mac.Write(body)
		want := "v0=" + hex.EncodeToString(mac.Sum(nil))
		if subtle.ConstantTimeCompare([]byte(want), []byte(h.Get("X-Slack-Signature"))) != 1 {
			return ErrBadSignature
		}
		return nil
	}
	return fmt.Errorf("webhook: unknown signature style %s", style)
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// Sign computes the internal signature: hex(HMAC-SHA256(secret, timestamp + "." + eventID + "." + body)).
func Sign(secret, timestamp, eventID string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp + "." + eventID + "."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// SignHeaders builds internal delivery request headers.
func SignHeaders(secret, eventID string, body []byte, now time.Time) http.Header {
	ts := strconv.FormatInt(now.Unix(), 10)
	h := http.Header{}
	h.Set(HeaderEventTime, ts)
	h.Set(HeaderEventID, eventID)
	h.Set(HeaderSignature, Sign(secret, ts, eventID, body))
	return h
}

// Idempotency uses Redis SETNX for deduplication.
type Idempotency interface {
	// FirstSeen returns true the first time it is seen.
	FirstSeen(ctx context.Context, key string, ttl time.Duration) (bool, error)
}

// InboundMessage is a message written to the bus.
type InboundMessage struct {
	EventID           string `json:"event_id"`
	AppID             string `json:"app_id"`
	ConnectionID      string `json:"connection_id"`
	ExternalAccountID string `json:"external_account_id"`
	EventType         string `json:"event_type"`
	Payload           []byte `json:"payload"`
	ReceivedAt        int64  `json:"received_at"`
	ReplayOf          string `json:"replay_of,omitempty"`
	OnlyProject       string `json:"only_project,omitempty"`
}

// DeliveryMessage is a DLQ message.
type DeliveryMessage struct {
	InboundMessage
	ProjectID  string `json:"project_id"`
	ForwardURL string `json:"forward_url"`
	Attempts   int    `json:"attempts"`
	LastError  string `json:"last_error"`
}
