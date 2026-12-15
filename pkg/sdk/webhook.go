package sdk

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"time"
)

const (
	HeaderSignature = "X-Authz-Signature"
	HeaderEventTime = "X-Authz-Event-Time"
	HeaderEventID   = "X-Authz-Event-ID"
)

var (
	ErrWebhookSignature = errors.New("authz sdk: invalid webhook signature")
	ErrWebhookExpired   = errors.New("authz sdk: webhook timestamp is outside the 5-minute window")
)

// WebhookTolerance is the replay-protection time window.
var WebhookTolerance = 5 * time.Minute

// SignWebhook computes the signature (same as the server).
func SignWebhook(secret, timestamp, eventID string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp + "." + eventID + "."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyWebhook validates X-Authz-Signature and a 5-minute time window.
func VerifyWebhook(projectWebhookSecret string, headers http.Header, rawBody []byte) error {
	return VerifyWebhookAt(projectWebhookSecret, headers, rawBody, time.Now())
}

// VerifyWebhookAt validates at a given current time.
func VerifyWebhookAt(secret string, headers http.Header, rawBody []byte, now time.Time) error {
	ts := headers.Get(HeaderEventTime)
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return ErrWebhookSignature
	}
	d := now.Sub(time.Unix(sec, 0))
	if d < 0 {
		d = -d
	}
	if d > WebhookTolerance {
		return ErrWebhookExpired
	}
	want := SignWebhook(secret, ts, headers.Get(HeaderEventID), rawBody)
	if subtle.ConstantTimeCompare([]byte(want), []byte(headers.Get(HeaderSignature))) != 1 {
		return ErrWebhookSignature
	}
	return nil
}
