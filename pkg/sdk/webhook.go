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
	HeaderSignature = "X-AppCenter-Signature"
	HeaderEventTime = "X-AppCenter-Event-Time"
	HeaderEventID   = "X-AppCenter-Event-ID"
)

var (
	ErrWebhookSignature = errors.New("appcenter sdk: webhook 签名无效")
	ErrWebhookExpired   = errors.New("appcenter sdk: webhook 时间戳超出 5 分钟窗口")
)

// WebhookTolerance 防重放时间窗口。
var WebhookTolerance = 5 * time.Minute

// SignWebhook 计算签名（与服务端一致）。
func SignWebhook(secret, timestamp, eventID string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp + "." + eventID + "."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyWebhook 校验 X-AppCenter-Signature 与 5 分钟时间窗口。
func VerifyWebhook(projectWebhookSecret string, headers http.Header, rawBody []byte) error {
	return VerifyWebhookAt(projectWebhookSecret, headers, rawBody, time.Now())
}

// VerifyWebhookAt 指定当前时间校验。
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
