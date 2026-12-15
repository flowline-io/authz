package sdk

import (
	"net/http"
	"testing"
	"time"
)

func TestVerifyWebhook(t *testing.T) {
	body := []byte(`{"a":1}`)
	now := time.Now()
	h := http.Header{}
	ts := now.Unix()
	h.Set(HeaderEventTime, itoa(ts))
	h.Set(HeaderEventID, "evt-1")
	h.Set(HeaderSignature, SignWebhook("secret", itoa(ts), "evt-1", body))
	if err := VerifyWebhookAt("secret", h, body, now); err != nil {
		t.Fatal(err)
	}
	if err := VerifyWebhookAt("other", h, body, now); err == nil {
		t.Fatal("expected signature error")
	}
	if err := VerifyWebhookAt("secret", h, body, now.Add(10*time.Minute)); err != ErrWebhookExpired {
		t.Fatalf("expected expired, got %v", err)
	}
}

func itoa(n int64) string {
	return time.Unix(n, 0).Format("") + fmtInt(n)
}

func fmtInt(n int64) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestPKCE(t *testing.T) {
	v, c := GeneratePKCE()
	if len(v) < 43 || len(c) != 43 {
		t.Fatalf("bad pkce %d %d", len(v), len(c))
	}
}
