package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestWeComNotify(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
	}))
	defer srv.Close()
	if err := NewWeCom(srv.URL).Notify(context.Background(), Event{Type: "rate_limited", Severity: "warn", Title: "429"}); err != nil {
		t.Fatal(err)
	}
	if got["msgtype"] != "text" {
		t.Fatalf("unexpected payload: %v", got)
	}
}

func TestFeishuNotifySigns(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer srv.Close()
	f := NewFeishu(srv.URL, "secret")
	f.now = func() time.Time { return time.Unix(1700000000, 0) }
	if err := f.Notify(context.Background(), Event{Type: "regulation_locked", Title: "locked"}); err != nil {
		t.Fatal(err)
	}
	if got["msg_type"] != "text" || got["timestamp"] != "1700000000" || got["sign"] != feishuSign("secret", 1700000000) {
		t.Fatalf("unexpected payload: %v", got)
	}
}

func TestFeishuNotifyReportsRejection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":19021,"msg":"sign match fail"}`))
	}))
	defer srv.Close()
	if err := NewFeishu(srv.URL, "").Notify(context.Background(), Event{Title: "x"}); err == nil {
		t.Fatal("expected error")
	}
}
