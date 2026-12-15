package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bytedance/sonic"
)

// formatText renders an event as plain text shared by chat channels.
func formatText(e Event) string {
	var b strings.Builder
	b.WriteString("[authz]")
	if e.Severity != "" {
		b.WriteString("[")
		b.WriteString(strings.ToUpper(e.Severity))
		b.WriteString("]")
	}
	b.WriteString(" ")
	b.WriteString(e.Title)
	if e.Message != "" {
		b.WriteString("\n")
		b.WriteString(e.Message)
	}
	if e.Type != "" {
		b.WriteString("\ntype: ")
		b.WriteString(e.Type)
	}
	keys := make([]string, 0, len(e.Fields))
	for k := range e.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteString("\n")
		b.WriteString(k)
		b.WriteString(": ")
		fmt.Fprint(&b, e.Fields[k])
	}
	if !e.Time.IsZero() {
		b.WriteString("\ntime: ")
		b.WriteString(e.Time.Format(time.RFC3339))
	}
	return b.String()
}

func postJSON(ctx context.Context, client *http.Client, url string, payload any) ([]byte, error) {
	b, err := sonic.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode >= 300 {
		return body, fmt.Errorf("notify: endpoint returned %d", resp.StatusCode)
	}
	return body, nil
}

// WeCom sends notifications to a WeCom (WeChat Work) group robot webhook.
type WeCom struct {
	URL    string
	Client *http.Client
}

// NewWeCom creates a WeCom robot channel.
func NewWeCom(url string) *WeCom {
	return &WeCom{URL: url, Client: &http.Client{Timeout: 5 * time.Second}}
}

// Notify posts a text message in the WeCom robot format.
func (w *WeCom) Notify(ctx context.Context, e Event) error {
	if w.URL == "" {
		return nil
	}
	body, err := postJSON(ctx, w.Client, w.URL, map[string]any{
		"msgtype": "text",
		"text":    map[string]any{"content": formatText(e)},
	})
	if err != nil {
		return err
	}
	var r struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if len(body) > 0 && sonic.Unmarshal(body, &r) == nil && r.ErrCode != 0 {
		return fmt.Errorf("notify: wecom returned errcode %d", r.ErrCode)
	}
	return nil
}

// Feishu sends notifications to a Feishu (Lark) custom bot webhook.
type Feishu struct {
	URL    string
	Secret string // optional signature secret
	Client *http.Client
	now    func() time.Time
}

// NewFeishu creates a Feishu bot channel. secret may be empty when signing is disabled on the bot.
func NewFeishu(url, secret string) *Feishu {
	return &Feishu{URL: url, Secret: secret, Client: &http.Client{Timeout: 5 * time.Second}, now: time.Now}
}

// feishuSign computes the Feishu custom bot signature: base64(HMAC-SHA256(key = timestamp+"\n"+secret, message = "")).
func feishuSign(secret string, ts int64) string {
	m := hmac.New(sha256.New, []byte(strconv.FormatInt(ts, 10)+"\n"+secret))
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// Notify posts a text message in the Feishu bot format.
func (f *Feishu) Notify(ctx context.Context, e Event) error {
	if f.URL == "" {
		return nil
	}
	payload := map[string]any{
		"msg_type": "text",
		"content":  map[string]any{"text": formatText(e)},
	}
	if f.Secret != "" {
		ts := f.now().Unix()
		payload["timestamp"] = strconv.FormatInt(ts, 10)
		payload["sign"] = feishuSign(f.Secret, ts)
	}
	body, err := postJSON(ctx, f.Client, f.URL, payload)
	if err != nil {
		return err
	}
	var r struct {
		Code       *int `json:"code"`
		StatusCode *int `json:"StatusCode"`
	}
	if len(body) > 0 && sonic.Unmarshal(body, &r) == nil {
		if (r.Code != nil && *r.Code != 0) || (r.StatusCode != nil && *r.StatusCode != 0) {
			return fmt.Errorf("notify: feishu rejected the message")
		}
	}
	return nil
}
