// Package notify 提供告警与验证通知通道（Webhook / 企业微信 / 飞书风格 JSON / 日志）。
package notify

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/bytedance/sonic"
)

// Event 为一条通知。
type Event struct {
	Type     string         `json:"type"` // token_refresh_failed / rate_limited / regulation_locked / password_reset
	Severity string         `json:"severity"`
	Title    string         `json:"title"`
	Message  string         `json:"message"`
	Fields   map[string]any `json:"fields,omitempty"`
	Time     time.Time      `json:"time"`
}

// Notifier 通知接口。
type Notifier interface {
	Notify(ctx context.Context, e Event) error
}

// LogFunc 日志回调。
type LogFunc func(msg string, e Event)

// Multi 组合多个通知器，并记录最近事件（供管理台展示）。
type Multi struct {
	mu       sync.Mutex
	targets  []Notifier
	recent   []Event
	logf     LogFunc
	maxItems int
}

func NewMulti(logf LogFunc, targets ...Notifier) *Multi {
	return &Multi{targets: targets, logf: logf, maxItems: 100}
}

func (m *Multi) Notify(ctx context.Context, e Event) error {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	m.mu.Lock()
	m.recent = append(m.recent, e)
	if len(m.recent) > m.maxItems {
		m.recent = m.recent[len(m.recent)-m.maxItems:]
	}
	m.mu.Unlock()
	if m.logf != nil {
		m.logf("notify: "+e.Title, e)
	}
	var firstErr error
	for _, t := range m.targets {
		if err := t.Notify(ctx, e); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Recent 返回最近通知（新的在前）。
func (m *Multi) Recent() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Event, 0, len(m.recent))
	for i := len(m.recent) - 1; i >= 0; i-- {
		out = append(out, m.recent[i])
	}
	return out
}

// Webhook 通过 HTTP POST JSON 发送通知。
type Webhook struct {
	URL    string
	Client *http.Client
}

func NewWebhook(url string) *Webhook {
	return &Webhook{URL: url, Client: &http.Client{Timeout: 5 * time.Second}}
}

func (w *Webhook) Notify(ctx context.Context, e Event) error {
	if w.URL == "" {
		return nil
	}
	b, err := sonic.Marshal(e)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := w.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("notify: webhook 返回 %d", resp.StatusCode)
	}
	return nil
}
