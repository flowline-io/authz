package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"sort"
	"strings"
	"time"

	"github.com/bytedance/sonic"

	"authz/pkg/redact"
)

// SMTPConfig configures the email notification channel.
type SMTPConfig struct {
	Host     string
	Port     int
	Username string
	Password string
	From     string
	To       []string
	// TLS selects the transport security: "starttls" (default), "tls" (implicit TLS), or "none".
	TLS string
}

// SMTP sends notifications as plain-text email via net/smtp.
type SMTP struct {
	cfg     SMTPConfig
	timeout time.Duration
}

func NewSMTP(cfg SMTPConfig) *SMTP {
	if cfg.Port <= 0 {
		cfg.Port = 587
	}
	if cfg.TLS == "" {
		cfg.TLS = "starttls"
	}
	return &SMTP{cfg: cfg, timeout: 10 * time.Second}
}

func (m *SMTP) Notify(ctx context.Context, e Event) error {
	if m.cfg.Host == "" || len(m.cfg.To) == 0 || m.cfg.From == "" {
		return nil
	}
	msg := m.build(e)
	addr := net.JoinHostPort(m.cfg.Host, fmt.Sprint(m.cfg.Port))
	d := net.Dialer{Timeout: m.timeout}
	var conn net.Conn
	var err error
	if m.cfg.TLS == "tls" {
		conn, err = (&tls.Dialer{NetDialer: &d, Config: &tls.Config{ServerName: m.cfg.Host, MinVersion: tls.VersionTLS12}}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("notify: smtp dial: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(m.timeout))
	c, err := smtp.NewClient(conn, m.cfg.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("notify: smtp: %w", err)
	}
	defer c.Close()
	if m.cfg.TLS == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("notify: smtp server does not offer STARTTLS")
		}
		if err := c.StartTLS(&tls.Config{ServerName: m.cfg.Host, MinVersion: tls.VersionTLS12}); err != nil {
			return fmt.Errorf("notify: smtp starttls: %w", err)
		}
	}
	if m.cfg.Username != "" {
		if m.cfg.TLS == "none" {
			return errors.New("notify: smtp authentication requires TLS")
		}
		if err := c.Auth(smtp.PlainAuth("", m.cfg.Username, m.cfg.Password, m.cfg.Host)); err != nil {
			return fmt.Errorf("notify: smtp auth: %w", err)
		}
	}
	if err := c.Mail(m.cfg.From); err != nil {
		return fmt.Errorf("notify: smtp from: %w", err)
	}
	for _, rcpt := range m.cfg.To {
		if err := c.Rcpt(rcpt); err != nil {
			return fmt.Errorf("notify: smtp rcpt: %w", err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("notify: smtp data: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func (m *SMTP) build(e Event) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", m.cfg.From)
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(m.cfg.To, ", "))
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", sanitizeHeader("[authz] "+e.Title)))
	fmt.Fprintf(&b, "Date: %s\r\n", e.Time.Format(time.RFC1123Z))
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n")
	fmt.Fprintf(&b, "Type: %s\r\nSeverity: %s\r\n", e.Type, e.Severity)
	if e.Message != "" {
		fmt.Fprintf(&b, "\r\n%s\r\n", e.Message)
	}
	keys := make([]string, 0, len(e.Fields))
	for k := range e.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := fmt.Sprint(e.Fields[k])
		if s, ok := e.Fields[k].(string); ok {
			v = s
		} else if _, err := sonic.Marshal(e.Fields[k]); err == nil {
			raw, _ := sonic.Marshal(e.Fields[k])
			v = string(raw)
		}
		if redact.IsSensitiveKey(k) {
			v = redact.Mask
		} else {
			v = redact.String(v)
		}
		fmt.Fprintf(&b, "%s: %s\r\n", k, v)
	}
	return []byte(b.String())
}

func sanitizeHeader(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}
