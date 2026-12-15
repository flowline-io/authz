package notify

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSMTPNotifyDeliversAndRedacts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		_, _ = conn.Write([]byte("220 local ESMTP\r\n"))
		var data strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					_, _ = conn.Write([]byte("250 ok\r\n"))
					got <- data.String()
					continue
				}
				data.WriteString(line)
				continue
			}
			switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
			case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
				_, _ = conn.Write([]byte("250 local\r\n"))
			case strings.HasPrefix(cmd, "DATA"):
				inData = true
				_, _ = conn.Write([]byte("354 send\r\n"))
			case strings.HasPrefix(cmd, "QUIT"):
				_, _ = conn.Write([]byte("221 bye\r\n"))
				return
			default:
				_, _ = conn.Write([]byte("250 ok\r\n"))
			}
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	m := NewSMTP(SMTPConfig{Host: "127.0.0.1", Port: port, From: "authz@example.com", To: []string{"ops@example.com"}, TLS: "none"})
	err = m.Notify(context.Background(), Event{Type: "password_reset", Title: "Password reset\r\nBcc: x@evil", Time: time.Now(),
		Fields: map[string]any{"username": "alice", "reset_link": "https://auth.example/portal/reset/confirm?token=abc", "client_secret": "s3cr3t"}})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case msg := <-got:
		if strings.Contains(msg, "\nBcc:") {
			t.Fatalf("header injection: %s", msg)
		}
		if !strings.Contains(msg, "username: alice") || !strings.Contains(msg, "client_secret: [REDACTED]") {
			t.Fatalf("unexpected body: %s", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no message delivered")
	}
}
