// Package redact provides SecretString and response/error-body redactors to prevent log leakage (leaf foundation package).
package redact

import (
	"regexp"
	"strings"
)

const Mask = "[REDACTED]"

// SecretString shows only a mask in any formatting, JSON serialization, and zerolog output.
type SecretString string

func (s SecretString) String() string { return Mask }

func (s SecretString) GoString() string { return Mask }

// Reveal returns plaintext; call only where encryption/credential injection requires it.
func (s SecretString) Reveal() string { return string(s) }

func (s SecretString) IsZero() bool { return s == "" }

func (s SecretString) MarshalJSON() ([]byte, error) { return []byte(`"` + Mask + `"`), nil }

func (s *SecretString) UnmarshalJSON(b []byte) error {
	v := strings.Trim(string(b), `"`)
	if v == "null" {
		v = ""
	}
	*s = SecretString(v)
	return nil
}

func (s SecretString) MarshalText() ([]byte, error) { return []byte(Mask), nil }

// sensitiveKeys are field names that must be redacted (compared in lowercase).
var sensitiveKeys = []string{
	"password", "passwd", "secret", "token", "access_token", "refresh_token", "id_token",
	"api_key", "apikey", "client_secret", "authorization", "cookie", "totp", "recovery_code",
	"private_key", "webhook_secret", "code_verifier",
}

var (
	jsonKV   = regexp.MustCompile(`(?i)"([a-z0-9_\-]*(?:password|secret|token|api_?key|authorization|cookie|recovery_code|private_key)[a-z0-9_\-]*)"\s*:\s*"(?:\\.|[^"\\])*"`)
	bearer   = regexp.MustCompile(`(?i)(bearer|basic)\s+[A-Za-z0-9._\-+/=]+`)
	formKV   = regexp.MustCompile(`(?i)\b(access_token|refresh_token|client_secret|password|api_key|code_verifier)=([^&\s"]+)`)
	ghTokens = regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_\-]{16,}|xox[baprs]-[A-Za-z0-9\-]{10,})`)
)

// IsSensitiveKey reports whether a field name is sensitive.
func IsSensitiveKey(k string) bool {
	lk := strings.ToLower(k)
	for _, s := range sensitiveKeys {
		if strings.Contains(lk, s) {
			return true
		}
	}
	return false
}

// Body redacts JSON / form / text response or error bodies.
func Body(b []byte) []byte {
	s := string(b)
	s = jsonKV.ReplaceAllString(s, `"$1":"`+Mask+`"`)
	s = formKV.ReplaceAllString(s, "$1="+Mask)
	s = bearer.ReplaceAllString(s, "$1 "+Mask)
	s = ghTokens.ReplaceAllString(s, Mask)
	return []byte(s)
}

// String redacts a string.
func String(s string) string { return string(Body([]byte(s))) }

// Headers returns a redacted copy of request headers.
func Headers(h map[string][]string) map[string][]string {
	out := make(map[string][]string, len(h))
	for k, v := range h {
		lk := strings.ToLower(k)
		if IsSensitiveKey(lk) || lk == "x-project-token" || lk == "proxy-authorization" || strings.HasPrefix(lk, "x-hub-signature") || strings.HasPrefix(lk, "x-authz-signature") {
			out[k] = []string{Mask}
			continue
		}
		out[k] = append([]string(nil), v...)
	}
	return out
}
