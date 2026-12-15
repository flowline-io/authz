// Package connector handles provider protocol metadata, credential injection, and JSONPath extraction.
package connector

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/bytedance/sonic"
	"github.com/tidwall/gjson"
)

const (
	AuthOAuth2       = "oauth2"
	AuthBearer       = "bearer"
	AuthAPIKeyHeader = "api_key_header"
	AuthBasic        = "basic"
)

// AuthConfig corresponds to providers.auth_config.
type AuthConfig struct {
	AuthURL                string            `json:"auth_url,omitempty"`
	TokenURL               string            `json:"token_url,omitempty"`
	AuthStyle              string            `json:"auth_style,omitempty"` // in_header | in_params
	ExtraAuthParams        map[string]string `json:"extra_auth_params,omitempty"`
	PKCEEnabled            bool              `json:"pkce_enabled,omitempty"`
	InjectHeader           string            `json:"inject_header,omitempty"`
	InjectPrefix           string            `json:"inject_prefix,omitempty"`
	WebhookAccountIDPath   string            `json:"webhook_account_id_path,omitempty"`
	WebhookSignatureHeader string            `json:"webhook_signature_header,omitempty"`
	WebhookSignatureStyle  string            `json:"webhook_signature_style,omitempty"` // github_sha256 | slack_v0 | plain
	WebhookEventIDHeader   string            `json:"webhook_event_id_header,omitempty"`
	WebhookEventTypePath   string            `json:"webhook_event_type_path,omitempty"`
	DefaultScopes          []string          `json:"default_scopes,omitempty"`
}

// ParseAuthConfig parses from a map.
func ParseAuthConfig(m map[string]any) (AuthConfig, error) {
	var c AuthConfig
	if len(m) == 0 {
		return c, nil
	}
	b, err := sonic.Marshal(m)
	if err != nil {
		return c, err
	}
	err = sonic.Unmarshal(b, &c)
	return c, err
}

// Credential is the credential view needed for injection.
type Credential struct {
	AccessToken string
	APIKey      string
	Username    string
	Password    string
}

// Inject injects credentials into upstream request headers by auth_type.
func Inject(h http.Header, authType string, cfg AuthConfig, cred Credential) {
	switch authType {
	case AuthOAuth2, AuthBearer:
		tok := cred.AccessToken
		if tok == "" {
			tok = cred.APIKey
		}
		header := cfg.InjectHeader
		if header == "" {
			header = "Authorization"
		}
		prefix := cfg.InjectPrefix
		if prefix == "" && strings.EqualFold(header, "Authorization") {
			prefix = "Bearer "
		}
		if tok != "" {
			h.Set(header, prefix+tok)
		}
	case AuthAPIKeyHeader:
		header := cfg.InjectHeader
		if header == "" {
			header = "X-API-Key"
		}
		key := cred.APIKey
		if key == "" {
			key = cred.AccessToken
		}
		if key != "" {
			h.Set(header, cfg.InjectPrefix+key)
		}
	case AuthBasic:
		h.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(cred.Username+":"+cred.Password)))
	}
}

// ExtractJSONPath extracts a JSONPath (supports $.a.b[0].c).
func ExtractJSONPath(body []byte, path string) string {
	if path == "" || len(body) == 0 {
		return ""
	}
	p := strings.TrimPrefix(path, "$")
	p = strings.TrimPrefix(p, ".")
	p = strings.ReplaceAll(p, "[", ".")
	p = strings.ReplaceAll(p, "]", "")
	r := gjson.GetBytes(body, p)
	if !r.Exists() {
		return ""
	}
	if r.Type == gjson.Number {
		return strconv.FormatFloat(r.Float(), 'f', -1, 64)
	}
	return r.String()
}

// ValidateOrigin checks that base_url is Origin only.
func ValidateOrigin(base string) error {
	u, err := url.Parse(base)
	if err != nil {
		return err
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return errors.New("connector: base_url must be an http(s) origin")
	}
	if u.Host == "" {
		return errors.New("connector: base_url is missing host")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("connector: base_url must be an origin only and must not contain a path or query: %s", base)
	}
	return nil
}
