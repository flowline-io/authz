// Package config loads strongly typed non-secret config with viper + pflag (leaf foundation package).
// The KEK master key may only come from env AUTHZ_KEK or the read-only file pointed to by kek_file.
package config

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

type Config struct {
	Server   ServerConfig   `mapstructure:"server"`
	Database DatabaseConfig `mapstructure:"database"`
	Redis    RedisConfig    `mapstructure:"redis"`
	Log      LogConfig      `mapstructure:"log"`
	Session  SessionConfig  `mapstructure:"session"`
	Security SecurityConfig `mapstructure:"security"`
	Proxy    ProxyConfig    `mapstructure:"proxy"`
	WebAuthn WebAuthnConfig `mapstructure:"webauthn"`
	OIDC     OIDCConfig     `mapstructure:"oidc"`
	Notify   NotifyConfig   `mapstructure:"notify"`
	// ExternalLogin configures external OAuth/OIDC identity providers usable as a first factor.
	ExternalLogin ExternalLoginConfig `mapstructure:"external_login"`
}

type ServerConfig struct {
	Addr            string        `mapstructure:"addr"`
	ExternalURL     string        `mapstructure:"external_url"`
	TrustedProxies  []string      `mapstructure:"trusted_proxies"`
	ShutdownTimeout time.Duration `mapstructure:"shutdown_timeout"`
	BodyLimitMB     int           `mapstructure:"body_limit_mb"`
}

type DatabaseConfig struct {
	DSN          string `mapstructure:"dsn"`
	MaxOpenConns int    `mapstructure:"max_open_conns"`
	MaxIdleConns int    `mapstructure:"max_idle_conns"`
}

type RedisConfig struct {
	Addr     string `mapstructure:"addr"`
	Password string `mapstructure:"password"`
	DB       int    `mapstructure:"db"`
	Prefix   string `mapstructure:"prefix"`
}

type LogConfig struct {
	Level string `mapstructure:"level"`
	File  string `mapstructure:"file"`
	JSON  bool   `mapstructure:"json"`
}

type SessionConfig struct {
	CookieName         string        `mapstructure:"cookie_name"`
	CookieDomain       string        `mapstructure:"cookie_domain"`
	CookieSecure       bool          `mapstructure:"cookie_secure"`
	Inactivity         time.Duration `mapstructure:"inactivity"`
	Expiration         time.Duration `mapstructure:"expiration"`
	RememberMeDuration time.Duration `mapstructure:"remember_me_duration"`
}

type SecurityConfig struct {
	KEKFile              string        `mapstructure:"kek_file"`
	KEKVersion           int           `mapstructure:"kek_version"`
	AllowedRedirectHosts []string      `mapstructure:"allowed_redirect_hosts"`
	RegulationMaxRetries int           `mapstructure:"regulation_max_retries"`
	RegulationFindTime   time.Duration `mapstructure:"regulation_find_time"`
	RegulationBanTime    time.Duration `mapstructure:"regulation_ban_time"`
}

type ProxyConfig struct {
	EgressProxyURL       string        `mapstructure:"egress_proxy_url"`
	Timeout              time.Duration `mapstructure:"timeout"`
	AllowPrivateUpstream bool          `mapstructure:"allow_private_upstream"`
	AllowInsecureHTTP    bool          `mapstructure:"allow_insecure_http"`
}

type WebAuthnConfig struct {
	RPID          string   `mapstructure:"rp_id"`
	RPDisplayName string   `mapstructure:"rp_display_name"`
	RPOrigins     []string `mapstructure:"rp_origins"`
}

type OIDCConfig struct {
	Issuer         string        `mapstructure:"issuer"`
	AccessTokenTTL time.Duration `mapstructure:"access_token_ttl"`
	IDTokenTTL     time.Duration `mapstructure:"id_token_ttl"`
	RefreshTTL     time.Duration `mapstructure:"refresh_token_ttl"`
	AuthCodeTTL    time.Duration `mapstructure:"auth_code_ttl"`
}

type NotifyConfig struct {
	WebhookURL string `mapstructure:"webhook_url"`
	// SMTP email channel; enabled when smtp_host, smtp_from and smtp_to are set.
	// Prefer AUTHZ_NOTIFY_SMTP_PASSWORD over writing the password in the config file.
	SMTPHost     string   `mapstructure:"smtp_host"`
	SMTPPort     int      `mapstructure:"smtp_port"`
	SMTPUsername string   `mapstructure:"smtp_username"`
	SMTPPassword string   `mapstructure:"smtp_password"`
	SMTPFrom     string   `mapstructure:"smtp_from"`
	SMTPTo       []string `mapstructure:"smtp_to"`
	SMTPTLS      string   `mapstructure:"smtp_tls"` // starttls (default) | tls | none
	// WeCom group robot webhook URL (https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...).
	WeComWebhookURL string `mapstructure:"wecom_webhook_url"`
	// Feishu custom bot webhook URL (https://open.feishu.cn/open-apis/bot/v2/hook/...).
	FeishuWebhookURL string `mapstructure:"feishu_webhook_url"`
	// FeishuSecret is the optional signature secret of the Feishu bot.
	FeishuSecret string `mapstructure:"feishu_secret"`
}

// ExternalLoginConfig lists external identity providers for 1FA login.
type ExternalLoginConfig struct {
	Providers []ExternalProviderConfig `mapstructure:"providers"`
}

// ExternalProviderConfig is one external OAuth 2.0 / OIDC login provider.
// Prefer env AUTHZ_EXTERNAL_LOGIN_<ID>_CLIENT_SECRET (ID upper-cased, '-' replaced by '_')
// over writing client_secret in the config file.
type ExternalProviderConfig struct {
	ID           string   `mapstructure:"id"`
	DisplayName  string   `mapstructure:"display_name"`
	ClientID     string   `mapstructure:"client_id"`
	ClientSecret string   `mapstructure:"client_secret"`
	AuthURL      string   `mapstructure:"auth_url"`
	TokenURL     string   `mapstructure:"token_url"`
	UserinfoURL  string   `mapstructure:"userinfo_url"`
	Scopes       []string `mapstructure:"scopes"`
	// UsernameClaim, when set, matches the local account by that userinfo claim against users.username.
	// Otherwise the account is matched by verified email against users.email.
	UsernameClaim string `mapstructure:"username_claim"`
	// EmailClaim defaults to "email".
	EmailClaim string `mapstructure:"email_claim"`
	// AllowedEmailDomains optionally restricts which email domains may log in.
	AllowedEmailDomains []string `mapstructure:"allowed_email_domains"`
	// DisablePKCE turns off PKCE S256 (enabled by default).
	DisablePKCE bool `mapstructure:"disable_pkce"`
}

var externalIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// Default returns the default config.
func Default() *Config {
	return &Config{
		Server:   ServerConfig{Addr: ":8080", ExternalURL: "http://localhost:8080", ShutdownTimeout: 15 * time.Second, BodyLimitMB: 64},
		Database: DatabaseConfig{DSN: "postgres://authz:authz@localhost:5432/authz?sslmode=disable", MaxOpenConns: 20, MaxIdleConns: 5},
		Redis:    RedisConfig{Addr: "localhost:6379", Prefix: "authz:"},
		Log:      LogConfig{Level: "info"},
		Session: SessionConfig{CookieName: "authz_session", CookieSecure: true,
			Inactivity: 30 * time.Minute, Expiration: 12 * time.Hour, RememberMeDuration: 30 * 24 * time.Hour},
		Security: SecurityConfig{KEKVersion: 1, RegulationMaxRetries: 5, RegulationFindTime: 2 * time.Minute, RegulationBanTime: 5 * time.Minute},
		Proxy:    ProxyConfig{Timeout: 60 * time.Second},
		WebAuthn: WebAuthnConfig{RPID: "localhost", RPDisplayName: "authz", RPOrigins: []string{"http://localhost:8080"}},
		OIDC: OIDCConfig{Issuer: "http://localhost:8080", AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour,
			RefreshTTL: 30 * 24 * time.Hour, AuthCodeTTL: 5 * time.Minute},
	}
}

// Flags registers command-line flags.
func Flags(fs *pflag.FlagSet) {
	fs.StringP("config", "c", "authz.yaml", "Path to the config file")
	fs.String("server.addr", "", "Listen address")
}

// Load reads config: defaults < file < env (AUTHZ_*) < flags.
func Load(fs *pflag.FlagSet) (*Config, error) {
	v := viper.New()
	d := Default()
	v.SetDefault("server.addr", d.Server.Addr)
	v.SetDefault("server.external_url", d.Server.ExternalURL)
	v.SetDefault("server.shutdown_timeout", d.Server.ShutdownTimeout)
	v.SetDefault("server.body_limit_mb", d.Server.BodyLimitMB)
	v.SetDefault("database.dsn", d.Database.DSN)
	v.SetDefault("database.max_open_conns", d.Database.MaxOpenConns)
	v.SetDefault("database.max_idle_conns", d.Database.MaxIdleConns)
	v.SetDefault("redis.addr", d.Redis.Addr)
	v.SetDefault("redis.prefix", d.Redis.Prefix)
	v.SetDefault("log.level", d.Log.Level)
	v.SetDefault("session.cookie_name", d.Session.CookieName)
	v.SetDefault("session.cookie_secure", d.Session.CookieSecure)
	v.SetDefault("session.inactivity", d.Session.Inactivity)
	v.SetDefault("session.expiration", d.Session.Expiration)
	v.SetDefault("session.remember_me_duration", d.Session.RememberMeDuration)
	v.SetDefault("security.kek_version", d.Security.KEKVersion)
	v.SetDefault("security.regulation_max_retries", d.Security.RegulationMaxRetries)
	v.SetDefault("security.regulation_find_time", d.Security.RegulationFindTime)
	v.SetDefault("security.regulation_ban_time", d.Security.RegulationBanTime)
	v.SetDefault("proxy.timeout", d.Proxy.Timeout)
	v.SetDefault("webauthn.rp_id", d.WebAuthn.RPID)
	v.SetDefault("webauthn.rp_display_name", d.WebAuthn.RPDisplayName)
	v.SetDefault("webauthn.rp_origins", d.WebAuthn.RPOrigins)
	v.SetDefault("oidc.issuer", d.OIDC.Issuer)
	v.SetDefault("oidc.access_token_ttl", d.OIDC.AccessTokenTTL)
	v.SetDefault("oidc.id_token_ttl", d.OIDC.IDTokenTTL)
	v.SetDefault("oidc.refresh_token_ttl", d.OIDC.RefreshTTL)
	v.SetDefault("oidc.auth_code_ttl", d.OIDC.AuthCodeTTL)

	path := "authz.yaml"
	if fs != nil {
		if p, err := fs.GetString("config"); err == nil && p != "" {
			path = p
		}
	}
	v.SetConfigFile(path)
	if err := v.ReadInConfig(); err != nil {
		var nf viper.ConfigFileNotFoundError
		if !errors.As(err, &nf) && !os.IsNotExist(err) {
			if _, statErr := os.Stat(path); statErr == nil {
				return nil, fmt.Errorf("read config: %w", err)
			}
		}
	}
	v.SetEnvPrefix("AUTHZ")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()
	// Bind explicitly so Unmarshal can read values provided only via environment variables.
	for _, k := range []string{"database.dsn", "redis.addr", "redis.password", "server.addr", "server.external_url", "security.kek_file", "oidc.issuer"} {
		_ = v.BindEnv(k)
	}
	if fs != nil {
		if fs.Changed("server.addr") {
			s, _ := fs.GetString("server.addr")
			v.Set("server.addr", s)
		}
	}
	cfg := Default()
	if err := v.Unmarshal(cfg); err != nil {
		return nil, fmt.Errorf("unmarshal config: %w", err)
	}
	// Only inspect the config file itself; env AUTHZ_KEK is a valid KEK source.
	if f, err := os.ReadFile(path); err == nil {
		for _, line := range strings.Split(string(f), "\n") {
			l := strings.ToLower(strings.TrimSpace(line))
			if strings.HasPrefix(l, "kek:") || strings.HasPrefix(l, "kek_base64:") || strings.HasPrefix(l, "master_key:") {
				return nil, errors.New("config: KEK must not be written in the config file; use AUTHZ_KEK or security.kek_file")
			}
		}
	}
	return cfg, cfg.Validate()
}

// Validate validates configuration.
func (c *Config) Validate() error {
	if c.Database.DSN == "" {
		return errors.New("config: database.dsn must not be empty")
	}
	if c.Redis.Addr == "" {
		return errors.New("config: redis.addr must not be empty")
	}
	switch c.Notify.SMTPTLS {
	case "", "starttls", "tls", "none":
	default:
		return errors.New("config: notify.smtp_tls must be starttls, tls, or none")
	}
	seen := map[string]bool{}
	for i := range c.ExternalLogin.Providers {
		p := &c.ExternalLogin.Providers[i]
		p.ID = strings.TrimSpace(p.ID)
		if p.ID == "" || !externalIDRe.MatchString(p.ID) {
			return errors.New("config: external_login.providers[].id must be non-empty and contain only letters, digits, '-' or '_'")
		}
		if seen[p.ID] {
			return fmt.Errorf("config: duplicate external_login provider id %q", p.ID)
		}
		seen[p.ID] = true
		if env := os.Getenv("AUTHZ_EXTERNAL_LOGIN_" + strings.ToUpper(strings.ReplaceAll(p.ID, "-", "_")) + "_CLIENT_SECRET"); env != "" {
			p.ClientSecret = env
		}
		if p.ClientID == "" || p.AuthURL == "" || p.TokenURL == "" || p.UserinfoURL == "" {
			return fmt.Errorf("config: external_login provider %q requires client_id, auth_url, token_url and userinfo_url", p.ID)
		}
		if p.DisplayName == "" {
			p.DisplayName = p.ID
		}
		if p.EmailClaim == "" {
			p.EmailClaim = "email"
		}
	}
	if c.Security.KEKVersion <= 0 {
		c.Security.KEKVersion = 1
	}
	return nil
}
