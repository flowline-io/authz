// Package oidc implements a lightweight OIDC 1.0 Provider (AuthCode+PKCE S256, EdDSA/RS256, JWKS, Revoke, SLO) without fosite/dex.
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/url"
	"strings"
	"time"

	"github.com/bytedance/sonic"

	"authz/pkg/iam/session"
)

// Client is an OIDC client view.
type Client struct {
	ClientID            string
	ClientSecretHash    string // sha256 hex; empty for public clients
	ClientType          string
	RedirectURIs        []string
	PostLogoutRedirects []string
	Scopes              []string
	RequirePKCE         bool
	AuthorizationPolicy string // one_factor | two_factor
	ConsentMode         string // implicit | explicit
	Enabled             bool
	ProjectID           string
}

// AuthCode holds authorization-code data.
type AuthCode struct {
	ClientID      string            `json:"client_id"`
	UserID        string            `json:"user_id"`
	Username      string            `json:"username"`
	Email         string            `json:"email"`
	Name          string            `json:"name"`
	Groups        []string          `json:"groups"`
	RedirectURI   string            `json:"redirect_uri"`
	Scope         string            `json:"scope"`
	Nonce         string            `json:"nonce"`
	CodeChallenge string            `json:"code_challenge"`
	Level         session.AuthLevel `json:"level"`
	AMR           []string          `json:"amr"`
	AuthTime      time.Time         `json:"auth_time"`
	SessionID     string            `json:"session_id"`
}

// RefreshGrant holds refresh-token data.
type RefreshGrant struct {
	ClientID string            `json:"client_id"`
	UserID   string            `json:"user_id"`
	Username string            `json:"username"`
	Email    string            `json:"email"`
	Name     string            `json:"name"`
	Groups   []string          `json:"groups"`
	Scope    string            `json:"scope"`
	Level    session.AuthLevel `json:"level"`
	AMR      []string          `json:"amr"`
	AuthTime time.Time         `json:"auth_time"`
}

// AccessGrant holds access-token data (opaque token stored in Redis).
type AccessGrant struct {
	ClientID string            `json:"client_id"`
	UserID   string            `json:"user_id"`
	Username string            `json:"username"`
	Email    string            `json:"email"`
	Name     string            `json:"name"`
	Groups   []string          `json:"groups"`
	Scope    string            `json:"scope"`
	Level    session.AuthLevel `json:"level"`
	Exp      int64             `json:"exp"`
}

// StoredKey is the stored signing-key view.
type StoredKey struct {
	KID        string
	Algorithm  string
	PublicPEM  string
	PrivatePEM string
	Status     string
	ExpiresAt  *time.Time
}

// ClientStore stores clients.
type ClientStore interface {
	GetClient(ctx context.Context, clientID string) (*Client, error)
}

// KeyStore stores signing keys.
type KeyStore interface {
	ListVerifiableKeys(ctx context.Context) ([]StoredKey, error)
	ActiveKey(ctx context.Context) (*StoredKey, error)
	RotateKey(ctx context.Context, algorithm string) (*StoredKey, error)
}

// GrantStore is temporary storage for auth codes/tokens (Redis, one-time consume).
type GrantStore interface {
	Put(ctx context.Context, kind, key string, value []byte, ttl time.Duration) error
	Take(ctx context.Context, kind, key string) ([]byte, error) // take and delete; missing returns nil, nil
	Get(ctx context.Context, kind, key string) ([]byte, error)
	Delete(ctx context.Context, kind, key string) error
}

// UserLookup checks user status for userinfo and refresh.
type UserLookup interface {
	UserActive(ctx context.Context, userID string) (bool, error)
}

type Config struct {
	Issuer         string
	AccessTokenTTL time.Duration
	IDTokenTTL     time.Duration
	RefreshTTL     time.Duration
	AuthCodeTTL    time.Duration
}

// Provider is the OIDC provider.
type Provider struct {
	cfg     Config
	clients ClientStore
	keys    KeyStore
	grants  GrantStore
	users   UserLookup
}

func NewProvider(cfg Config, clients ClientStore, keys KeyStore, grants GrantStore, users UserLookup) *Provider {
	if cfg.AccessTokenTTL <= 0 {
		cfg.AccessTokenTTL = time.Hour
	}
	if cfg.IDTokenTTL <= 0 {
		cfg.IDTokenTTL = time.Hour
	}
	if cfg.RefreshTTL <= 0 {
		cfg.RefreshTTL = 30 * 24 * time.Hour
	}
	if cfg.AuthCodeTTL <= 0 {
		cfg.AuthCodeTTL = 5 * time.Minute
	}
	cfg.Issuer = strings.TrimRight(cfg.Issuer, "/")
	return &Provider{cfg: cfg, clients: clients, keys: keys, grants: grants, users: users}
}

func (p *Provider) Issuer() string { return p.cfg.Issuer }

// Error is an OAuth error.
type Error struct {
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
	Status      int    `json:"-"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Description }

func oerr(code, desc string, status int) *Error {
	return &Error{Code: code, Description: desc, Status: status}
}

// Discovery document.
func (p *Provider) Discovery() map[string]any {
	i := p.cfg.Issuer
	return map[string]any{
		"issuer":                                i,
		"authorization_endpoint":                i + "/oauth2/authorize",
		"token_endpoint":                        i + "/oauth2/token",
		"userinfo_endpoint":                     i + "/oauth2/userinfo",
		"jwks_uri":                              i + "/.well-known/jwks.json",
		"introspection_endpoint":                i + "/oauth2/introspect",
		"revocation_endpoint":                   i + "/oauth2/revoke",
		"end_session_endpoint":                  i + "/oauth2/logout",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"EdDSA", "RS256"},
		"scopes_supported":                      []string{"openid", "profile", "email", "groups", "offline_access"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
		"code_challenge_methods_supported":      []string{"S256"},
		"acr_values_supported":                  []string{"one_factor", "two_factor"},
		"claims_supported":                      []string{"sub", "iss", "aud", "exp", "iat", "nonce", "acr", "amr", "auth_time", "preferred_username", "email", "name", "groups"},
	}
}

// JWKS returns active + verify_only public keys.
func (p *Provider) JWKS(ctx context.Context) (map[string]any, error) {
	keys, err := p.keys.ListVerifiableKeys(ctx)
	if err != nil {
		return nil, err
	}
	out := []JWK{}
	for _, k := range keys {
		if k.Status == "retired" {
			continue
		}
		j, err := PublicJWK(k.KID, k.Algorithm, k.PublicPEM)
		if err != nil {
			continue
		}
		out = append(out, j)
	}
	return map[string]any{"keys": out}, nil
}

// AuthorizeRequest holds authorize request parameters.
type AuthorizeRequest struct {
	ResponseType        string
	ClientID            string
	RedirectURI         string
	Scope               string
	State               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	ACRValues           string
	Prompt              string
}

type AuthorizeOutcome int

const (
	OutcomeIssueCode AuthorizeOutcome = iota
	OutcomeLoginRequired
	OutcomeStepUpRequired
	OutcomeConsentRequired
)

// AuthorizeResult is the authorize result.
type AuthorizeResult struct {
	Outcome  AuthorizeOutcome
	Client   *Client
	Redirect string // success or error redirect
	ACR      string
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func appendQuery(base string, kv map[string]string) string {
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	q := u.Query()
	for k, v := range kv {
		if v != "" {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// RequiredACR computes the required authentication level.
func RequiredACR(c *Client, acrValues string) string {
	for _, v := range strings.Fields(acrValues) {
		if v == "two_factor" || v == "2" {
			return "two_factor"
		}
	}
	if c.AuthorizationPolicy == "two_factor" {
		return "two_factor"
	}
	return "one_factor"
}

// Authorize validates the authorize request and decides the next step. consented means the user already approved.
func (p *Provider) Authorize(ctx context.Context, req AuthorizeRequest, s *session.SessionState, sessionID string, consented bool) (*AuthorizeResult, *Error) {
	client, err := p.clients.GetClient(ctx, req.ClientID)
	if err != nil || client == nil || !client.Enabled {
		return nil, oerr("invalid_client", "unknown or disabled client_id", 400)
	}
	if req.RedirectURI == "" || !contains(client.RedirectURIs, req.RedirectURI) {
		return nil, oerr("invalid_request", "redirect_uri is not in the allowlist", 400)
	}
	redirectErr := func(code, desc string) (*AuthorizeResult, *Error) {
		return &AuthorizeResult{Client: client, Redirect: appendQuery(req.RedirectURI, map[string]string{"error": code, "error_description": desc, "state": req.State})}, nil
	}
	if req.ResponseType != "code" {
		return redirectErr("unsupported_response_type", "only response_type=code is supported")
	}
	scopes := strings.Fields(req.Scope)
	if !contains(scopes, "openid") {
		return redirectErr("invalid_scope", "missing openid scope")
	}
	if client.RequirePKCE || client.ClientType == "public" || req.CodeChallenge != "" {
		if req.CodeChallenge == "" || req.CodeChallengeMethod != "S256" {
			return redirectErr("invalid_request", "PKCE code_challenge_method=S256 is required")
		}
	}
	acr := RequiredACR(client, req.ACRValues)
	level := session.LevelNone
	if s != nil {
		level = s.AuthenticationLevel
	}
	if level < session.LevelOneFactor || req.Prompt == "login" {
		return &AuthorizeResult{Outcome: OutcomeLoginRequired, Client: client, ACR: acr}, nil
	}
	if acr == "two_factor" && level < session.LevelTwoFactor {
		return &AuthorizeResult{Outcome: OutcomeStepUpRequired, Client: client, ACR: acr}, nil
	}
	if client.ConsentMode == "explicit" && !consented {
		return &AuthorizeResult{Outcome: OutcomeConsentRequired, Client: client, ACR: acr}, nil
	}
	code, err := randomString(32)
	if err != nil {
		return nil, oerr("server_error", err.Error(), 500)
	}
	ac := AuthCode{
		ClientID: client.ClientID, UserID: s.UserID, Username: s.Username, Email: s.Email, Name: s.DisplayName,
		Groups: s.Groups, RedirectURI: req.RedirectURI, Scope: strings.Join(scopes, " "), Nonce: req.Nonce,
		CodeChallenge: req.CodeChallenge, Level: level, AMR: s.AuthMethods, AuthTime: s.FirstFactorAt, SessionID: sessionID,
	}
	b, _ := sonic.Marshal(ac)
	if err := p.grants.Put(ctx, "code", hashKey(code), b, p.cfg.AuthCodeTTL); err != nil {
		return nil, oerr("server_error", err.Error(), 500)
	}
	return &AuthorizeResult{Outcome: OutcomeIssueCode, Client: client, Redirect: appendQuery(req.RedirectURI, map[string]string{"code": code, "state": req.State})}, nil
}

func randomString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashKey(s string) string {
	sum := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// TokenRequest is a token request.
type TokenRequest struct {
	GrantType    string
	Code         string
	RedirectURI  string
	CodeVerifier string
	RefreshToken string
	ClientID     string
	ClientSecret string
	Scope        string
}

// TokenResponse is a token response.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	IDToken      string `json:"id_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

func sha256hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return base64.RawStdEncoding.EncodeToString(sum[:])
}

// AuthenticateClient verifies the client identity.
func (p *Provider) AuthenticateClient(ctx context.Context, clientID, secret string) (*Client, *Error) {
	c, err := p.clients.GetClient(ctx, clientID)
	if err != nil || c == nil || !c.Enabled {
		return nil, oerr("invalid_client", "client authentication failed", 401)
	}
	if c.ClientType == "confidential" {
		if secret == "" || subtle.ConstantTimeCompare([]byte(sha256hex(secret)), []byte(c.ClientSecretHash)) != 1 {
			return nil, oerr("invalid_client", "client authentication failed", 401)
		}
	}
	return c, nil
}

// HashClientSecret computes the stored hash for a client secret.
func HashClientSecret(secret string) string { return sha256hex(secret) }

func acrString(l session.AuthLevel) string {
	if l >= session.LevelTwoFactor {
		return "two_factor"
	}
	return "one_factor"
}

func (p *Provider) signIDToken(ctx context.Context, c *Client, g RefreshGrant, nonce string) (string, error) {
	sk, err := p.keys.ActiveKey(ctx)
	if err != nil {
		return "", err
	}
	k, err := ParsePrivateKey(sk.KID, sk.Algorithm, sk.PrivatePEM, sk.Status)
	if err != nil {
		return "", err
	}
	now := time.Now()
	claims := Claims{
		"iss": p.cfg.Issuer, "sub": g.UserID, "aud": c.ClientID,
		"exp": now.Add(p.cfg.IDTokenTTL).Unix(), "iat": now.Unix(),
		"acr": acrString(g.Level), "amr": g.AMR, "auth_time": g.AuthTime.Unix(),
		"preferred_username": g.Username,
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	scopes := strings.Fields(g.Scope)
	if contains(scopes, "email") && g.Email != "" {
		claims["email"] = g.Email
	}
	if contains(scopes, "profile") && g.Name != "" {
		claims["name"] = g.Name
	}
	if contains(scopes, "groups") {
		claims["groups"] = g.Groups
	}
	return SignJWT(k, claims)
}

func (p *Provider) issue(ctx context.Context, c *Client, g RefreshGrant, nonce string, withID bool) (*TokenResponse, *Error) {
	at, err := randomString(32)
	if err != nil {
		return nil, oerr("server_error", err.Error(), 500)
	}
	exp := time.Now().Add(p.cfg.AccessTokenTTL)
	ag := AccessGrant{ClientID: c.ClientID, UserID: g.UserID, Username: g.Username, Email: g.Email, Name: g.Name, Groups: g.Groups, Scope: g.Scope, Level: g.Level, Exp: exp.Unix()}
	b, _ := sonic.Marshal(ag)
	if err := p.grants.Put(ctx, "access", hashKey(at), b, p.cfg.AccessTokenTTL); err != nil {
		return nil, oerr("server_error", err.Error(), 500)
	}
	resp := &TokenResponse{AccessToken: at, TokenType: "Bearer", ExpiresIn: int64(p.cfg.AccessTokenTTL.Seconds()), Scope: g.Scope}
	if withID {
		idt, err := p.signIDToken(ctx, c, g, nonce)
		if err != nil {
			return nil, oerr("server_error", "failed to issue ID token: "+err.Error(), 500)
		}
		resp.IDToken = idt
	}
	if contains(strings.Fields(g.Scope), "offline_access") {
		rt, _ := randomString(32)
		rb, _ := sonic.Marshal(g)
		if err := p.grants.Put(ctx, "refresh", hashKey(rt), rb, p.cfg.RefreshTTL); err != nil {
			return nil, oerr("server_error", err.Error(), 500)
		}
		resp.RefreshToken = rt
	}
	return resp, nil
}

// Token handles the token endpoint. The client has already passed AuthenticateClient.
func (p *Provider) Token(ctx context.Context, c *Client, req TokenRequest) (*TokenResponse, *Error) {
	switch req.GrantType {
	case "authorization_code":
		raw, err := p.grants.Take(ctx, "code", hashKey(req.Code))
		if err != nil {
			return nil, oerr("server_error", err.Error(), 500)
		}
		if raw == nil {
			return nil, oerr("invalid_grant", "authorization code is invalid or already used", 400)
		}
		var ac AuthCode
		if err := sonic.Unmarshal(raw, &ac); err != nil {
			return nil, oerr("invalid_grant", "invalid authorization code", 400)
		}
		if ac.ClientID != c.ClientID {
			return nil, oerr("invalid_grant", "authorization code was not issued to this client", 400)
		}
		if ac.RedirectURI != req.RedirectURI {
			return nil, oerr("invalid_grant", "redirect_uri mismatch", 400)
		}
		if ac.CodeChallenge != "" {
			if req.CodeVerifier == "" {
				return nil, oerr("invalid_grant", "missing code_verifier", 400)
			}
			sum := sha256.Sum256([]byte(req.CodeVerifier))
			if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(ac.CodeChallenge)) != 1 {
				return nil, oerr("invalid_grant", "PKCE verification failed", 400)
			}
		} else if c.RequirePKCE {
			return nil, oerr("invalid_grant", "missing PKCE", 400)
		}
		g := RefreshGrant{ClientID: c.ClientID, UserID: ac.UserID, Username: ac.Username, Email: ac.Email, Name: ac.Name, Groups: ac.Groups, Scope: ac.Scope, Level: ac.Level, AMR: ac.AMR, AuthTime: ac.AuthTime}
		return p.issue(ctx, c, g, ac.Nonce, true)
	case "refresh_token":
		raw, err := p.grants.Take(ctx, "refresh", hashKey(req.RefreshToken)) // rotate: old refresh token is invalidated immediately
		if err != nil {
			return nil, oerr("server_error", err.Error(), 500)
		}
		if raw == nil {
			return nil, oerr("invalid_grant", "invalid refresh_token", 400)
		}
		var g RefreshGrant
		if err := sonic.Unmarshal(raw, &g); err != nil || g.ClientID != c.ClientID {
			return nil, oerr("invalid_grant", "invalid refresh_token", 400)
		}
		if p.users != nil {
			if ok, err := p.users.UserActive(ctx, g.UserID); err != nil || !ok {
				return nil, oerr("invalid_grant", "user is unavailable", 400)
			}
		}
		if req.Scope != "" {
			for _, s := range strings.Fields(req.Scope) {
				if !contains(strings.Fields(g.Scope), s) {
					return nil, oerr("invalid_scope", "scope exceeds the originally granted scope", 400)
				}
			}
			g.Scope = req.Scope
		}
		return p.issue(ctx, c, g, "", true)
	}
	return nil, oerr("unsupported_grant_type", "unsupported grant_type", 400)
}

// UserInfo returns user info.
func (p *Provider) UserInfo(ctx context.Context, accessToken string) (map[string]any, *Error) {
	ag, err := p.accessGrant(ctx, accessToken)
	if err != nil || ag == nil {
		return nil, oerr("invalid_token", "invalid access token", 401)
	}
	out := map[string]any{"sub": ag.UserID, "preferred_username": ag.Username, "acr": acrString(ag.Level)}
	scopes := strings.Fields(ag.Scope)
	if contains(scopes, "email") {
		out["email"] = ag.Email
	}
	if contains(scopes, "profile") {
		out["name"] = ag.Name
	}
	if contains(scopes, "groups") {
		out["groups"] = ag.Groups
	}
	return out, nil
}

func (p *Provider) accessGrant(ctx context.Context, token string) (*AccessGrant, error) {
	raw, err := p.grants.Get(ctx, "access", hashKey(token))
	if err != nil || raw == nil {
		return nil, err
	}
	var ag AccessGrant
	if err := sonic.Unmarshal(raw, &ag); err != nil {
		return nil, err
	}
	return &ag, nil
}

// Introspect performs token introspection.
func (p *Provider) Introspect(ctx context.Context, token string) map[string]any {
	if ag, err := p.accessGrant(ctx, token); err == nil && ag != nil {
		return map[string]any{"active": true, "client_id": ag.ClientID, "sub": ag.UserID, "username": ag.Username, "scope": ag.Scope, "exp": ag.Exp, "token_type": "Bearer", "acr": acrString(ag.Level)}
	}
	if raw, err := p.grants.Get(ctx, "refresh", hashKey(token)); err == nil && raw != nil {
		var g RefreshGrant
		if sonic.Unmarshal(raw, &g) == nil {
			return map[string]any{"active": true, "client_id": g.ClientID, "sub": g.UserID, "username": g.Username, "scope": g.Scope}
		}
	}
	return map[string]any{"active": false}
}

// Revoke revokes an access token or refresh token.
func (p *Provider) Revoke(ctx context.Context, token string) error {
	_ = p.grants.Delete(ctx, "access", hashKey(token))
	_ = p.grants.Delete(ctx, "refresh", hashKey(token))
	return nil
}

// ValidatePostLogoutRedirect validates the post-logout redirect URL.
func (p *Provider) ValidatePostLogoutRedirect(ctx context.Context, clientID, uri string) bool {
	if uri == "" {
		return false
	}
	c, err := p.clients.GetClient(ctx, clientID)
	if err != nil || c == nil {
		return false
	}
	return contains(c.PostLogoutRedirects, uri) || contains(c.RedirectURIs, uri)
}
