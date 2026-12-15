package sdk

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/bytedance/sonic"
	"resty.dev/v3"
)

// OIDCClient is a standard OIDC PKCE client.
type OIDCClient struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURI  string
	Scopes       []string
	HTTP         *resty.Client

	mu        sync.Mutex
	jwks      map[string]jwk
	jwksUntil time.Time
	disco     *discovery
	acr       string
}

type discovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	N   string `json:"n"`
	E   string `json:"e"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
}

// NewOIDCClient creates a client.
func NewOIDCClient(issuer, clientID, clientSecret, redirectURI string, scopes []string) *OIDCClient {
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}
	return &OIDCClient{Issuer: strings.TrimRight(issuer, "/"), ClientID: clientID, ClientSecret: clientSecret, RedirectURI: redirectURI, Scopes: scopes,
		HTTP: resty.New().SetTimeout(15 * time.Second), jwks: map[string]jwk{}}
}

// RequireACR requires an ID Token acr, e.g. "two_factor".
func (c *OIDCClient) RequireACR(acr string) *OIDCClient { c.acr = acr; return c }

func (c *OIDCClient) discover(ctx context.Context) (*discovery, error) {
	c.mu.Lock()
	d := c.disco
	c.mu.Unlock()
	if d != nil {
		return d, nil
	}
	resp, err := c.HTTP.R().SetContext(ctx).Get(c.Issuer + "/.well-known/openid-configuration")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode() != 200 {
		return nil, fmt.Errorf("oidc: discovery returned %d", resp.StatusCode())
	}
	var dd discovery
	if err := sonic.Unmarshal(resp.Bytes(), &dd); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.disco = &dd
	c.mu.Unlock()
	return &dd, nil
}

func randString(n int) string {
	b := make([]byte, n)
	_, _ = io.ReadFull(rand.Reader, b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// GeneratePKCE generates a verifier and S256 challenge.
func GeneratePKCE() (verifier, challenge string) {
	verifier = randString(32)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

// AuthCodeURL builds the authorize URL. Returns state and code_verifier for the caller to store.
func (c *OIDCClient) AuthCodeURL(ctx context.Context, extraACR string) (authURL, state, verifier string, err error) {
	d, err := c.discover(ctx)
	if err != nil {
		return "", "", "", err
	}
	verifier, challenge := GeneratePKCE()
	state = randString(16)
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", c.ClientID)
	q.Set("redirect_uri", c.RedirectURI)
	q.Set("scope", strings.Join(c.Scopes, " "))
	q.Set("state", state)
	q.Set("nonce", randString(16))
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	acr := extraACR
	if acr == "" {
		acr = c.acr
	}
	if acr != "" {
		q.Set("acr_values", acr)
	}
	sep := "?"
	if strings.Contains(d.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return d.AuthorizationEndpoint + sep + q.Encode(), state, verifier, nil
}

// TokenSet is a token response.
type TokenSet struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

// ExchangeCode exchanges an authorization code + code_verifier for tokens.
func (c *OIDCClient) ExchangeCode(ctx context.Context, code, verifier string) (*TokenSet, error) {
	d, err := c.discover(ctx)
	if err != nil {
		return nil, err
	}
	form := map[string]string{"grant_type": "authorization_code", "code": code, "redirect_uri": c.RedirectURI, "code_verifier": verifier, "client_id": c.ClientID}
	r := c.HTTP.R().SetContext(ctx).SetFormData(form)
	if c.ClientSecret != "" {
		r.SetBasicAuth(c.ClientID, c.ClientSecret)
	}
	resp, err := r.Post(d.TokenEndpoint)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode() != 200 {
		return nil, fmt.Errorf("oidc: token endpoint returned %d: %s", resp.StatusCode(), resp.String())
	}
	var ts TokenSet
	if err := sonic.Unmarshal(resp.Bytes(), &ts); err != nil {
		return nil, err
	}
	return &ts, nil
}

func (c *OIDCClient) loadJWKS(ctx context.Context, force bool) error {
	c.mu.Lock()
	fresh := time.Now().Before(c.jwksUntil) && len(c.jwks) > 0
	c.mu.Unlock()
	if fresh && !force {
		return nil
	}
	d, err := c.discover(ctx)
	if err != nil {
		return err
	}
	resp, err := c.HTTP.R().SetContext(ctx).Get(d.JWKSURI)
	if err != nil {
		return err
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := sonic.Unmarshal(resp.Bytes(), &set); err != nil {
		return err
	}
	m := map[string]jwk{}
	for _, k := range set.Keys {
		m[k.Kid] = k
	}
	c.mu.Lock()
	c.jwks = m
	c.jwksUntil = time.Now().Add(5 * time.Minute)
	c.mu.Unlock()
	return nil
}

func b64d(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

func verifySig(k jwk, alg string, signingInput, sig []byte) error {
	switch alg {
	case "EdDSA":
		if k.Kty != "OKP" {
			return errors.New("oidc: key type mismatch")
		}
		x, err := b64d(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return errors.New("oidc: invalid Ed25519 public key")
		}
		if !ed25519.Verify(ed25519.PublicKey(x), signingInput, sig) {
			return errors.New("oidc: signature verification failed")
		}
		return nil
	case "RS256":
		if k.Kty != "RSA" {
			return errors.New("oidc: key type mismatch")
		}
		n, err := b64d(k.N)
		if err != nil {
			return err
		}
		e, err := b64d(k.E)
		if err != nil {
			return err
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		sum := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig)
	}
	return fmt.Errorf("oidc: unsupported algorithm %s", alg)
}

// Claims are ID Token claims.
type Claims map[string]any

func (c Claims) String(k string) string { s, _ := c[k].(string); return s }

var ErrIDToken = errors.New("oidc: invalid ID token")

// VerifyIDToken verifies the signature locally and checks iss/aud/exp/acr.
func (c *OIDCClient) VerifyIDToken(ctx context.Context, idToken string) (Claims, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return nil, ErrIDToken
	}
	hb, err := b64d(parts[0])
	if err != nil {
		return nil, ErrIDToken
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := sonic.Unmarshal(hb, &hdr); err != nil {
		return nil, ErrIDToken
	}
	sig, err := b64d(parts[2])
	if err != nil {
		return nil, ErrIDToken
	}
	if err := c.loadJWKS(ctx, false); err != nil {
		return nil, err
	}
	c.mu.Lock()
	k, ok := c.jwks[hdr.Kid]
	c.mu.Unlock()
	if !ok {
		if err := c.loadJWKS(ctx, true); err != nil {
			return nil, err
		}
		c.mu.Lock()
		k, ok = c.jwks[hdr.Kid]
		c.mu.Unlock()
		if !ok {
			return nil, fmt.Errorf("%w: unknown kid", ErrIDToken)
		}
	}
	if err := verifySig(k, hdr.Alg, []byte(parts[0]+"."+parts[1]), sig); err != nil {
		return nil, err
	}
	cb, err := b64d(parts[1])
	if err != nil {
		return nil, ErrIDToken
	}
	var claims Claims
	if err := sonic.Unmarshal(cb, &claims); err != nil {
		return nil, ErrIDToken
	}
	if claims.String("iss") != c.Issuer {
		return nil, fmt.Errorf("%w: iss mismatch", ErrIDToken)
	}
	if !audContains(claims["aud"], c.ClientID) {
		return nil, fmt.Errorf("%w: aud mismatch", ErrIDToken)
	}
	if exp, ok := claims["exp"].(float64); !ok || time.Now().Unix() > int64(exp)+60 {
		return nil, fmt.Errorf("%w: expired", ErrIDToken)
	}
	if c.acr != "" && claims.String("acr") != c.acr {
		return nil, fmt.Errorf("%w: acr does not satisfy requirement %s", ErrIDToken, c.acr)
	}
	return claims, nil
}

func audContains(aud any, clientID string) bool {
	switch v := aud.(type) {
	case string:
		return v == clientID
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok && s == clientID {
				return true
			}
		}
	}
	return false
}

var _ = http.MethodGet
