package auth

import (
	"context"
	"errors"
	"net/http"
	"time"

	"golang.org/x/oauth2"
)

// OAuthConfigResolver resolves the connection's App OAuth2 config (provided by server/store).
type OAuthConfigResolver func(ctx context.Context, conn *Connection) (*oauth2.Config, error)

// OAuth2Refresher performs a single refresh with x/oauth2.
type OAuth2Refresher struct {
	Resolve    OAuthConfigResolver
	HTTPClient *http.Client
}

func (r *OAuth2Refresher) Refresh(ctx context.Context, conn *Connection) (*Credentials, error) {
	if r.Resolve == nil {
		return nil, errors.New("auth: OAuthConfigResolver not configured")
	}
	cfg, err := r.Resolve(ctx, conn)
	if err != nil {
		return nil, err
	}
	if r.HTTPClient != nil {
		ctx = context.WithValue(ctx, oauth2.HTTPClient, r.HTTPClient)
	}
	old := &oauth2.Token{AccessToken: conn.Credentials.AccessToken, RefreshToken: conn.Credentials.RefreshToken, TokenType: conn.Credentials.TokenType}
	src := cfg.TokenSource(ctx, old)
	// TokenSource returns the old token when it is not expired; force expiry here to trigger refresh.
	// Set to a past time so TokenSource always refreshes upstream.
	old.Expiry = time.Now().Add(-time.Hour)
	tok, err := src.Token()
	if err != nil {
		return nil, err
	}
	return &Credentials{
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		TokenType:    tok.TokenType,
		ExpiresAt:    tok.Expiry,
		Scopes:       conn.Credentials.Scopes,
		Extra:        conn.Credentials.Extra,
	}, nil
}
