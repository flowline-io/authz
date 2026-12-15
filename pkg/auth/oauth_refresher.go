package auth

import (
	"context"
	"errors"
	"net/http"
	"time"

	"golang.org/x/oauth2"
)

// OAuthConfigResolver 根据连接解析其 App 的 OAuth2 配置（由 server/store 提供）。
type OAuthConfigResolver func(ctx context.Context, conn *Connection) (*oauth2.Config, error)

// OAuth2Refresher 使用 x/oauth2 执行单次刷新。
type OAuth2Refresher struct {
	Resolve    OAuthConfigResolver
	HTTPClient *http.Client
}

func (r *OAuth2Refresher) Refresh(ctx context.Context, conn *Connection) (*Credentials, error) {
	if r.Resolve == nil {
		return nil, errors.New("auth: 未配置 OAuthConfigResolver")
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
	// TokenSource 在 token 未过期时会直接返回旧 token，这里强制过期以触发刷新。
	// 置为过去时间，确保 TokenSource 一定向上游发起刷新。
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
