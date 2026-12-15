package specs

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"time"

	"authz/internal/store"
	"authz/pkg/auth"
)

// fakeOAuth mocks the upstream token endpoint and counts refreshes.
type fakeOAuth struct {
	srv           *httptest.Server
	refreshCalls  atomic.Int64
	mu            sync.Mutex
	validRT       string
	rotateRT      bool
	returnEmptyRT bool
	delay         time.Duration
	invalidGrant  atomic.Int64
	counter       atomic.Int64
}

func newFakeOAuth(rotate bool, emptyRT bool) *fakeOAuth {
	f := &fakeOAuth{validRT: "rt-0", rotateRT: rotate, returnEmptyRT: emptyRT, delay: 150 * time.Millisecond}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		rt := r.Form.Get("refresh_token")
		f.mu.Lock()
		valid := rt == f.validRT
		f.mu.Unlock()
		if r.Form.Get("grant_type") != "refresh_token" || !valid {
			f.invalidGrant.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
			return
		}
		f.refreshCalls.Add(1)
		time.Sleep(f.delay)
		n := f.counter.Add(1)
		resp := map[string]any{"access_token": fmt.Sprintf("at-%d", n), "token_type": "Bearer", "expires_in": 3600}
		if !f.returnEmptyRT {
			newRT := fmt.Sprintf("rt-%d", n)
			if f.rotateRT {
				f.mu.Lock()
				f.validRT = newRT
				f.mu.Unlock()
			} else {
				newRT = rt
			}
			resp["refresh_token"] = newRT
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	return f
}

func (f *fakeOAuth) Close() { f.srv.Close() }

type staticRefresher struct{ f *fakeOAuth }

func (s staticRefresher) Refresh(ctx context.Context, conn *auth.Connection) (*auth.Credentials, error) {
	r := &auth.OAuth2Refresher{Resolve: func(ctx context.Context, c *auth.Connection) (*oauth2Config, error) {
		return newOAuthConfig(s.f.srv.URL), nil
	}}
	return r.Refresh(ctx, conn)
}

func newTM(f *fakeOAuth) (*auth.TokenManager, *store.TokenRepo) {
	repo := store.NewTokenRepo(env.Store.Ent, env.Cipher)
	tm := auth.NewTokenManager(repo, env.Store.Redis, env.Store.Redis, staticRefresher{f}, auth.TokenManagerOptions{})
	return tm, repo
}
