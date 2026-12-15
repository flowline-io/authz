package specs

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"authz/internal/ent/provider"
	"authz/pkg/auth"
	"authz/pkg/httpx"
)

var _ = Describe("03 Reactive 401 forced refresh", func() {
	It("When the local token is not expired but upstream returns 401, refresh is coalesced and the retry succeeds", func() {
		ctx := context.Background()
		f := newFakeOAuth(true, false)
		defer f.Close()

		var upstreamCalls atomic.Int64
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			upstreamCalls.Add(1)
			if r.Header.Get("Authorization") != "Bearer at-1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer upstream.Close()

		Expect(env.Store.Ent.Provider.Create().SetID("rp").SetName("rp").SetBaseURL(upstream.URL).SetAuthType("oauth2").Exec(ctx)).To(Succeed())
		future := time.Now().Add(time.Hour)
		row, err := env.NewConnection(ctx, "reactive", "rp", nil, "", auth.Credentials{AccessToken: "at-old", RefreshToken: "rt-0", ExpiresAt: future})
		Expect(err).NotTo(HaveOccurred())
		_, err = env.Store.Ent.Connection.UpdateOneID(row.ID).SetExpiresAt(future).Save(ctx)
		Expect(err).NotTo(HaveOccurred())

		tm, _ := newTM(f)
		engine := httpx.NewEngine(httpx.Options{Guard: httpx.NewSSRFGuard(true, true), Tokens: tm})
		defer engine.Close()
		prov, _ := env.Store.Ent.Provider.Query().Where(provider.IDEQ("rp")).Only(ctx)

		target := &httpx.Target{ConnectionID: row.ID.String(), Slug: row.Slug, BaseURL: prov.BaseURL, AuthType: "oauth2", Status: "active", Refreshable: true}
		resp, err := engine.DoConnection(ctx, &httpx.Request{Method: http.MethodGet, Path: "/v1/data", Header: http.Header{}}, target)
		Expect(err).NotTo(HaveOccurred())
		defer resp.Close()
		Expect(resp.StatusCode).To(Equal(200))
		Expect(upstreamCalls.Load()).To(Equal(int64(2)))
		Expect(f.refreshCalls.Load()).To(Equal(int64(1)))
	})
})
