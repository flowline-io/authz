package specs

import (
	"context"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"authz/internal/ent/connection"
	"authz/pkg/auth"
)

var _ = Describe("01 OAuth concurrent rotation race", func() {
	It("50 concurrent expired requests trigger only 1 upstream refresh, version increases by 1, no invalid_grant", func() {
		ctx := context.Background()
		f := newFakeOAuth(true, false)
		defer f.Close()
		Expect(env.Store.Ent.Provider.Create().SetID("oauthp").SetName("p").SetBaseURL("https://example.com").SetAuthType("oauth2").Exec(ctx)).To(Succeed())
		expired := time.Now().Add(-time.Minute)
		row, err := env.NewConnection(ctx, "oauth-conn", "oauthp", nil, "", auth.Credentials{AccessToken: "at-old", RefreshToken: "rt-0", ExpiresAt: expired})
		Expect(err).NotTo(HaveOccurred())
		_, err = env.Store.Ent.Connection.UpdateOneID(row.ID).SetExpiresAt(expired).Save(ctx)
		Expect(err).NotTo(HaveOccurred())
		before, _ := env.Store.Ent.Connection.Get(ctx, row.ID)

		tm, _ := newTM(f)
		const n = 50
		var wg sync.WaitGroup
		results := make([]string, n)
		errs := make([]error, n)
		start := make(chan struct{})
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				c, err := tm.AccessToken(ctx, row.ID.String())
				errs[i] = err
				if c != nil {
					results[i] = c.AccessToken
				}
			}(i)
		}
		close(start)
		wg.Wait()
		for i := 0; i < n; i++ {
			Expect(errs[i]).NotTo(HaveOccurred())
			Expect(results[i]).To(Equal("at-1"))
		}
		Expect(f.refreshCalls.Load()).To(Equal(int64(1)))
		Expect(f.invalidGrant.Load()).To(Equal(int64(0)))
		after, _ := env.Store.Ent.Connection.Get(ctx, row.ID)
		Expect(after.Version).To(Equal(before.Version + 1))
		Expect(after.Status).To(Equal(connection.StatusActive))
	})
})
