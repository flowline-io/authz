package specs

import (
	"context"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"authz/pkg/auth"
)

var _ = Describe("02 Empty refresh_token is preserved", func() {
	It("When upstream returns no new refresh_token, the original DB value is fully preserved", func() {
		ctx := context.Background()
		f := newFakeOAuth(false, true)
		defer f.Close()
		expired := time.Now().Add(-time.Minute)
		row, err := env.NewConnection(ctx, "empty-rt", "oauthp", nil, "", auth.Credentials{AccessToken: "at-old", RefreshToken: "rt-0", ExpiresAt: expired})
		Expect(err).NotTo(HaveOccurred())
		_, err = env.Store.Ent.Connection.UpdateOneID(row.ID).SetExpiresAt(expired).Save(ctx)
		Expect(err).NotTo(HaveOccurred())

		tm, repo := newTM(f)
		c, err := tm.AccessToken(ctx, row.ID.String())
		Expect(err).NotTo(HaveOccurred())
		Expect(c.AccessToken).To(Equal("at-1"))
		Expect(c.RefreshToken).To(Equal("rt-0"))

		saved, err := repo.GetConnection(ctx, row.ID.String())
		Expect(err).NotTo(HaveOccurred())
		Expect(saved.Credentials.RefreshToken).To(Equal("rt-0"))
		Expect(saved.Credentials.AccessToken).To(Equal("at-1"))
	})
})
