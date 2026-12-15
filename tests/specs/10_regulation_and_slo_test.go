package specs

import (
	"context"
	"net/http"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("10 Regulation brute-force protection and logout of all sessions (SLO)", func() {
	It("After 5 consecutive failures the account is locked and even the correct password is rejected", func() {
		ctx := context.Background()
		app, fiberApp := newTestApp(ctx)
		defer app.Close()
		u := createUser(ctx, "erin", "external")
		for i := 0; i < 5; i++ {
			b := newBrowser(fiberApp)
			resp := b.login(u.Username, "wrong-password")
			Expect(resp.StatusCode).To(Equal(401))
		}
		b := newBrowser(fiberApp)
		resp := b.login(u.Username, u.Password)
		Expect(resp.StatusCode).To(Equal(401))
		_, body := b.get("/portal/login", nil)
		_ = body
	})

	It("After an account is disabled or forced offline, multiple active sessions are invalidated immediately and HTMX precisely returns HX-Redirect", func() {
		ctx := context.Background()
		app, fiberApp := newTestApp(ctx)
		defer app.Close()
		u := createUser(ctx, "frank", "external")

		b1, b2 := newBrowser(fiberApp), newBrowser(fiberApp)
		Expect(b1.login(u.Username, u.Password).StatusCode).To(BeElementOf(302, 303))
		Expect(b2.login(u.Username, u.Password).StatusCode).To(BeElementOf(302, 303))
		r, _ := b1.get("/portal/security", nil)
		Expect(r.StatusCode).To(Equal(200))
		r, _ = b2.get("/portal/security", nil)
		Expect(r.StatusCode).To(Equal(200))

		sessions, err := app.Sessions.ListByUser(ctx, u.ID.String())
		Expect(err).NotTo(HaveOccurred())
		Expect(sessions).To(HaveLen(2))

		n, err := app.Sessions.RevokeAll(ctx, u.ID.String())
		Expect(err).NotTo(HaveOccurred())
		Expect(n).To(Equal(2))

		for _, b := range []*browser{b1, b2} {
			r, _ := b.get("/portal/security", map[string]string{"HX-Request": "true"})
			Expect(r.StatusCode).To(Equal(http.StatusUnauthorized))
			Expect(r.Header.Get("HX-Redirect")).To(HavePrefix("/portal/login"))
			r, _ = b.get("/portal/security", nil)
			Expect(r.StatusCode).To(BeElementOf(302, 303))
		}

		// disable the account
		b3 := newBrowser(fiberApp)
		Expect(b3.login(u.Username, u.Password).StatusCode).To(BeElementOf(302, 303))
		Expect(env.Store.Ent.User.UpdateOneID(u.ID).SetStatus("disabled").Exec(ctx)).To(Succeed())
		r, _ = b3.get("/portal/security", map[string]string{"HX-Request": "true"})
		Expect(r.StatusCode).To(Equal(http.StatusUnauthorized))
		Expect(r.Header.Get("HX-Redirect")).To(HavePrefix("/portal/login"))
	})
})
