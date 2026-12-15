package specs

import (
	"context"
	"net/http"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"authz/pkg/iam/authn"
)

var _ = Describe("07 ForwardAuth policy engine and step-up", func() {
	It("Verifies the bypass / one_factor / two_factor / deny rule chain and 1FA -> 2FA step-up", func() {
		ctx := context.Background()
		app, fiberApp := newTestApp(ctx)
		defer app.Close()

		rules := []struct {
			prio     int
			resource string
			policy   string
		}{
			{10, "^/public-bypass", "bypass"},
			{20, "^/one/.*", "one_factor"},
			{30, "^/two/.*", "two_factor"},
			{40, "^/deny/.*", "deny"},
		}
		for _, r := range rules {
			_, err := env.Store.Ent.AccessRule.Create().SetPriority(r.prio).SetResources([]string{r.resource}).SetPolicy(accessPolicy(r.policy)).Save(ctx)
			Expect(err).NotTo(HaveOccurred())
		}
		Expect(app.ReloadRules(ctx)).To(Succeed())

		u := createUser(ctx, "alice", "staff")
		secret := enableTOTP(ctx, u)
		b := newBrowser(fiberApp)
		az := func(path string) *http.Response {
			resp, _ := b.get("/api/authz/auth-request", map[string]string{"X-Original-URL": "https://app.example.com" + path, "X-Original-Method": "GET"})
			return resp
		}

		// anonymous
		Expect(az("/public-bypass").StatusCode).To(Equal(200))
		r := az("/one/x")
		Expect(r.StatusCode).To(Equal(401))
		Expect(r.Header.Get("Location")).To(ContainSubstring("/portal/login"))
		Expect(az("/deny/x").StatusCode).To(Equal(403))
		Expect(az("/nomatch").StatusCode).To(Equal(403)) // no match defaults to deny

		// 1FA login
		resp := b.login(u.Username, u.Password)
		Expect(resp.StatusCode).To(BeElementOf(302, 303))
		r = az("/one/x")
		Expect(r.StatusCode).To(Equal(200))
		Expect(r.Header.Get("Remote-User")).To(Equal("alice"))

		// two_factor resource: 1FA session needs step-up
		r = az("/two/x")
		Expect(r.StatusCode).To(Equal(401))
		Expect(r.Header.Get("Location")).To(ContainSubstring("/portal/2fa"))

		code, err := authn.TOTPCode(secret, time.Now())
		Expect(err).NotTo(HaveOccurred())
		Expect(b.submitTOTP(code).StatusCode).To(BeElementOf(302, 303))

		r = az("/two/x")
		Expect(r.StatusCode).To(Equal(200))
		Expect(r.Header.Get("Remote-Auth-Level")).To(Equal("2FA"))
		Expect(az("/deny/x").StatusCode).To(Equal(403))
	})
})
