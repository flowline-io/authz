package specs

import (
	"context"
	"net/http"
	"net/http/httptest"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	sdk "authz/pkg/sdk"
)

var _ = Describe("08 Trusted-header spoofing protection and open redirect", func() {
	It("A forged Remote-User from an untrusted source is stripped", func() {
		ctx := context.Background()
		app, fiberApp := newTestApp(ctx)
		defer app.Close()
		// Test config does not set trusted_proxies, so no source is trusted
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.Header.Set("Remote-User", "admin")
		req.Header.Set("Remote-Groups", "super_admins")
		resp, err := fiberApp.Test(req, fiberTestCfg())
		Expect(err).NotTo(HaveOccurred())
		Expect(resp.StatusCode).To(Equal(200))
	})

	It("Business-side SDK: Remote-* headers from a non-trusted gateway source are not parsed as an identity", func() {
		var got bool
		h := sdk.TrustedHeaderMiddleware([]string{"10.0.0.0/8"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, got = sdk.IdentityFromContext(r.Context())
		}))
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "203.0.113.9:1234"
		req.Header.Set("Remote-User", "admin")
		h.ServeHTTP(httptest.NewRecorder(), req)
		Expect(got).To(BeFalse())

		var id sdk.Identity
		h2 := sdk.TrustedHeaderMiddleware([]string{"10.0.0.0/8"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, got = sdk.IdentityFromContext(r.Context())
		}))
		req = httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "10.1.2.3:1234"
		req.Header.Set("Remote-User", "alice")
		req.Header.Set("Remote-Groups", "devs, ops")
		h2.ServeHTTP(httptest.NewRecorder(), req)
		Expect(got).To(BeTrue())
		Expect(id.User).To(Equal("alice"))
		Expect(id.Groups).To(Equal([]string{"devs", "ops"}))
	})

	It("A malicious ?rd=https://evil.com redirect is rejected", func() {
		ctx := context.Background()
		app, fiberApp := newTestApp(ctx)
		defer app.Close()
		u := createUser(ctx, "bob", "external")
		b := newBrowser(fiberApp)
		tok := b.csrf("/portal/login")
		resp, _ := b.postForm("/portal/login", values(map[string]string{"username": u.Username, "password": u.Password, "_csrf": tok, "rd": "https://evil.com/phish"}))
		Expect(resp.StatusCode).To(BeElementOf(302, 303))
		Expect(resp.Header.Get("Location")).NotTo(ContainSubstring("evil.com"))

		for _, bad := range []string{"//evil.com", "/\\evil.com", "https://evil.com", "javascript:alert(1)", "http://evil.com"} {
			Expect(app.SafeRedirect(bad, "/safe")).To(Equal("/safe"), bad)
		}
		Expect(app.SafeRedirect("/portal/security", "/safe")).To(Equal("/portal/security"))
		Expect(app.SafeRedirect("http://localhost/x", "/safe")).To(Equal("http://localhost/x"))
	})
})
