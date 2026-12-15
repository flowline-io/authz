package specs

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"authz/internal/ent/webhookevent"
	"authz/internal/server"
	"authz/pkg/auth"
)

var _ = Describe("12 Review fixes", func() {
	It("Refuses webhook delivery redirects", func() {
		ctx := context.Background()
		app, err := server.New(ctx, testConfig(), env.Store, env.Keys)
		Expect(err).NotTo(HaveOccurred())
		defer app.Close()
		wctx, cancel := context.WithCancel(ctx)
		defer cancel()
		Expect(app.RunWebhookWorker(wctx)).To(Succeed())
		f := server.NewFiber(app)

		var redirected atomic.Int64
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirected.Add(1)
			w.WriteHeader(200)
		}))
		defer target.Close()
		redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
		}))
		defer redirector.Close()

		Expect(env.Store.Ent.Provider.Create().SetID("slack").SetName("slack").SetBaseURL("https://slack.com").SetAuthType("bearer").
			SetAuthConfig(map[string]any{"webhook_account_id_path": "$.team_id", "webhook_signature_style": "none"}).Exec(ctx)).To(Succeed())
		appID := uuid.New()
		_, err = env.Store.Ent.App.Create().SetID(appID).SetProviderID("slack").SetSlug("slack-app").Save(ctx)
		Expect(err).NotTo(HaveOccurred())
		conn, err := env.NewConnection(ctx, "acct-r", "slack", &appID, "T_R", auth.Credentials{APIKey: "k"})
		Expect(err).NotTo(HaveOccurred())
		e, err := env.Cipher.Seal("project_r", []byte("sec-r"))
		Expect(err).NotTo(HaveOccurred())
		_, err = env.Store.Ent.Project.Create().SetID("project_r").SetName("project_r").SetWebhookSigningSecretEncrypted(e.Ciphertext).SetDekEncrypted(e.EncryptedDEK).SetKeyVersion(e.KeyVersion).Save(ctx)
		Expect(err).NotTo(HaveOccurred())
		_, err = env.Store.Ent.WebhookSubscription.Create().SetProjectID("project_r").SetConnectionID(conn.ID).SetForwardURL(redirector.URL).Save(ctx)
		Expect(err).NotTo(HaveOccurred())

		req := httptest.NewRequest(http.MethodPost, "/public/webhooks/"+appID.String(), bytes.NewReader([]byte(`{"team_id":"T_R"}`)))
		req.Header.Set("Content-Type", "application/json")
		resp, err := f.Test(req, fiberTestCfg())
		Expect(err).NotTo(HaveOccurred())
		io.Copy(io.Discard, resp.Body)
		Expect(resp.StatusCode).To(Equal(200))

		Eventually(func() bool {
			n, _ := env.Store.Ent.WebhookEvent.Query().Where(webhookevent.DeliveryStatusEQ(webhookevent.DeliveryStatusDead)).Count(ctx)
			return n > 0
		}, 15*time.Second, 200*time.Millisecond).Should(BeTrue())
		Consistently(redirected.Load, time.Second, 200*time.Millisecond).Should(Equal(int64(0)))
	})

	It("Requires step-up before managing 2FA from a 1FA session", func() {
		ctx := context.Background()
		_, f := newTestApp(ctx)
		u := createUser(ctx, "mfa-user", "external")
		enableTOTP(ctx, u)
		b := newBrowser(f)
		resp := b.login(u.Username, u.Password)
		Expect(resp.StatusCode).To(BeNumerically("<", 400))

		tok := b.csrf("/portal/security")
		Expect(tok).NotTo(BeEmpty())
		resp, _ = b.postForm("/portal/security/totp/disable", url.Values{"_csrf": {tok}})
		Expect(resp.StatusCode).To(BeNumerically(">=", 300)); Expect(resp.StatusCode).To(BeNumerically("<=", 303))
		Expect(resp.Header.Get("Location")).To(ContainSubstring("/portal/2fa"))
		row, err := env.Store.Ent.User.Get(ctx, u.ID)
		Expect(err).NotTo(HaveOccurred())
		Expect(row.MfaEnabled).To(BeTrue())

		req := httptest.NewRequest(http.MethodPost, "/portal/webauthn/register/begin", nil)
		req.Header.Set("X-CSRF-Token", tok)
		resp, _ = b.do(req)
		Expect(resp.StatusCode).To(Equal(http.StatusForbidden))
	})

	It("Forces users with an initial password to change it before continuing", func() {
		ctx := context.Background()
		_, f := newTestApp(ctx)
		u := createUser(ctx, "initial-user", "external")
		Expect(env.Store.Ent.User.UpdateOneID(u.ID).SetMustChangePassword(true).Exec(ctx)).To(Succeed())
		b := newBrowser(f)
		b.login(u.Username, u.Password)

		resp, _ := b.get("/portal/security", map[string]string{"Accept": "text/html"})
		Expect(resp.StatusCode).To(Equal(http.StatusOK))

		resp, _ = b.get("/oauth2/authorize?client_id=x", map[string]string{"Accept": "text/html"})
		Expect(resp.StatusCode).To(BeNumerically(">=", 300)); Expect(resp.StatusCode).To(BeNumerically("<=", 303))
		Expect(resp.Header.Get("Location")).To(HavePrefix("/portal/security"))

		tok := b.csrf("/portal/security")
		resp, _ = b.postForm("/portal/security/password", url.Values{"_csrf": {tok}, "current": {u.Password}, "password": {"another-strong-password"}})
		Expect(resp.StatusCode).To(BeNumerically(">=", 300)); Expect(resp.StatusCode).To(BeNumerically("<=", 303))
		row, err := env.Store.Ent.User.Get(ctx, u.ID)
		Expect(err).NotTo(HaveOccurred())
		Expect(row.MustChangePassword).To(BeFalse())

		resp, _ = b.get("/oauth2/authorize?client_id=x", map[string]string{"Accept": "text/html"})
		Expect(resp.Header.Get("Location")).NotTo(HavePrefix("/portal/security"))
	})
})
