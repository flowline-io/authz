package specs

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"

	"github.com/google/uuid"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"authz/internal/server"
	"authz/internal/store"
	"authz/pkg/auth"
	"authz/pkg/config"
)

type capture struct {
	mu     sync.Mutex
	bodies [][]byte
	hdrs   []http.Header
}

func (c *capture) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.bodies = append(c.bodies, b)
		c.hdrs = append(c.hdrs, r.Header.Clone())
		c.mu.Unlock()
		w.WriteHeader(200)
	}
}

func (c *capture) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.bodies)
}

func testConfig() *config.Config {
	cfg := config.Default()
	cfg.Server.ExternalURL = "http://localhost"
	cfg.OIDC.Issuer = "http://localhost"
	cfg.Proxy.AllowPrivateUpstream = true
	cfg.Proxy.AllowInsecureHTTP = true
	cfg.Session.CookieSecure = false
	return cfg
}

var _ = Describe("04 Webhook isolation across multiple accounts of the same App", func() {
	It("Routes by external_account_id; events of account A are never delivered to B", func() {
		ctx := context.Background()
		app, err := server.New(ctx, testConfig(), env.Store, env.Keys)
		Expect(err).NotTo(HaveOccurred())
		defer app.Close()
		wctx, cancel := context.WithCancel(ctx)
		defer cancel()
		Expect(app.RunWebhookWorker(wctx)).To(Succeed())
		f := server.NewFiber(app)

		Expect(env.Store.Ent.Provider.Create().SetID("slack").SetName("slack").SetBaseURL("https://slack.com").SetAuthType("bearer").
			SetAuthConfig(map[string]any{"webhook_account_id_path": "$.team_id"}).Exec(ctx)).To(Succeed())
		appID := uuid.New()
		_, err = env.Store.Ent.App.Create().SetID(appID).SetProviderID("slack").SetSlug("slack-app").Save(ctx)
		Expect(err).NotTo(HaveOccurred())

		connA, err := env.NewConnection(ctx, "acct-a", "slack", &appID, "T_A", auth.Credentials{APIKey: "ka"})
		Expect(err).NotTo(HaveOccurred())
		connB, err := env.NewConnection(ctx, "acct-b", "slack", &appID, "T_B", auth.Credentials{APIKey: "kb"})
		Expect(err).NotTo(HaveOccurred())

		recvA, recvB := &capture{}, &capture{}
		srvA := httptest.NewServer(recvA.handler())
		srvB := httptest.NewServer(recvB.handler())
		defer srvA.Close()
		defer srvB.Close()

		for _, p := range []struct{ id, secret string }{{"project_a", "sec-a"}, {"project_b", "sec-b"}} {
			e, err := env.Cipher.Seal(p.id, []byte(p.secret))
			Expect(err).NotTo(HaveOccurred())
			_, err = env.Store.Ent.Project.Create().SetID(p.id).SetName(p.id).SetWebhookSigningSecretEncrypted(e.Ciphertext).SetDekEncrypted(e.EncryptedDEK).SetKeyVersion(e.KeyVersion).Save(ctx)
			Expect(err).NotTo(HaveOccurred())
		}
		_, err = env.Store.Ent.WebhookSubscription.Create().SetProjectID("project_a").SetConnectionID(connA.ID).SetForwardURL(srvA.URL).Save(ctx)
		Expect(err).NotTo(HaveOccurred())
		_, err = env.Store.Ent.WebhookSubscription.Create().SetProjectID("project_b").SetConnectionID(connB.ID).SetForwardURL(srvB.URL).Save(ctx)
		Expect(err).NotTo(HaveOccurred())

		post := func(body string) int {
			req := httptest.NewRequest(http.MethodPost, "/public/webhooks/"+appID.String(), bytes.NewReader([]byte(body)))
			req.Header.Set("Content-Type", "application/json")
			resp, err := f.Test(req, fiberTestCfg())
			Expect(err).NotTo(HaveOccurred())
			io.Copy(io.Discard, resp.Body)
			return resp.StatusCode
		}
		Expect(post(`{"team_id":"T_A","event":{"type":"message"}}`)).To(Equal(200))
		Eventually(recvA.count, 10*time.Second, 100*time.Millisecond).Should(Equal(1))
		Consistently(recvB.count, 1500*time.Millisecond, 200*time.Millisecond).Should(Equal(0))

		Expect(post(`{"team_id":"T_B","event":{"type":"message"}}`)).To(Equal(200))
		Eventually(recvB.count, 10*time.Second, 100*time.Millisecond).Should(Equal(1))
		Expect(recvA.count()).To(Equal(1))

		// Internal signatures can be verified with the project secret
		recvA.mu.Lock()
		hdr, body := recvA.hdrs[0], recvA.bodies[0]
		recvA.mu.Unlock()
		Expect(checkSig("sec-a", hdr, body)).To(Succeed())
		_ = store.AppSecrets{}
	})
})
