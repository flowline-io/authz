package specs

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"authz/internal/ent/connectionpoolmember"
	"authz/internal/server"
	"authz/pkg/auth"
	"authz/pkg/config"
	"authz/pkg/iam/authn"
)

// adminLogin signs in a staff user with TOTP and returns the browser.
func adminLogin(f *fiber.App, u testUser, secret string) *browser {
	b := newBrowser(f)
	Expect(b.login(u.Username, u.Password).StatusCode).To(BeElementOf(302, 303))
	code, err := authn.TOTPCode(secret, time.Now())
	Expect(err).NotTo(HaveOccurred())
	Expect(b.submitTOTP(code).StatusCode).To(BeElementOf(302, 303))
	return b
}

func adminPost(b *browser, path string, form url.Values) (*http.Response, string) {
	if form == nil {
		form = url.Values{}
	}
	form.Set("_csrf", b.csrf("/admin/"))
	return b.postForm(path, form)
}

var _ = Describe("13 Plan gaps: external login, passwordless, project RBAC, CRUD, dashboard, SLO", func() {
	It("Offers passwordless Passkey login without an existing session", func() {
		ctx := context.Background()
		_, f := newTestApp(ctx)
		b := newBrowser(f)
		_, body := b.get("/portal/login", nil)
		Expect(body).To(ContainSubstring("webauthn-passwordless"))
		tok := b.csrf("/portal/login")
		req := httptest.NewRequest(http.MethodPost, "/portal/webauthn/passwordless/begin", strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", tok)
		resp, body := b.do(req)
		Expect(resp.StatusCode).To(Equal(200))
		Expect(body).To(ContainSubstring("challenge"))
		Expect(body).NotTo(ContainSubstring("allowCredentials\""))

		// The old second-factor endpoint still requires a session.
		b2 := newBrowser(f)
		tok = b2.csrf("/portal/login")
		req = httptest.NewRequest(http.MethodPost, "/portal/webauthn/login/begin", strings.NewReader("{}"))
		req.Header.Set("X-CSRF-Token", tok)
		resp, _ = b2.do(req)
		Expect(resp.StatusCode).To(Equal(401))

		// Finish without a ceremony cookie fails cleanly.
		req = httptest.NewRequest(http.MethodPost, "/portal/webauthn/passwordless/finish", strings.NewReader("{}"))
		req.Header.Set("X-CSRF-Token", tok)
		resp, _ = b2.do(req)
		Expect(resp.StatusCode).To(Equal(400))
	})

	It("Logs in with an external OAuth provider as the first factor", func() {
		ctx := context.Background()
		var challenge string
		idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/token":
				_ = r.ParseForm()
				if r.Form.Get("code") != "good-code" || r.Form.Get("code_verifier") == "" {
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"access_token":"ext-at","token_type":"Bearer","expires_in":3600}`)
			case "/userinfo":
				if r.Header.Get("Authorization") != "Bearer ext-at" {
					w.WriteHeader(401)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"email":"ext-user@example.com","email_verified":true}`)
			default:
				w.WriteHeader(404)
			}
		}))
		defer idp.Close()
		_ = challenge

		cfg := testConfig()
		cfg.ExternalLogin.Providers = []config.ExternalProviderConfig{{
			ID: "mock", DisplayName: "Mock IdP", ClientID: "cid", ClientSecret: "csecret",
			AuthURL: idp.URL + "/authorize", TokenURL: idp.URL + "/token", UserinfoURL: idp.URL + "/userinfo",
		}}
		for i := range cfg.ExternalLogin.Providers {
			cfg.ExternalLogin.Providers[i].EmailClaim = "email"
		}
		app, err := server.New(ctx, cfg, env.Store, env.Keys)
		Expect(err).NotTo(HaveOccurred())
		defer app.Close()
		f := server.NewFiber(app)
		u := createUser(ctx, "ext-user", "external")

		b := newBrowser(f)
		_, body := b.get("/portal/login", nil)
		Expect(body).To(ContainSubstring("Mock IdP"))
		resp, _ := b.get("/portal/oauth/mock/start?rd=/portal/security", nil)
		Expect(resp.StatusCode).To(BeElementOf(302, 303))
		loc, err := url.Parse(resp.Header.Get("Location"))
		Expect(err).NotTo(HaveOccurred())
		Expect(loc.Query().Get("code_challenge_method")).To(Equal("S256"))
		state := loc.Query().Get("state")
		Expect(state).NotTo(BeEmpty())

		// A different browser cannot complete the flow (login CSRF protection).
		other := newBrowser(f)
		resp, _ = other.get("/portal/oauth/mock/callback?code=good-code&state="+url.QueryEscape(state), nil)
		Expect(resp.Header.Get("Location")).To(ContainSubstring("err="))

		resp, _ = b.get("/portal/oauth/mock/start", nil)
		loc, _ = url.Parse(resp.Header.Get("Location"))
		state = loc.Query().Get("state")
		resp, _ = b.get("/portal/oauth/mock/callback?code=good-code&state="+url.QueryEscape(state), nil)
		Expect(resp.StatusCode).To(BeElementOf(302, 303))
		Expect(resp.Header.Get("Location")).NotTo(ContainSubstring("err="))
		resp, body = b.get("/portal/security", map[string]string{"Accept": "text/html"})
		Expect(resp.StatusCode).To(Equal(200))
		Expect(body).To(ContainSubstring(u.Username))

		// State is single-use.
		resp, _ = b.get("/portal/oauth/mock/callback?code=good-code&state="+url.QueryEscape(state), nil)
		Expect(resp.Header.Get("Location")).To(ContainSubstring("err="))
	})

	It("Enforces project-level RBAC on /admin", func() {
		ctx := context.Background()
		_, f := newTestApp(ctx)
		for _, p := range []string{"project_a", "project_b"} {
			e, err := env.Cipher.Seal(p, []byte("whsec-"+p))
			Expect(err).NotTo(HaveOccurred())
			_, err = env.Store.Ent.Project.Create().SetID(p).SetName(p).SetWebhookSigningSecretEncrypted(e.Ciphertext).SetDekEncrypted(e.EncryptedDEK).SetKeyVersion(e.KeyVersion).Save(ctx)
			Expect(err).NotTo(HaveOccurred())
		}

		padmin := createUser(ctx, "padmin", "staff", "project_a_admins")
		b := adminLogin(f, padmin, enableTOTP(ctx, padmin))
		resp, body := b.get("/admin/projects", nil)
		Expect(resp.StatusCode).To(Equal(200))
		Expect(body).To(ContainSubstring("project_a"))
		Expect(body).NotTo(ContainSubstring("project_b"))
		resp, _ = b.get("/admin/users", nil)
		Expect(resp.StatusCode).To(Equal(403))
		resp, _ = b.get("/admin/rules", nil)
		Expect(resp.StatusCode).To(Equal(403))
		resp, _ = adminPost(b, "/admin/bindings", url.Values{"project_id": {"project_b"}, "target_type": {"connection"}, "target_id": {"x"}})
		Expect(resp.StatusCode).To(Equal(403))
		resp, _ = adminPost(b, "/admin/bindings", url.Values{"project_id": {"project_a"}, "target_type": {"connection"}, "target_id": {"x"}})
		Expect(resp.StatusCode).To(BeElementOf(302, 303))
		n, _ := env.Store.Ent.ProjectBinding.Query().Count(ctx)
		Expect(n).To(Equal(1))
		resp, _ = adminPost(b, "/admin/projects", url.Values{"id": {"project_c"}, "name": {"c"}})
		Expect(resp.StatusCode).To(Equal(403))

		pdev := createUser(ctx, "pdev", "staff", "project_a_devs")
		d := adminLogin(f, pdev, enableTOTP(ctx, pdev))
		resp, _ = d.get("/admin/playground", nil)
		Expect(resp.StatusCode).To(Equal(200))
		resp, _ = adminPost(d, "/admin/bindings", url.Values{"project_id": {"project_a"}, "target_type": {"connection"}, "target_id": {"y"}})
		Expect(resp.StatusCode).To(Equal(403))

		norole := createUser(ctx, "norole", "staff")
		nb := adminLogin(f, norole, enableTOTP(ctx, norole))
		resp, _ = nb.get("/admin/", nil)
		Expect(resp.StatusCode).To(Equal(403))

		auditor := createUser(ctx, "auditor", "staff", "security_auditors")
		ab := adminLogin(f, auditor, enableTOTP(ctx, auditor))
		resp, _ = ab.get("/admin/users", nil)
		Expect(resp.StatusCode).To(Equal(200))
		resp, _ = adminPost(ab, "/admin/groups", url.Values{"slug": {"g1"}})
		Expect(resp.StatusCode).To(Equal(403))

		root := createUser(ctx, "root", "staff", "super_admins")
		rb := adminLogin(f, root, enableTOTP(ctx, root))
		resp, body = rb.get("/admin/projects", nil)
		Expect(resp.StatusCode).To(Equal(200))
		Expect(body).To(ContainSubstring("project_b"))
	})

	It("Supports user/group editing, rule editing and reordering, credential rotation and pool weights", func() {
		ctx := context.Background()
		_, f := newTestApp(ctx)
		root := createUser(ctx, "root2", "staff", "super_admins")
		b := adminLogin(f, root, enableTOTP(ctx, root))
		target := createUser(ctx, "target", "external")

		resp, _ := b.get("/admin/users/"+target.ID.String()+"/edit", nil)
		Expect(resp.StatusCode).To(Equal(200))
		resp, _ = adminPost(b, "/admin/users/"+target.ID.String()+"/edit", url.Values{
			"email": {"new@example.com"}, "display_name": {"New Name"}, "user_scope": {"staff"}, "status": {"active"}, "groups": {"project_b_devs"}})
		Expect(resp.StatusCode).To(BeElementOf(302, 303))
		row, err := env.Store.Ent.User.Query().WithGroups().All(ctx)
		Expect(err).NotTo(HaveOccurred())
		for _, r := range row {
			if r.ID == target.ID {
				Expect(r.Email).To(Equal("new@example.com"))
				Expect(string(r.UserScope)).To(Equal("staff"))
				Expect(r.Edges.Groups).To(HaveLen(1))
				Expect(r.Edges.Groups[0].Slug).To(Equal("project_b_devs"))
			}
		}
		g, err := env.Store.Ent.Group.Query().All(ctx)
		Expect(err).NotTo(HaveOccurred())
		var gid string
		for _, gr := range g {
			if gr.Slug == "project_b_devs" {
				gid = gr.ID.String()
			}
		}
		resp, _ = adminPost(b, "/admin/groups/"+gid+"/delete", nil)
		Expect(resp.StatusCode).To(BeElementOf(302, 303))
		resp, _ = adminPost(b, "/admin/users/"+target.ID.String()+"/delete", nil)
		Expect(resp.StatusCode).To(BeElementOf(302, 303))
		_, err = env.Store.Ent.User.Get(ctx, target.ID)
		Expect(err).To(HaveOccurred())

		// Rules
		r1, err := env.Store.Ent.AccessRule.Create().SetPriority(10).SetResources([]string{"^/a"}).SetPolicy("deny").Save(ctx)
		Expect(err).NotTo(HaveOccurred())
		r2, err := env.Store.Ent.AccessRule.Create().SetPriority(20).SetResources([]string{"^/b"}).SetPolicy("deny").Save(ctx)
		Expect(err).NotTo(HaveOccurred())
		resp, _ = adminPost(b, "/admin/rules/"+r1.ID.String()+"/edit", url.Values{
			"priority": {"15"}, "domains": {"app.example.com"}, "resources": {"^/edited"}, "policy": {"one_factor"}, "enabled": {"1"}})
		Expect(resp.StatusCode).To(BeElementOf(302, 303))
		got, err := env.Store.Ent.AccessRule.Get(ctx, r1.ID)
		Expect(err).NotTo(HaveOccurred())
		Expect(got.Resources).To(Equal([]string{"^/edited"}))
		Expect(string(got.Policy)).To(Equal("one_factor"))
		Expect(got.Domains).To(Equal([]string{"app.example.com"}))
		resp, _ = adminPost(b, "/admin/rules/reorder", url.Values{"order": {r2.ID.String() + "," + r1.ID.String()}})
		Expect(resp.StatusCode).To(BeElementOf(302, 303))
		got, _ = env.Store.Ent.AccessRule.Get(ctx, r2.ID)
		Expect(got.Priority).To(Equal(10))

		// Connection credential rotation
		Expect(env.Store.Ent.Provider.Create().SetID("openai").SetName("openai").SetBaseURL("https://api.openai.com").SetAuthType("bearer").Exec(ctx)).To(Succeed())
		cn, err := env.NewConnection(ctx, "key-1", "openai", nil, "", auth.Credentials{APIKey: "old-key"})
		Expect(err).NotTo(HaveOccurred())
		resp, _ = b.get("/admin/connections/"+cn.ID.String()+"/credentials", nil)
		Expect(resp.StatusCode).To(Equal(200))
		resp, _ = adminPost(b, "/admin/connections/"+cn.ID.String()+"/credentials", url.Values{"api_key": {"new-key"}})
		Expect(resp.StatusCode).To(BeElementOf(302, 303))
		updated, err := env.Store.Ent.Connection.Get(ctx, cn.ID)
		Expect(err).NotTo(HaveOccurred())
		var creds auth.Credentials
		err = env.Cipher.OpenJSON(updated.ID.String(), updated.EncryptedCredentials, updated.DekEncrypted, updated.KeyVersion, &creds)
		Expect(err).NotTo(HaveOccurred())
		Expect(creds.APIKey).To(Equal("new-key"))
		Expect(updated.Version).To(BeNumerically(">", cn.Version))

		// Pool weights
		cn2, err := env.NewConnection(ctx, "key-2", "openai", nil, "", auth.Credentials{APIKey: "k2"})
		Expect(err).NotTo(HaveOccurred())
		_ = cn2
		resp, _ = adminPost(b, "/admin/pools", url.Values{"slug": {"pool1"}, "provider_id": {"openai"}, "strategy": {"round_robin"}, "members": {"key-1:3, key-2:1"}})
		Expect(resp.StatusCode).To(BeElementOf(302, 303))
		ms, err := env.Store.Ent.ConnectionPoolMember.Query().All(ctx)
		Expect(err).NotTo(HaveOccurred())
		weights := map[int]bool{}
		for _, m := range ms {
			weights[m.Weight] = true
		}
		Expect(weights[3]).To(BeTrue())
		Expect(weights[1]).To(BeTrue())
		_ = connectionpoolmember.FieldWeight
	})

	It("Shows per-project 429 stats and publishes iam.slo on forced logout", func() {
		ctx := context.Background()
		app, f := newTestApp(ctx)
		for _, p := range []string{"project_a", "project_b"} {
			e, err := env.Cipher.Seal(p, []byte("whsec-"+p))
			Expect(err).NotTo(HaveOccurred())
			_, err = env.Store.Ent.Project.Create().SetID(p).SetName(p).SetWebhookSigningSecretEncrypted(e.Ciphertext).SetDekEncrypted(e.EncryptedDEK).SetKeyVersion(e.KeyVersion).Save(ctx)
			Expect(err).NotTo(HaveOccurred())
		}
		env.Store.Redis.IncrStat(ctx, "429:project_b")
		env.Store.Redis.IncrStat(ctx, "429:project_b")
		root := createUser(ctx, "root3", "staff", "super_admins")
		b := adminLogin(f, root, enableTOTP(ctx, root))
		resp, body := b.get("/admin/", nil)
		Expect(resp.StatusCode).To(Equal(200))
		Expect(body).To(ContainSubstring("project_b 429s this hour"))
		Expect(body).To(ContainSubstring("Recent authentication risk-control blocks"))

		sub, err := app.Bus.Subscribe(ctx, "slo-test", "c1", "iam.slo")
		Expect(err).NotTo(HaveOccurred())
		victim := createUser(ctx, "victim", "external")
		resp, _ = adminPost(b, "/admin/users/"+victim.ID.String()+"/kick", nil)
		Expect(resp.StatusCode).To(BeElementOf(302, 303))
		var payload server.SLOEvent
		Eventually(func() bool {
			select {
			case m := <-sub:
				m.Ack()
				_ = json.Unmarshal(m.Payload, &payload)
				return payload.UserID == victim.ID.String()
			default:
				return false
			}
		}, 10*time.Second, 200*time.Millisecond).Should(BeTrue())
		Expect(payload.Reason).To(Equal("admin_kick"))
	})
})
