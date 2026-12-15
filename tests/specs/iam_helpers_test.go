package specs

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	. "github.com/onsi/gomega"

	"authz/internal/ent/group"
	"authz/internal/server"
	"authz/pkg/iam/authn"
)

type testUser struct {
	ID       uuid.UUID
	Username string
	Password string
}

func createUser(ctx context.Context, username, scope string, groups ...string) testUser {
	pw := "correct-horse-battery"
	hash, err := authn.HashPassword(pw)
	Expect(err).NotTo(HaveOccurred())
	c := env.Store.Ent.User.Create().SetUsername(username).SetEmail(username + "@example.com").SetDisplayName(username).SetPasswordHash(hash)
	if scope == "staff" {
		c.SetUserScope("staff")
	}
	for _, g := range groups {
		Expect(env.IAM_EnsureGroup(ctx, g)).To(Succeed())
		gr, err := env.Store.Ent.Group.Query().Where(group.SlugEQ(g)).Only(ctx)
		Expect(err).NotTo(HaveOccurred())
		c.AddGroups(gr)
	}
	u, err := c.Save(ctx)
	Expect(err).NotTo(HaveOccurred())
	return testUser{ID: u.ID, Username: username, Password: pw}
}

type browser struct {
	app     *fiber.App
	cookies map[string]string
}

func newBrowser(app *fiber.App) *browser { return &browser{app: app, cookies: map[string]string{}} }

func (b *browser) cookieHeader() string {
	var parts []string
	for k, v := range b.cookies {
		parts = append(parts, k+"="+v)
	}
	return strings.Join(parts, "; ")
}

func (b *browser) do(req *http.Request) (*http.Response, string) {
	if h := b.cookieHeader(); h != "" {
		req.Header.Set("Cookie", h)
	}
	resp, err := b.app.Test(req, fiberTestCfg())
	Expect(err).NotTo(HaveOccurred())
	for _, ck := range resp.Cookies() {
		if ck.MaxAge < 0 || ck.Value == "" {
			delete(b.cookies, ck.Name)
			continue
		}
		b.cookies[ck.Name] = ck.Value
	}
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

func (b *browser) get(path string, hdr map[string]string) (*http.Response, string) {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return b.do(req)
}

var csrfRe = regexpMustCompile(`name="_csrf" value="([^"]+)"`)
var csrfMetaRe = regexpMustCompile(`name="csrf-token" content="([^"]+)"`)

func (b *browser) csrf(path string) string {
	_, body := b.get(path, nil)
	if m := csrfRe.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	if m := csrfMetaRe.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	return ""
}

func (b *browser) postForm(path string, form url.Values) (*http.Response, string) {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return b.do(req)
}

// login completes 1FA login.
func (b *browser) login(username, password string) *http.Response {
	tok := b.csrf("/portal/login")
	resp, _ := b.postForm("/portal/login", url.Values{"username": {username}, "password": {password}, "_csrf": {tok}})
	return resp
}

// enableTOTP enables TOTP for a user directly in the database and returns the secret.
func enableTOTP(ctx context.Context, u testUser) string {
	secret, err := authn.GenerateTOTPSecret()
	Expect(err).NotTo(HaveOccurred())
	row, err := env.Store.Ent.User.Get(ctx, u.ID)
	Expect(err).NotTo(HaveOccurred())
	repo := iamRepo()
	Expect(repo.SetTOTPSecret(ctx, row, secret)).To(Succeed())
	_, plain, err := authn.GenerateRecoveryCodes(3)
	Expect(err).NotTo(HaveOccurred())
	Expect(env.Store.Ent.User.UpdateOneID(u.ID).SetMfaEnabled(true).SetRecoveryCodesHash(plain).Exec(ctx)).To(Succeed())
	return secret
}

func (b *browser) submitTOTP(code string) *http.Response {
	tok := b.csrf("/portal/2fa")
	resp, _ := b.postForm("/portal/2fa/totp", url.Values{"code": {code}, "_csrf": {tok}})
	return resp
}

func newTestApp(ctx context.Context) (*server.App, *fiber.App) {
	a, err := server.New(ctx, testConfig(), env.Store, env.Keys)
	Expect(err).NotTo(HaveOccurred())
	return a, server.NewFiber(a)
}
