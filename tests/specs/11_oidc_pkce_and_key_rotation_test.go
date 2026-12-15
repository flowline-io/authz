package specs

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/url"
	"time"

	"github.com/bytedance/sonic"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"authz/internal/ent/signingkey"
	"authz/pkg/iam/oidc"
	sdk "authz/pkg/sdk"
)

var _ = Describe("11 OIDC 1.0 PKCE + two_factor ACR + key rotation", func() {
	It("pkg/sdk completes S256 PKCE; after rotation the old kid can still verify during the verify_only period", func() {
		ctx := context.Background()
		app, fiberApp := newTestApp(ctx)
		defer app.Close()

		secret := "client-secret-123"
		cid := "client-a"
		id := newUUID()
		envlp, err := env.Cipher.Seal(id.String(), []byte(secret))
		Expect(err).NotTo(HaveOccurred())
		_, err = env.Store.Ent.OIDCClient.Create().SetID(id).SetClientID(cid).SetClientSecretEncrypted(envlp.Ciphertext).
			SetDekEncrypted(envlp.EncryptedDEK).SetKeyVersion(envlp.KeyVersion).SetRedirectUris([]string{"https://rp.example.com/cb"}).
			SetScopes([]string{"openid", "profile"}).SetRequirePkce(true).SetAuthorizationPolicy("two_factor").Save(ctx)
		Expect(err).NotTo(HaveOccurred())

		u := createUser(ctx, "grace", "staff")
		totpSecret := enableTOTP(ctx, u)

		// discovery + JWKS
		b := newBrowser(fiberApp)
		resp, body := b.get("/.well-known/openid-configuration", nil)
		Expect(resp.StatusCode).To(Equal(200))
		Expect(body).To(ContainSubstring("/oauth2/token"))

		verifier, challenge := sdk.GeneratePKCE()
		authzURL := "/oauth2/authorize?" + url.Values{
			"response_type": {"code"}, "client_id": {cid}, "redirect_uri": {"https://rp.example.com/cb"},
			"scope": {"openid profile"}, "state": {"st1"}, "nonce": {"n1"},
			"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		}.Encode()

		// not logged in -> redirect to login
		resp, _ = b.get(authzURL, nil)
		Expect(resp.StatusCode).To(BeElementOf(302, 303))
		Expect(resp.Header.Get("Location")).To(ContainSubstring("/portal/login"))

		Expect(b.login(u.Username, u.Password).StatusCode).To(BeElementOf(302, 303))
		// Client requires two_factor; 1FA session -> step-up
		resp, _ = b.get(authzURL, nil)
		Expect(resp.StatusCode).To(BeElementOf(302, 303))
		Expect(resp.Header.Get("Location")).To(ContainSubstring("/portal/2fa"))

		code, _ := totpCode(totpSecret)
		Expect(b.submitTOTP(code).StatusCode).To(BeElementOf(302, 303))

		resp, _ = b.get(authzURL, nil)
		Expect(resp.StatusCode).To(BeElementOf(302, 303))
		loc, err := url.Parse(resp.Header.Get("Location"))
		Expect(err).NotTo(HaveOccurred())
		Expect(loc.Host).To(Equal("rp.example.com"))
		authCode := loc.Query().Get("code")
		Expect(authCode).NotTo(BeEmpty())
		Expect(loc.Query().Get("state")).To(Equal("st1"))

		exchange := func(verifier string) (int, map[string]any) {
			form := url.Values{"grant_type": {"authorization_code"}, "code": {authCode}, "redirect_uri": {"https://rp.example.com/cb"}, "code_verifier": {verifier}, "client_id": {cid}, "client_secret": {secret}}
			r, body := b.postForm("/oauth2/token", form)
			var m map[string]any
			_ = sonic.Unmarshal([]byte(body), &m)
			return r.StatusCode, m
		}
		// wrong verifier
		st, _ := exchange("wrong-verifier")
		Expect(st).To(Equal(400))

		// Authorization code already consumed (one-time); re-run authorize to get a new code
		resp, _ = b.get(authzURL, nil)
		loc, _ = url.Parse(resp.Header.Get("Location"))
		authCode = loc.Query().Get("code")
		Expect(authCode).NotTo(BeEmpty())
		st, tok := exchange(verifier)
		Expect(st).To(Equal(200))
		idToken, _ := tok["id_token"].(string)
		Expect(idToken).NotTo(BeEmpty())

		claims := parseClaims(idToken)
		Expect(claims["acr"]).To(Equal("two_factor"))
		oldKid := parseKid(idToken)

		// SDK local verify: injected HTTP cannot hit fiber Test directly, so verify via server JWKS
		verifyWithJWKS(fiberApp, idToken)

		// rotate
		_, err = app.IAM.RotateKey(ctx, "EdDSA")
		Expect(err).NotTo(HaveOccurred())
		old, err := env.Store.Ent.SigningKey.Query().Where(signingkey.IDEQ(oldKid)).Only(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(old.Status)).To(Equal("verify_only"))

		// old token can still be verified
		verifyWithJWKS(fiberApp, idToken)

		// newly issued tokens use the new kid
		resp, _ = b.get(authzURL, nil)
		loc, _ = url.Parse(resp.Header.Get("Location"))
		authCode = loc.Query().Get("code")
		verifier2, challenge2 := sdk.GeneratePKCE()
		_ = challenge2
		st, tok = exchange(verifier2)
		// verifier2 does not match challenge; expect failure
		Expect(st).To(Equal(400))

		resp, _ = b.get(authzURL, nil)
		loc, _ = url.Parse(resp.Header.Get("Location"))
		authCode = loc.Query().Get("code")
		st, tok = exchange(verifier)
		Expect(st).To(Equal(200))
		newID, _ := tok["id_token"].(string)
		Expect(parseKid(newID)).NotTo(Equal(oldKid))
		verifyWithJWKS(fiberApp, newID)
		_ = oidc.ErrInvalidToken
		_ = ed25519.PublicKeySize
		_ = rand.Reader
		_ = base64.StdEncoding
		_ = time.Now
	})
})
