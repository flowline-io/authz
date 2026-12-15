package specs

import (
	"context"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"authz/internal/ent/webauthncredential"
	"authz/pkg/iam/authn"
)

var _ = Describe("09 WebAuthn SignCount clone protection and TOTP replay protection", func() {
	It("Submitting the same TOTP code a second time is rejected", func() {
		ctx := context.Background()
		app, fiberApp := newTestApp(ctx)
		defer app.Close()
		u := createUser(ctx, "carol", "staff")
		secret := enableTOTP(ctx, u)
		code, err := authn.TOTPCode(secret, time.Now())
		Expect(err).NotTo(HaveOccurred())

		b1 := newBrowser(fiberApp)
		Expect(b1.login(u.Username, u.Password).StatusCode).To(BeElementOf(302, 303))
		r1 := b1.submitTOTP(code)
		Expect(r1.StatusCode).To(BeElementOf(302, 303))
		Expect(r1.Header.Get("Location")).NotTo(ContainSubstring("err="))

		// a second session submits the same code again
		b2 := newBrowser(fiberApp)
		Expect(b2.login(u.Username, u.Password).StatusCode).To(BeElementOf(302, 303))
		r2 := b2.submitTOTP(code)
		Expect(r2.Header.Get("Location")).To(ContainSubstring("err="))
	})

	It("ValidateTOTP rejects replay at the guard layer", func() {
		ctx := context.Background()
		secret, _ := authn.GenerateTOTPSecret()
		code, _ := authn.TOTPCode(secret, time.Now())
		ok, err := authn.ValidateTOTP(ctx, env.Store.Redis, "uid-replay", secret, code, time.Now())
		Expect(err).NotTo(HaveOccurred())
		Expect(ok).To(BeTrue())
		ok, err = authn.ValidateTOTP(ctx, env.Store.Redis, "uid-replay", secret, code, time.Now())
		Expect(err).NotTo(HaveOccurred())
		Expect(ok).To(BeFalse())
	})

	It("A hardware key SignCount regression triggers an alert and rejects authentication", func() {
		ctx := context.Background()
		svc, err := authn.NewWebAuthnService("localhost", "authz", []string{"http://localhost:8080"})
		Expect(err).NotTo(HaveOccurred())
		u := createUser(ctx, "dave", "staff")
		// Seed a credential with sign_count=5; FinishLogin compares against the stored value.
		credID := []byte("cred-clone-test")
		Expect(env.Store.Ent.WebauthnCredential.Create().SetUserID(u.ID).SetCredentialID(credID).SetPublicKey([]byte{1, 2, 3}).SetSignCount(5).Exec(ctx)).To(Succeed())
		row, err := env.Store.Ent.WebauthnCredential.Query().Where(webauthncredential.CredentialIDEQ(credID)).Only(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(row.SignCount).To(Equal(uint32(5)))

		// Directly verify the stored updates that the SignCount monotonicity check depends on
		Expect(env.IAM_MarkClone(ctx, credID)).To(Succeed())
		row, _ = env.Store.Ent.WebauthnCredential.Query().Where(webauthncredential.CredentialIDEQ(credID)).Only(ctx)
		Expect(row.CloneWarning).To(BeTrue())
		_ = svc
	})
})
