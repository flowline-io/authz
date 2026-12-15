package specs

import (
	"context"
	"net/url"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"authz/pkg/auth"
	"authz/pkg/connector"
	"authz/pkg/httpx"
)

var _ = Describe("06 SSRF and envelope AAD tamper protection", func() {
	It("Blocks ../ path traversal and encoding bypasses", func() {
		for _, p := range []string{"/../etc", "/a/../../b", "/%2e%2e/secret", "/a/%2e%2e/%2e%2e/x", "/a\\b", "//evil.com/x", "/http://evil.com"} {
			_, err := httpx.CleanRelativePath(p)
			Expect(err).To(HaveOccurred(), p)
		}
		clean, err := httpx.CleanRelativePath("/v1/models")
		Expect(err).NotTo(HaveOccurred())
		Expect(clean).To(Equal("/v1/models"))
	})

	It("base_url must be an origin only", func() {
		Expect(connector.ValidateOrigin("https://api.openai.com")).To(Succeed())
		Expect(connector.ValidateOrigin("https://api.openai.com/v1")).NotTo(Succeed())
		_, err := httpx.BuildUpstreamURL("https://api.openai.com/v1", "", "/models", "")
		Expect(err).To(HaveOccurred())
	})

	It("Blocks private/loopback addresses and hosts not in the allowlist", func() {
		g := httpx.NewSSRFGuard(false, true)
		for _, raw := range []string{"http://127.0.0.1/", "http://localhost/", "http://169.254.169.254/latest", "http://10.0.0.1/", "http://[::1]/"} {
			u, _ := url.Parse(raw)
			Expect(g.CheckURL(context.Background(), u, nil)).To(HaveOccurred(), raw)
		}
		u, _ := url.Parse("https://evil.example.org/")
		Expect(g.CheckURL(context.Background(), u, []string{"api.openai.com"})).To(HaveOccurred())
	})

	It("Envelope encryption is bound to AAD; decryption fails after cross-row transplant or version tampering", func() {
		kek := make([]byte, 32)
		kr, err := auth.NewKeyring(1, kek)
		Expect(err).NotTo(HaveOccurred())
		env1, err := kr.Encrypt([]byte("secret-of-row-1"), "row-1")
		Expect(err).NotTo(HaveOccurred())
		pt, err := kr.Decrypt(env1, "row-1")
		Expect(err).NotTo(HaveOccurred())
		Expect(string(pt)).To(Equal("secret-of-row-1"))

		_, err = kr.Decrypt(env1, "row-2") // cross-row transplant
		Expect(err).To(HaveOccurred())

		moved := *env1
		moved.KeyVersion = 2
		_, err = kr.Decrypt(&moved, "row-1") // cross-version transplant
		Expect(err).To(HaveOccurred())

		tampered := *env1
		tampered.Ciphertext = append([]byte(nil), env1.Ciphertext...)
		tampered.Ciphertext[len(tampered.Ciphertext)-1] ^= 0xff
		_, err = kr.Decrypt(&tampered, "row-1")
		Expect(err).To(HaveOccurred())
	})
})
