package specs

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"strings"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"authz/pkg/iam/authn"
)

func newUUID() uuid.UUID { return uuid.New() }

func totpCode(secret string) (string, error) { return authn.TOTPCode(secret, time.Now()) }

func b64d(s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(s)
	Expect(err).NotTo(HaveOccurred())
	return b
}

func parseClaims(tok string) map[string]any {
	parts := strings.Split(tok, ".")
	var m map[string]any
	Expect(sonic.Unmarshal(b64d(parts[1]), &m)).To(Succeed())
	return m
}

func parseKid(tok string) string {
	parts := strings.Split(tok, ".")
	var m map[string]any
	Expect(sonic.Unmarshal(b64d(parts[0]), &m)).To(Succeed())
	k, _ := m["kid"].(string)
	return k
}

// verifyWithJWKS fetches public keys from the server JWKS and verifies the signature.
func verifyWithJWKS(app *fiber.App, tok string) {
	b := newBrowser(app)
	resp, body := b.get("/.well-known/jwks.json", nil)
	Expect(resp.StatusCode).To(Equal(200))
	var set struct {
		Keys []struct {
			Kty, Crv, X, N, E, Kid, Alg string
		} `json:"keys"`
	}
	Expect(sonic.Unmarshal([]byte(body), &set)).To(Succeed())
	kid := parseKid(tok)
	parts := strings.Split(tok, ".")
	input := []byte(parts[0] + "." + parts[1])
	sig := b64d(parts[2])
	for _, k := range set.Keys {
		if k.Kid != kid {
			continue
		}
		if k.Kty == "OKP" {
			Expect(ed25519.Verify(ed25519.PublicKey(b64d(k.X)), input, sig)).To(BeTrue())
			return
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(b64d(k.N)), E: int(new(big.Int).SetBytes(b64d(k.E)).Int64())}
		sum := sha256.Sum256(input)
		Expect(rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig)).To(Succeed())
		return
	}
	Fail("kid not found in JWKS: " + kid)
}
