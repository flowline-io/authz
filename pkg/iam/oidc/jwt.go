package oidc

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"

	"github.com/bytedance/sonic"
)

// Claims are JWT claims.
type Claims map[string]any

var ErrInvalidToken = errors.New("oidc: invalid token")

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// SigningKey is one usable signing key.
type SigningKey struct {
	KID       string
	Algorithm string // EdDSA | RS256
	Private   crypto.Signer
	Public    crypto.PublicKey
	Status    string
}

// GenerateEd25519 generates an Ed25519 key and returns PKCS#8 PEM private key and PKIX PEM public key.
func GenerateEd25519() (privPEM, pubPEM string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	pb, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	ub, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pb})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ub})), nil
}

// GenerateRSA generates an RS256 key.
func GenerateRSA() (privPEM, pubPEM string, err error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", err
	}
	pb, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	ub, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pb})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ub})), nil
}

// ParsePrivateKey parses a PEM private key.
func ParsePrivateKey(kid, alg, privPEM, status string) (*SigningKey, error) {
	blk, _ := pem.Decode([]byte(privPEM))
	if blk == nil {
		return nil, errors.New("oidc: invalid PEM private key")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	sk := &SigningKey{KID: kid, Algorithm: alg, Status: status}
	switch kk := k.(type) {
	case ed25519.PrivateKey:
		sk.Private, sk.Public = kk, kk.Public()
	case *rsa.PrivateKey:
		sk.Private, sk.Public = kk, &kk.PublicKey
	default:
		return nil, errors.New("oidc: unsupported key type")
	}
	return sk, nil
}

// ParsePublicKeyPEM parses a PEM public key.
func ParsePublicKeyPEM(pubPEM string) (crypto.PublicKey, error) {
	blk, _ := pem.Decode([]byte(pubPEM))
	if blk == nil {
		return nil, errors.New("oidc: invalid PEM public key")
	}
	return x509.ParsePKIXPublicKey(blk.Bytes)
}

// SignJWT signs a JWT.
func SignJWT(k *SigningKey, claims Claims) (string, error) {
	hdr := map[string]string{"alg": k.Algorithm, "typ": "JWT", "kid": k.KID}
	hb, err := sonic.Marshal(hdr)
	if err != nil {
		return "", err
	}
	cb, err := sonic.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := b64(hb) + "." + b64(cb)
	var sig []byte
	switch k.Algorithm {
	case "EdDSA":
		sig = ed25519.Sign(k.Private.(ed25519.PrivateKey), []byte(input))
	case "RS256":
		sum := sha256.Sum256([]byte(input))
		sig, err = rsa.SignPKCS1v15(rand.Reader, k.Private.(*rsa.PrivateKey), crypto.SHA256, sum[:])
		if err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("oidc: unsupported algorithm %s", k.Algorithm)
	}
	return input + "." + b64(sig), nil
}

// JWK public key.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
}

// PublicJWK builds a JWK from a PEM public key.
func PublicJWK(kid, alg, pubPEM string) (JWK, error) {
	pk, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		return JWK{}, err
	}
	j := JWK{Kid: kid, Use: "sig", Alg: alg}
	switch k := pk.(type) {
	case ed25519.PublicKey:
		j.Kty, j.Crv, j.X = "OKP", "Ed25519", b64(k)
	case *rsa.PublicKey:
		j.Kty, j.N, j.E = "RSA", b64(k.N.Bytes()), b64(big.NewInt(int64(k.E)).Bytes())
	default:
		return JWK{}, errors.New("oidc: unsupported public key type")
	}
	return j, nil
}
