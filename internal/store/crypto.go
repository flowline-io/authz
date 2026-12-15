package store

import (
	"github.com/bytedance/sonic"

	"authz/pkg/auth"
)

// Cipher wraps envelope encryption and binds AAD to the row ID.
type Cipher struct {
	KR *auth.Keyring
}

func (c *Cipher) Seal(id string, plaintext []byte) (*auth.Envelope, error) {
	return c.KR.Encrypt(plaintext, id)
}

func (c *Cipher) Open(id string, ct, dek []byte, kv int) ([]byte, error) {
	if len(ct) == 0 {
		return nil, nil
	}
	return c.KR.Decrypt(&auth.Envelope{Ciphertext: ct, EncryptedDEK: dek, KeyVersion: kv}, id)
}

// SealJSON encrypts a JSON object.
func (c *Cipher) SealJSON(id string, v any) (*auth.Envelope, error) {
	b, err := sonic.Marshal(v)
	if err != nil {
		return nil, err
	}
	return c.Seal(id, b)
}

// OpenJSON decrypts a JSON object.
func (c *Cipher) OpenJSON(id string, ct, dek []byte, kv int, v any) error {
	b, err := c.Open(id, ct, dek, kv)
	if err != nil || len(b) == 0 {
		return err
	}
	return sonic.Unmarshal(b, v)
}

// AppSecrets is the plaintext structure for apps.encrypted_secrets.
type AppSecrets struct {
	ClientSecret  string `json:"client_secret,omitempty"`
	WebhookSecret string `json:"webhook_secret,omitempty"`
}
