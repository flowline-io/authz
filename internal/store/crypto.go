package store

import (
	"github.com/bytedance/sonic"

	"appcenter/pkg/auth"
)

// Cipher 封装信封加密，按行 ID 绑定 AAD。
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

// SealJSON 加密 JSON 对象。
func (c *Cipher) SealJSON(id string, v any) (*auth.Envelope, error) {
	b, err := sonic.Marshal(v)
	if err != nil {
		return nil, err
	}
	return c.Seal(id, b)
}

// OpenJSON 解密 JSON 对象。
func (c *Cipher) OpenJSON(id string, ct, dek []byte, kv int, v any) error {
	b, err := c.Open(id, ct, dek, kv)
	if err != nil || len(b) == 0 {
		return err
	}
	return sonic.Unmarshal(b, v)
}

// AppSecrets apps.encrypted_secrets 明文结构。
type AppSecrets struct {
	ClientSecret  string `json:"client_secret,omitempty"`
	WebhookSecret string `json:"webhook_secret,omitempty"`
}
