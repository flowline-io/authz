// Package auth provides AES-256-GCM envelope encryption (AAD-bound), PKCE, and a concurrency-safe OAuth2 TokenManager.
package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
)

var (
	ErrInvalidKey     = errors.New("auth: KEK must be 32 bytes")
	ErrDecrypt        = errors.New("auth: decryption failed (wrong key, or ciphertext or AAD tampered/transplanted across rows)")
	ErrUnknownVersion = errors.New("auth: unknown key_version")
	ErrNoKEK          = errors.New("auth: KEK not configured (AUTHZ_KEK or security.kek_file)")
)

// AAD builds additional authenticated data bound to the row and key version: id + ":" + key_version.
func AAD(id string, keyVersion int) []byte {
	return []byte(id + ":" + strconv.Itoa(keyVersion))
}

// Envelope is one envelope-encryption record.
type Envelope struct {
	Ciphertext   []byte // nonce || AES-GCM(DEK, plaintext, AAD)
	EncryptedDEK []byte // nonce || AES-GCM(KEK, DEK, AAD)
	KeyVersion   int
}

// Keyring manages one or more KEK versions and supports rotation.
type Keyring struct {
	mu      sync.RWMutex
	current int
	keys    map[int][]byte
}

// NewKeyring creates a Keyring with the current KEK version.
func NewKeyring(version int, kek []byte) (*Keyring, error) {
	if len(kek) != 32 {
		return nil, ErrInvalidKey
	}
	if version <= 0 {
		version = 1
	}
	k := make([]byte, 32)
	copy(k, kek)
	return &Keyring{current: version, keys: map[int][]byte{version: k}}, nil
}

// AddKey registers a historical KEK version (for decrypt during rotation).
func (k *Keyring) AddKey(version int, kek []byte) error {
	if len(kek) != 32 {
		return ErrInvalidKey
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	c := make([]byte, 32)
	copy(c, kek)
	k.keys[version] = c
	return nil
}

// CurrentVersion returns the current KEK version.
func (k *Keyring) CurrentVersion() int {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.current
}

// ParseKEK parses a base64 / hex / raw 32-byte key.
func ParseKEK(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, ErrNoKEK
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if len(s) == 32 {
		return []byte(s), nil
	}
	return nil, ErrInvalidKey
}

// LoadKEK loads the KEK from env AUTHZ_KEK or a read-only file.
func LoadKEK(file string) ([]byte, error) {
	if v := os.Getenv("AUTHZ_KEK"); v != "" {
		return ParseKEK(v)
	}
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("auth: failed to read kek_file: %w", err)
		}
		return ParseKEK(string(b))
	}
	return nil, ErrNoKEK
}

// GenerateKEK generates a new random KEK (base64).
func GenerateKEK() (string, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func seal(key, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

func open(key, data, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(data) < gcm.NonceSize() {
		return nil, ErrDecrypt
	}
	pt, err := gcm.Open(nil, data[:gcm.NonceSize()], data[gcm.NonceSize():], aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// Encrypt encrypts plaintext with a random DEK, then wraps the DEK with the current KEK; AAD binds id and key_version.
func (k *Keyring) Encrypt(plaintext []byte, id string) (*Envelope, error) {
	k.mu.RLock()
	ver := k.current
	kek := k.keys[ver]
	k.mu.RUnlock()
	if kek == nil {
		return nil, ErrUnknownVersion
	}
	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, err
	}
	aad := AAD(id, ver)
	ct, err := seal(dek, plaintext, aad)
	if err != nil {
		return nil, err
	}
	edek, err := seal(kek, dek, aad)
	if err != nil {
		return nil, err
	}
	return &Envelope{Ciphertext: ct, EncryptedDEK: edek, KeyVersion: ver}, nil
}

// Decrypt opens an envelope; AAD must exactly match the id + key_version used at encrypt time.
func (k *Keyring) Decrypt(env *Envelope, id string) ([]byte, error) {
	if env == nil {
		return nil, ErrDecrypt
	}
	k.mu.RLock()
	kek := k.keys[env.KeyVersion]
	k.mu.RUnlock()
	if kek == nil {
		return nil, ErrUnknownVersion
	}
	aad := AAD(id, env.KeyVersion)
	dek, err := open(kek, env.EncryptedDEK, aad)
	if err != nil {
		return nil, err
	}
	return open(dek, env.Ciphertext, aad)
}

// Rewrap decrypts an old-version envelope and re-encrypts with the current KEK (used by keyrotate).
func (k *Keyring) Rewrap(env *Envelope, id string) (*Envelope, error) {
	pt, err := k.Decrypt(env, id)
	if err != nil {
		return nil, err
	}
	return k.Encrypt(pt, id)
}
