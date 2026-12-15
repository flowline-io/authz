// Package auth 提供 AES-256-GCM 信封加密（绑定 AAD）、PKCE 与并发安全的 OAuth2 TokenManager。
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
	ErrInvalidKey     = errors.New("auth: KEK 必须为 32 字节")
	ErrDecrypt        = errors.New("auth: 解密失败（密钥错误、密文或 AAD 被篡改/跨行移植）")
	ErrUnknownVersion = errors.New("auth: 未知的 key_version")
	ErrNoKEK          = errors.New("auth: 未配置 KEK（APPCENTER_KEK 或 security.kek_file）")
)

// AAD 生成绑定行与密钥版本的附加认证数据：id + ":" + key_version。
func AAD(id string, keyVersion int) []byte {
	return []byte(id + ":" + strconv.Itoa(keyVersion))
}

// Envelope 为一条信封加密记录。
type Envelope struct {
	Ciphertext   []byte // nonce || AES-GCM(DEK, plaintext, AAD)
	EncryptedDEK []byte // nonce || AES-GCM(KEK, DEK, AAD)
	KeyVersion   int
}

// Keyring 管理一个或多个版本的 KEK，支持轮换。
type Keyring struct {
	mu      sync.RWMutex
	current int
	keys    map[int][]byte
}

// NewKeyring 用当前版本 KEK 创建 Keyring。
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

// AddKey 注册历史版本 KEK（轮换过渡期解密用）。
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

// CurrentVersion 返回当前 KEK 版本。
func (k *Keyring) CurrentVersion() int {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.current
}

// ParseKEK 解析 base64 / hex / 原始 32 字节密钥。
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

// LoadKEK 从环境变量 APPCENTER_KEK 或只读文件加载 KEK。
func LoadKEK(file string) ([]byte, error) {
	if v := os.Getenv("APPCENTER_KEK"); v != "" {
		return ParseKEK(v)
	}
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("auth: 读取 kek_file 失败: %w", err)
		}
		return ParseKEK(string(b))
	}
	return nil, ErrNoKEK
}

// GenerateKEK 生成新的随机 KEK（base64）。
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

// Encrypt 使用随机 DEK 加密明文，再用当前 KEK 加密 DEK，AAD 绑定 id 与 key_version。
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

// Decrypt 解密信封；AAD 必须与加密时的 id + key_version 完全一致。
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

// Rewrap 将旧版本信封解密后用当前 KEK 重新加密（keyrotate 使用）。
func (k *Keyring) Rewrap(env *Envelope, id string) (*Envelope, error) {
	pt, err := k.Decrypt(env, id)
	if err != nil {
		return nil, err
	}
	return k.Encrypt(pt, id)
}
