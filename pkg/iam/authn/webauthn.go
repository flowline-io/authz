package authn

import (
	"encoding/base64"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
)

// WebAuthnUser 适配 webauthn.User。
type WebAuthnUser struct {
	ID          uuid.UUID
	Name        string
	DisplayName string
	Creds       []webauthn.Credential
}

func (u *WebAuthnUser) WebAuthnID() []byte                         { return u.ID[:] }
func (u *WebAuthnUser) WebAuthnName() string                       { return u.Name }
func (u *WebAuthnUser) WebAuthnDisplayName() string                { return u.DisplayName }
func (u *WebAuthnUser) WebAuthnCredentials() []webauthn.Credential { return u.Creds }

// StoredCredential 为数据库中的凭证视图。
type StoredCredential struct {
	CredentialID    []byte
	PublicKey       []byte
	AttestationType string
	AAGUID          uuid.UUID
	SignCount       uint32
	Transports      []string
	BackupEligible  bool
	BackupState     bool
	CloneWarning    bool
}

// ToWebAuthn 转换。
func (s StoredCredential) ToWebAuthn() webauthn.Credential {
	var ts []protocol.AuthenticatorTransport
	for _, t := range s.Transports {
		ts = append(ts, protocol.AuthenticatorTransport(t))
	}
	return webauthn.Credential{
		ID:              s.CredentialID,
		PublicKey:       s.PublicKey,
		AttestationType: s.AttestationType,
		Transport:       ts,
		Flags:           webauthn.CredentialFlags{BackupEligible: s.BackupEligible, BackupState: s.BackupState},
		Authenticator: webauthn.Authenticator{
			AAGUID:       s.AAGUID[:],
			SignCount:    s.SignCount,
			CloneWarning: s.CloneWarning,
		},
	}
}

// FromWebAuthn 转换。
func FromWebAuthn(c *webauthn.Credential) StoredCredential {
	s := StoredCredential{
		CredentialID:    c.ID,
		PublicKey:       c.PublicKey,
		AttestationType: c.AttestationType,
		SignCount:       c.Authenticator.SignCount,
		BackupEligible:  c.Flags.BackupEligible,
		BackupState:     c.Flags.BackupState,
		CloneWarning:    c.Authenticator.CloneWarning,
	}
	if len(c.Authenticator.AAGUID) == 16 {
		copy(s.AAGUID[:], c.Authenticator.AAGUID)
	}
	for _, t := range c.Transport {
		s.Transports = append(s.Transports, string(t))
	}
	return s
}

// WebAuthnService 封装 go-webauthn。
type WebAuthnService struct {
	wa *webauthn.WebAuthn
}

func NewWebAuthnService(rpID, rpName string, origins []string) (*WebAuthnService, error) {
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: rpName,
		RPOrigins:     origins,
	})
	if err != nil {
		return nil, err
	}
	return &WebAuthnService{wa: wa}, nil
}

const WebAuthnChallengeTTL = 2 * time.Minute

// BeginRegistration 开始注册 Passkey。
func (s *WebAuthnService) BeginRegistration(u *WebAuthnUser) (*protocol.CredentialCreation, *webauthn.SessionData, error) {
	var excl []protocol.CredentialDescriptor
	for _, c := range u.Creds {
		excl = append(excl, c.Descriptor())
	}
	return s.wa.BeginRegistration(u,
		webauthn.WithExclusions(excl),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementPreferred),
	)
}

// FinishRegistration 完成注册。
func (s *WebAuthnService) FinishRegistration(u *WebAuthnUser, sd webauthn.SessionData, body []byte) (*webauthn.Credential, error) {
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		return nil, err
	}
	return s.wa.CreateCredential(u, sd, parsed)
}

// BeginLogin 开始 2FA / 无密码登录。
func (s *WebAuthnService) BeginLogin(u *WebAuthnUser) (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	return s.wa.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationPreferred))
}

var ErrCloneDetected = errors.New("authn: WebAuthn SignCount 回退，疑似凭证克隆")

// FinishLogin 完成断言校验，并检查 SignCount 防克隆。
func (s *WebAuthnService) FinishLogin(u *WebAuthnUser, sd webauthn.SessionData, body []byte) (*webauthn.Credential, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return nil, err
	}
	prev := map[string]uint32{}
	for _, c := range u.Creds {
		prev[string(c.ID)] = c.Authenticator.SignCount
	}
	cred, err := s.wa.ValidateLogin(u, sd, parsed)
	if err != nil {
		return nil, err
	}
	if cred.Authenticator.CloneWarning {
		return cred, ErrCloneDetected
	}
	if old, ok := prev[string(cred.ID)]; ok {
		n := cred.Authenticator.SignCount
		if (old > 0 || n > 0) && n <= old {
			cred.Authenticator.CloneWarning = true
			return cred, ErrCloneDetected
		}
	}
	return cred, nil
}

// EncodeCredentialID Base64URL。
func EncodeCredentialID(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
