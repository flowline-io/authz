package authn

import (
	"encoding/base64"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
)

// WebAuthnUser adapts webauthn.User.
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

// StoredCredential is the credential view in the database.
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

// ToWebAuthn converts to webauthn types.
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

// FromWebAuthn converts from webauthn types.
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

// WebAuthnService wraps go-webauthn.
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

// BeginRegistration starts Passkey registration.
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

// FinishRegistration finishes registration.
func (s *WebAuthnService) FinishRegistration(u *WebAuthnUser, sd webauthn.SessionData, body []byte) (*webauthn.Credential, error) {
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		return nil, err
	}
	return s.wa.CreateCredential(u, sd, parsed)
}

// BeginLogin starts 2FA / passwordless login.
func (s *WebAuthnService) BeginLogin(u *WebAuthnUser) (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	return s.wa.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationPreferred))
}

var ErrCloneDetected = errors.New("authn: WebAuthn SignCount regressed; suspected credential clone")

// FinishLogin finishes assertion verification and checks SignCount against cloning.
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

// BeginPasswordless starts a usernameless (discoverable credential) login.
func (s *WebAuthnService) BeginPasswordless() (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	return s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationPreferred))
}

// FinishPasswordless verifies a discoverable assertion. handler resolves the user from rawID/userHandle.
// It applies the same SignCount clone checks as FinishLogin.
func (s *WebAuthnService) FinishPasswordless(sd webauthn.SessionData, body []byte, handler webauthn.DiscoverableUserHandler) (webauthn.User, *webauthn.Credential, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return nil, nil, err
	}
	var prev = map[string]uint32{}
	wrapped := func(rawID, userHandle []byte) (webauthn.User, error) {
		u, err := handler(rawID, userHandle)
		if err != nil {
			return nil, err
		}
		for _, c := range u.WebAuthnCredentials() {
			prev[string(c.ID)] = c.Authenticator.SignCount
		}
		return u, nil
	}
	user, cred, err := s.wa.ValidatePasskeyLogin(wrapped, sd, parsed)
	if err != nil {
		return user, cred, err
	}
	if cred.Authenticator.CloneWarning {
		return user, cred, ErrCloneDetected
	}
	if old, ok := prev[string(cred.ID)]; ok {
		n := cred.Authenticator.SignCount
		if (old > 0 || n > 0) && n <= old {
			cred.Authenticator.CloneWarning = true
			return user, cred, ErrCloneDetected
		}
	}
	return user, cred, nil
}

// EncodeCredentialID encodes a credential ID as Base64URL.
func EncodeCredentialID(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
