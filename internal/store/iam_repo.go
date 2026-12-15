package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"authz/internal/ent"
	"authz/internal/ent/accessrule"
	"authz/internal/ent/group"
	"authz/internal/ent/oidcclient"
	"authz/internal/ent/signingkey"
	"authz/internal/ent/user"
	"authz/internal/ent/webauthncredential"
	"authz/pkg/auth"
	"authz/pkg/iam/access"
	"authz/pkg/iam/authn"
	"authz/pkg/iam/oidc"
)

// IAMRepo stores users/groups/WebAuthn/rules/OIDC/keys.
type IAMRepo struct {
	c      *ent.Client
	cipher *Cipher
}

func NewIAMRepo(c *ent.Client, cipher *Cipher) *IAMRepo { return &IAMRepo{c: c, cipher: cipher} }

func (r *IAMRepo) Ent() *ent.Client { return r.c }

// FindUser finds by username or email (including groups).
func (r *IAMRepo) FindUser(ctx context.Context, login string) (*ent.User, error) {
	return r.c.User.Query().Where(user.Or(user.UsernameEQ(login), user.EmailEQ(login))).WithGroups().Only(ctx)
}

func (r *IAMRepo) GetUser(ctx context.Context, id uuid.UUID) (*ent.User, error) {
	return r.c.User.Query().Where(user.IDEQ(id)).WithGroups().Only(ctx)
}

func GroupSlugs(u *ent.User) []string {
	var out []string
	for _, g := range u.Edges.Groups {
		out = append(out, g.Slug)
	}
	return out
}

func (r *IAMRepo) UserActive(ctx context.Context, userID string) (bool, error) {
	id, err := uuid.Parse(userID)
	if err != nil {
		return false, nil
	}
	u, err := r.c.User.Get(ctx, id)
	if ent.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return u.Status == user.StatusActive, nil
}

// TOTPSecret decrypts the user's TOTP secret.
func (r *IAMRepo) TOTPSecret(u *ent.User) (string, error) {
	b, err := r.cipher.Open(u.ID.String(), u.TotpSecretEncrypted, u.DekEncrypted, u.KeyVersion)
	return string(b), err
}

// SetTOTPSecret encrypts and stores the TOTP secret.
func (r *IAMRepo) SetTOTPSecret(ctx context.Context, u *ent.User, secret string) error {
	env, err := r.cipher.Seal(u.ID.String(), []byte(secret))
	if err != nil {
		return err
	}
	return r.c.User.UpdateOneID(u.ID).SetTotpSecretEncrypted(env.Ciphertext).SetDekEncrypted(env.EncryptedDEK).SetKeyVersion(env.KeyVersion).Exec(ctx)
}

// WebAuthn credentials -----------------------------------------------------

func (r *IAMRepo) WebAuthnCredentials(ctx context.Context, userID uuid.UUID) ([]*ent.WebauthnCredential, error) {
	return r.c.WebauthnCredential.Query().Where(webauthncredential.UserIDEQ(userID)).All(ctx)
}

func (r *IAMRepo) StoredCredentials(ctx context.Context, userID uuid.UUID) ([]authn.StoredCredential, error) {
	rows, err := r.WebAuthnCredentials(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]authn.StoredCredential, 0, len(rows))
	for _, row := range rows {
		out = append(out, authn.StoredCredential{
			CredentialID: row.CredentialID, PublicKey: row.PublicKey, AttestationType: row.AttestationType,
			AAGUID: row.Aaguid, SignCount: row.SignCount, Transports: row.Transports,
			BackupEligible: row.BackupEligible, BackupState: row.BackupState, CloneWarning: row.CloneWarning,
		})
	}
	return out, nil
}

func (r *IAMRepo) AddWebAuthnCredential(ctx context.Context, userID uuid.UUID, label string, s authn.StoredCredential) error {
	c := r.c.WebauthnCredential.Create().SetUserID(userID).SetLabel(label).
		SetCredentialID(s.CredentialID).SetPublicKey(s.PublicKey).SetAttestationType(s.AttestationType).
		SetAaguid(s.AAGUID).SetSignCount(s.SignCount).SetTransports(s.Transports).
		SetBackupEligible(s.BackupEligible).SetBackupState(s.BackupState)
	return c.Exec(ctx)
}

func (r *IAMRepo) UpdateWebAuthnSignCount(ctx context.Context, credID []byte, s authn.StoredCredential) error {
	_, err := r.c.WebauthnCredential.Update().Where(webauthncredential.CredentialIDEQ(credID)).
		SetSignCount(s.SignCount).SetBackupState(s.BackupState).SetCloneWarning(s.CloneWarning).SetLastUsedAt(time.Now()).Save(ctx)
	return err
}

func (r *IAMRepo) MarkCloneWarning(ctx context.Context, credID []byte) error {
	_, err := r.c.WebauthnCredential.Update().Where(webauthncredential.CredentialIDEQ(credID)).SetCloneWarning(true).Save(ctx)
	return err
}

// Access rules -------------------------------------------------------------

func (r *IAMRepo) LoadRules(ctx context.Context) ([]access.Rule, error) {
	rows, err := r.c.AccessRule.Query().Order(ent.Asc(accessrule.FieldPriority), ent.Asc(accessrule.FieldCreatedAt)).All(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]access.Rule, 0, len(rows))
	for _, row := range rows {
		out = append(out, access.Rule{
			ID: row.ID.String(), Priority: row.Priority, Enabled: row.Enabled, Description: row.Description,
			Domains: row.Domains, Resources: row.Resources, Methods: row.Methods, Networks: row.Networks,
			Subjects: row.Subjects, AllowHeaderAuthorization: row.AllowHeaderAuthorization, Policy: access.Policy(row.Policy),
		})
	}
	return out, nil
}

// OIDC ---------------------------------------------------------------------

func (r *IAMRepo) GetClient(ctx context.Context, clientID string) (*oidc.Client, error) {
	row, err := r.c.OIDCClient.Query().Where(oidcclient.ClientIDEQ(clientID)).Only(ctx)
	if err != nil {
		return nil, err
	}
	c := &oidc.Client{
		ClientID: row.ClientID, ClientType: string(row.ClientType), RedirectURIs: row.RedirectUris,
		PostLogoutRedirects: row.PostLogoutRedirectUris, Scopes: row.Scopes, RequirePKCE: row.RequirePkce,
		AuthorizationPolicy: string(row.AuthorizationPolicy), ConsentMode: string(row.ConsentMode),
		Enabled: row.Enabled, ProjectID: row.ProjectID,
	}
	if len(row.ClientSecretEncrypted) > 0 {
		b, err := r.cipher.Open(row.ID.String(), row.ClientSecretEncrypted, row.DekEncrypted, row.KeyVersion)
		if err != nil {
			return nil, err
		}
		c.ClientSecretHash = oidc.HashClientSecret(string(b))
	}
	return c, nil
}

func (r *IAMRepo) decodeKey(row *ent.SigningKey) (oidc.StoredKey, error) {
	k := oidc.StoredKey{KID: row.ID, Algorithm: string(row.Algorithm), PublicPEM: row.PublicKeyPem, Status: string(row.Status), ExpiresAt: row.ExpiresAt}
	b, err := r.cipher.Open(row.ID, row.PrivateKeyEncrypted, row.DekEncrypted, row.KeyVersion)
	if err != nil {
		return k, err
	}
	k.PrivatePEM = string(b)
	return k, nil
}

func (r *IAMRepo) ListVerifiableKeys(ctx context.Context) ([]oidc.StoredKey, error) {
	rows, err := r.c.SigningKey.Query().Where(signingkey.StatusIn(signingkey.StatusActive, signingkey.StatusVerifyOnly)).All(ctx)
	if err != nil {
		return nil, err
	}
	var out []oidc.StoredKey
	for _, row := range rows {
		if row.Status == signingkey.StatusVerifyOnly && row.ExpiresAt != nil && time.Now().After(*row.ExpiresAt) {
			continue
		}
		k, err := r.decodeKey(row)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

var ErrNoActiveKey = errors.New("store: no active OIDC signing key")

func (r *IAMRepo) ActiveKey(ctx context.Context) (*oidc.StoredKey, error) {
	row, err := r.c.SigningKey.Query().Where(signingkey.StatusEQ(signingkey.StatusActive)).Order(ent.Desc(signingkey.FieldCreatedAt)).First(ctx)
	if ent.IsNotFound(err) {
		if _, rerr := r.RotateKey(ctx, "EdDSA"); rerr != nil {
			return nil, rerr
		}
		row, err = r.c.SigningKey.Query().Where(signingkey.StatusEQ(signingkey.StatusActive)).First(ctx)
	}
	if err != nil {
		return nil, err
	}
	k, err := r.decodeKey(row)
	return &k, err
}

// RotateKey generates a new key as active and demotes the old active key to verify_only (kept until old tokens expire naturally).
func (r *IAMRepo) RotateKey(ctx context.Context, algorithm string) (*oidc.StoredKey, error) {
	var priv, pub string
	var err error
	alg := signingkey.AlgorithmEdDSA
	if algorithm == "RS256" {
		alg = signingkey.AlgorithmRS256
		priv, pub, err = oidc.GenerateRSA()
	} else {
		priv, pub, err = oidc.GenerateEd25519()
	}
	if err != nil {
		return nil, err
	}
	kid, _ := auth.RandomToken(12)
	env, err := r.cipher.Seal(kid, []byte(priv))
	if err != nil {
		return nil, err
	}
	tx, err := r.c.Tx(ctx)
	if err != nil {
		return nil, err
	}
	retireAt := time.Now().Add(24 * time.Hour)
	if _, err := tx.SigningKey.Update().Where(signingkey.StatusEQ(signingkey.StatusActive)).
		SetStatus(signingkey.StatusVerifyOnly).SetExpiresAt(retireAt).Save(ctx); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	if _, err := tx.SigningKey.Update().Where(signingkey.StatusEQ(signingkey.StatusVerifyOnly), signingkey.ExpiresAtLT(time.Now())).
		SetStatus(signingkey.StatusRetired).Save(ctx); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	row, err := tx.SigningKey.Create().SetID(kid).SetAlgorithm(alg).SetPublicKeyPem(pub).
		SetPrivateKeyEncrypted(env.Ciphertext).SetDekEncrypted(env.EncryptedDEK).SetKeyVersion(env.KeyVersion).
		SetStatus(signingkey.StatusActive).Save(ctx)
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	k, err := r.decodeKey(row)
	return &k, err
}

// EnsureGroups creates built-in user groups.
func (r *IAMRepo) EnsureGroups(ctx context.Context, slugs ...string) error {
	for _, s := range slugs {
		exists, err := r.c.Group.Query().Where(group.SlugEQ(s)).Exist(ctx)
		if err != nil {
			return err
		}
		if !exists {
			if err := r.c.Group.Create().SetSlug(s).SetDisplayName(s).Exec(ctx); err != nil && !ent.IsConstraintError(err) {
				return err
			}
		}
	}
	return nil
}
