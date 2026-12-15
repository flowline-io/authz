package store

import (
	"context"
	"time"

	"github.com/google/uuid"

	"authz/internal/ent"
	"authz/internal/ent/connection"
	"authz/pkg/auth"
)

// TokenRepo implements pkg/auth.TokenRepository.
type TokenRepo struct {
	c      *ent.Client
	cipher *Cipher
}

func NewTokenRepo(c *ent.Client, cipher *Cipher) *TokenRepo { return &TokenRepo{c: c, cipher: cipher} }

func (r *TokenRepo) decode(row *ent.Connection) (*auth.Connection, error) {
	out := &auth.Connection{
		ID: row.ID.String(), Slug: row.Slug, ProviderID: row.ProviderID,
		Status: string(row.Status), Version: row.Version,
	}
	if row.AppID != nil {
		out.AppID = row.AppID.String()
	}
	if row.ExpiresAt != nil {
		out.ExpiresAt = *row.ExpiresAt
	}
	if err := r.cipher.OpenJSON(row.ID.String(), row.EncryptedCredentials, row.DekEncrypted, row.KeyVersion, &out.Credentials); err != nil {
		return nil, err
	}
	return out, nil
}

// FindConnection finds by UUID or slug.
func (r *TokenRepo) FindConnection(ctx context.Context, idOrSlug string) (*ent.Connection, error) {
	if id, err := uuid.Parse(idOrSlug); err == nil {
		row, err := r.c.Connection.Get(ctx, id)
		if err == nil {
			return row, nil
		}
		if !ent.IsNotFound(err) {
			return nil, err
		}
	}
	row, err := r.c.Connection.Query().Where(connection.SlugEQ(idOrSlug)).Only(ctx)
	if ent.IsNotFound(err) {
		return nil, auth.ErrNotFound
	}
	return row, err
}

func (r *TokenRepo) GetConnection(ctx context.Context, id string) (*auth.Connection, error) {
	row, err := r.FindConnection(ctx, id)
	if err != nil {
		return nil, err
	}
	return r.decode(row)
}

// UpdateCredentials optimistic-lock update: UPDATE connections SET ..., version = version + 1 WHERE id = $1 AND version = $2.
func (r *TokenRepo) UpdateCredentials(ctx context.Context, id string, expectedVersion int64, creds auth.Credentials, expiresAt time.Time) error {
	uid, err := uuid.Parse(id)
	if err != nil {
		return err
	}
	env, err := r.cipher.SealJSON(id, creds)
	if err != nil {
		return err
	}
	u := r.c.Connection.Update().
		Where(connection.IDEQ(uid), connection.VersionEQ(expectedVersion)).
		SetEncryptedCredentials(env.Ciphertext).
		SetDekEncrypted(env.EncryptedDEK).
		SetKeyVersion(env.KeyVersion).
		SetStatus(connection.StatusActive).
		SetLastError("").
		AddVersion(1)
	if !expiresAt.IsZero() {
		u.SetExpiresAt(expiresAt)
	}
	n, err := u.Save(ctx)
	if err != nil {
		return err
	}
	if n == 0 {
		return auth.ErrVersionConflict
	}
	return nil
}

func (r *TokenRepo) MarkRefreshFailed(ctx context.Context, id, reason string) error {
	uid, err := uuid.Parse(id)
	if err != nil {
		return err
	}
	if len(reason) > 500 {
		reason = reason[:500]
	}
	return r.c.Connection.UpdateOneID(uid).SetStatus(connection.StatusRefreshFailed).SetLastError(reason).Exec(ctx)
}

func (r *TokenRepo) ListExpiring(ctx context.Context, before time.Time) ([]*auth.Connection, error) {
	rows, err := r.c.Connection.Query().
		Where(connection.StatusEQ(connection.StatusActive), connection.ExpiresAtNotNil(), connection.ExpiresAtLTE(before)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	var out []*auth.Connection
	for _, row := range rows {
		c, err := r.decode(row)
		if err != nil || c.Credentials.RefreshToken == "" {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

// SetCredentials writes/rotates credentials from the admin console (no version check).
func (r *TokenRepo) SetCredentials(ctx context.Context, id uuid.UUID, creds auth.Credentials) error {
	env, err := r.cipher.SealJSON(id.String(), creds)
	if err != nil {
		return err
	}
	u := r.c.Connection.UpdateOneID(id).
		SetEncryptedCredentials(env.Ciphertext).
		SetDekEncrypted(env.EncryptedDEK).
		SetKeyVersion(env.KeyVersion).
		AddVersion(1)
	if !creds.ExpiresAt.IsZero() {
		u.SetExpiresAt(creds.ExpiresAt)
	}
	return u.Exec(ctx)
}

// DecodeCredentials decrypts connection credentials.
func (r *TokenRepo) DecodeCredentials(row *ent.Connection) (auth.Credentials, error) {
	c, err := r.decode(row)
	if err != nil {
		return auth.Credentials{}, err
	}
	return c.Credentials, nil
}
