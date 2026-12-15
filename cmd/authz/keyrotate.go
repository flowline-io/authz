package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"authz/internal/store"
	"authz/pkg/auth"
)

func keyrotateCmd() *cobra.Command {
	var oidcOnly bool
	var alg string
	c := &cobra.Command{
		Use:   "keyrotate",
		Short: "Batch re-encrypt envelope DEKs (migrate to the current KEK version) and rotate OIDC signing_keys",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadCfg(cmd)
			if err != nil {
				return err
			}
			ctx := context.Background()
			d, err := openRuntime(ctx, cfg, false)
			if err != nil {
				return err
			}
			defer d.close()
			cipher := &store.Cipher{KR: d.keys}
			iam := store.NewIAMRepo(d.store.Ent, cipher)
			if _, err := iam.RotateKey(ctx, alg); err != nil {
				return err
			}
			fmt.Println("OIDC signing key rotated")
			if oidcOnly {
				return nil
			}
			n, err := rewrapAll(ctx, d, cipher)
			if err != nil {
				return err
			}
			fmt.Printf("Re-encrypted %d envelope records to key_version=%d\n", n, d.keys.CurrentVersion())
			return nil
		},
	}
	c.Flags().BoolVar(&oidcOnly, "oidc-only", false, "Only rotate OIDC signing keys")
	c.Flags().StringVar(&alg, "alg", "EdDSA", "Signing algorithm EdDSA|RS256")
	return c
}

// rewrapAll rewraps all ciphertext with the current KEK (AAD updates with key_version).
func rewrapAll(ctx context.Context, d *runtimeDeps, cipher *store.Cipher) (int, error) {
	cur := d.keys.CurrentVersion()
	n := 0
	rewrap := func(id string, ct, dek []byte, kv int) (*auth.Envelope, error) {
		pt, err := cipher.Open(id, ct, dek, kv)
		if err != nil {
			return nil, err
		}
		return cipher.Seal(id, pt)
	}
	conns, err := d.store.Ent.Connection.Query().All(ctx)
	if err != nil {
		return n, err
	}
	for _, r := range conns {
		if len(r.EncryptedCredentials) == 0 || r.KeyVersion == cur {
			continue
		}
		env, err := rewrap(r.ID.String(), r.EncryptedCredentials, r.DekEncrypted, r.KeyVersion)
		if err != nil {
			return n, fmt.Errorf("connection %s: %w", r.Slug, err)
		}
		if err := d.store.Ent.Connection.UpdateOneID(r.ID).SetEncryptedCredentials(env.Ciphertext).SetDekEncrypted(env.EncryptedDEK).SetKeyVersion(env.KeyVersion).Exec(ctx); err != nil {
			return n, err
		}
		n++
	}
	apps, err := d.store.Ent.App.Query().All(ctx)
	if err != nil {
		return n, err
	}
	for _, r := range apps {
		if len(r.EncryptedSecrets) == 0 || r.KeyVersion == cur {
			continue
		}
		env, err := rewrap(r.ID.String(), r.EncryptedSecrets, r.DekEncrypted, r.KeyVersion)
		if err != nil {
			return n, err
		}
		if err := d.store.Ent.App.UpdateOneID(r.ID).SetEncryptedSecrets(env.Ciphertext).SetDekEncrypted(env.EncryptedDEK).SetKeyVersion(env.KeyVersion).Exec(ctx); err != nil {
			return n, fmt.Errorf("app %s: %w", r.Slug, err)
		}
		n++
	}
	users, err := d.store.Ent.User.Query().All(ctx)
	if err != nil {
		return n, err
	}
	for _, r := range users {
		if len(r.TotpSecretEncrypted) == 0 || r.KeyVersion == cur {
			continue
		}
		env, err := rewrap(r.ID.String(), r.TotpSecretEncrypted, r.DekEncrypted, r.KeyVersion)
		if err != nil {
			return n, err
		}
		if err := d.store.Ent.User.UpdateOneID(r.ID).SetTotpSecretEncrypted(env.Ciphertext).SetDekEncrypted(env.EncryptedDEK).SetKeyVersion(env.KeyVersion).Exec(ctx); err != nil {
			return n, fmt.Errorf("user %s: %w", r.Username, err)
		}
		n++
	}
	m, err := rewrapIdentitySecrets(ctx, d, rewrap, cur)
	n += m
	if err != nil {
		return n, err
	}
	return n, nil
}

// rewrapIdentitySecrets rewraps project webhook secrets, OIDC client secrets, and OIDC signing keys.
func rewrapIdentitySecrets(ctx context.Context, d *runtimeDeps, rewrap func(id string, ct, dek []byte, kv int) (*auth.Envelope, error), cur int) (int, error) {
	n := 0
	projects, err := d.store.Ent.Project.Query().All(ctx)
	if err != nil {
		return n, err
	}
	for _, r := range projects {
		if len(r.WebhookSigningSecretEncrypted) == 0 || r.KeyVersion == cur {
			continue
		}
		env, err := rewrap(r.ID, r.WebhookSigningSecretEncrypted, r.DekEncrypted, r.KeyVersion)
		if err != nil {
			return n, fmt.Errorf("project %s: %w", r.ID, err)
		}
		if err := d.store.Ent.Project.UpdateOneID(r.ID).SetWebhookSigningSecretEncrypted(env.Ciphertext).SetDekEncrypted(env.EncryptedDEK).SetKeyVersion(env.KeyVersion).Exec(ctx); err != nil {
			return n, err
		}
		n++
	}
	clients, err := d.store.Ent.OIDCClient.Query().All(ctx)
	if err != nil {
		return n, err
	}
	for _, r := range clients {
		if len(r.ClientSecretEncrypted) == 0 || r.KeyVersion == cur {
			continue
		}
		env, err := rewrap(r.ID.String(), r.ClientSecretEncrypted, r.DekEncrypted, r.KeyVersion)
		if err != nil {
			return n, fmt.Errorf("oidc client %s: %w", r.ClientID, err)
		}
		if err := d.store.Ent.OIDCClient.UpdateOneID(r.ID).SetClientSecretEncrypted(env.Ciphertext).SetDekEncrypted(env.EncryptedDEK).SetKeyVersion(env.KeyVersion).Exec(ctx); err != nil {
			return n, err
		}
		n++
	}
	signingKeys, err := d.store.Ent.SigningKey.Query().All(ctx)
	if err != nil {
		return n, err
	}
	for _, r := range signingKeys {
		if len(r.PrivateKeyEncrypted) == 0 || r.KeyVersion == cur {
			continue
		}
		env, err := rewrap(r.ID, r.PrivateKeyEncrypted, r.DekEncrypted, r.KeyVersion)
		if err != nil {
			return n, fmt.Errorf("signing key %s: %w", r.ID, err)
		}
		if err := d.store.Ent.SigningKey.UpdateOneID(r.ID).SetPrivateKeyEncrypted(env.Ciphertext).SetDekEncrypted(env.EncryptedDEK).SetKeyVersion(env.KeyVersion).Exec(ctx); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
