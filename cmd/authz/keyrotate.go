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
	apps, _ := d.store.Ent.App.Query().All(ctx)
	for _, r := range apps {
		if len(r.EncryptedSecrets) == 0 || r.KeyVersion == cur {
			continue
		}
		env, err := rewrap(r.ID.String(), r.EncryptedSecrets, r.DekEncrypted, r.KeyVersion)
		if err != nil {
			return n, err
		}
		_ = d.store.Ent.App.UpdateOneID(r.ID).SetEncryptedSecrets(env.Ciphertext).SetDekEncrypted(env.EncryptedDEK).SetKeyVersion(env.KeyVersion).Exec(ctx)
		n++
	}
	users, _ := d.store.Ent.User.Query().All(ctx)
	for _, r := range users {
		if len(r.TotpSecretEncrypted) == 0 || r.KeyVersion == cur {
			continue
		}
		env, err := rewrap(r.ID.String(), r.TotpSecretEncrypted, r.DekEncrypted, r.KeyVersion)
		if err != nil {
			return n, err
		}
		_ = d.store.Ent.User.UpdateOneID(r.ID).SetTotpSecretEncrypted(env.Ciphertext).SetDekEncrypted(env.EncryptedDEK).SetKeyVersion(env.KeyVersion).Exec(ctx)
		n++
	}
	return n, nil
}
