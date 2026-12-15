package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"authz/internal/ent/group"
	"authz/internal/ent/user"
	"authz/pkg/iam/authn"
)

func bootstrapCmd() *cobra.Command {
	var username, email string
	c := &cobra.Command{
		Use:   "bootstrap",
		Short: "Bootstrap the first super_admins user (password comes from AUTHZ_BOOTSTRAP_ADMIN_PASS or is generated randomly once)",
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
			if err := d.store.Migrate(ctx); err != nil {
				return err
			}
			if err := d.store.Ent.Group.Create().SetSlug("super_admins").SetDisplayName("Super administrator").OnConflictColumns(group.FieldSlug).DoNothing().Exec(ctx); err != nil {
				// DoNothing may error when there is no conflict; ignore already-exists
				if exists, _ := d.store.Ent.Group.Query().Where(group.SlugEQ("super_admins")).Exist(ctx); !exists {
					return err
				}
			}
			for _, g := range []string{"security_auditors", "project_a_admins", "project_a_devs", "project_b_users"} {
				if exists, _ := d.store.Ent.Group.Query().Where(group.SlugEQ(g)).Exist(ctx); !exists {
					_ = d.store.Ent.Group.Create().SetSlug(g).SetDisplayName(g).Exec(ctx)
				}
			}
			if exists, _ := d.store.Ent.User.Query().Where(user.UsernameEQ(username)).Exist(ctx); exists {
				return fmt.Errorf("user %s already exists", username)
			}
			pw := os.Getenv("AUTHZ_BOOTSTRAP_ADMIN_PASS")
			generated := false
			if pw == "" {
				pw, err = authn.RandomSecret(18)
				if err != nil {
					return err
				}
				generated = true
			}
			if len(pw) < 12 {
				return fmt.Errorf("admin password must be at least 12 characters")
			}
			hash, err := authn.HashPassword(pw)
			if err != nil {
				return err
			}
			g, err := d.store.Ent.Group.Query().Where(group.SlugEQ("super_admins")).Only(ctx)
			if err != nil {
				return err
			}
			u, err := d.store.Ent.User.Create().SetUsername(username).SetEmail(email).SetDisplayName(username).
				SetPasswordHash(hash).SetUserScope(user.UserScopeStaff).AddGroups(g).Save(ctx)
			if err != nil {
				return err
			}
			// Default rules: /admin requires two_factor; everything else defaults to deny (no match => deny)
			if n, _ := d.store.Ent.AccessRule.Query().Count(ctx); n == 0 {
				_, errSave := d.store.Ent.AccessRule.Create().SetPriority(1).SetDescription("Admin console requires 2FA").
					SetResources([]string{"^/admin(/.*)?$"}).SetSubjects([]string{"scope:staff"}).
					SetPolicy("two_factor").Save(ctx)
				_ = errSave
			}
			w := bufio.NewWriter(os.Stdout)
			fmt.Fprintf(w, "Created super administrator: %s (%s)\n", u.Username, u.ID)
			if generated {
				fmt.Fprintf(w, "One-time random password (shown only once): %s\n", pw)
			}
			fmt.Fprintln(w, "After logging in, bind TOTP or a Passkey immediately; otherwise you cannot access /admin.")
			_ = strings.TrimSpace
			return w.Flush()
		},
	}
	c.Flags().StringVar(&username, "username", "admin", "Admin username")
	c.Flags().StringVar(&email, "email", "admin@example.com", "Admin email")
	return c
}
