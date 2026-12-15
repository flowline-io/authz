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
		Short: "冷启动初始化首位 super_admins 用户（密码来自 AUTHZ_BOOTSTRAP_ADMIN_PASS 或一次性随机生成）",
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
			if err := d.store.Ent.Group.Create().SetSlug("super_admins").SetDisplayName("超级管理员").OnConflictColumns(group.FieldSlug).DoNothing().Exec(ctx); err != nil {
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
				return fmt.Errorf("用户 %s 已存在", username)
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
				return fmt.Errorf("管理员密码至少 12 位")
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
				_, errSave := d.store.Ent.AccessRule.Create().SetPriority(1).SetDescription("管理台强制 2FA").
					SetResources([]string{"^/admin(/.*)?$"}).SetSubjects([]string{"scope:staff"}).
					SetPolicy("two_factor").Save(ctx)
				_ = errSave
			}
			w := bufio.NewWriter(os.Stdout)
			fmt.Fprintf(w, "已创建超级管理员: %s (%s)\n", u.Username, u.ID)
			if generated {
				fmt.Fprintf(w, "一次性随机密码（仅显示一次）: %s\n", pw)
			}
			fmt.Fprintln(w, "请登录后立即绑定 TOTP 或 Passkey，否则无法进入 /admin。")
			_ = strings.TrimSpace
			return w.Flush()
		},
	}
	c.Flags().StringVar(&username, "username", "admin", "管理员用户名")
	c.Flags().StringVar(&email, "email", "admin@example.com", "管理员邮箱")
	return c
}
