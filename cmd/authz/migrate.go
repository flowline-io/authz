package main

import (
	"context"

	"github.com/spf13/cobra"
)

func migrateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "migrate",
		Short: "执行 Ent Schema 迁移与索引检查",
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
			cmd.Println("迁移完成")
			return nil
		},
	}
}
