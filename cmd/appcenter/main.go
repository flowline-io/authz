package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"appcenter/pkg/config"
)

func main() {
	root := &cobra.Command{Use: "appcenter", Short: "AppCenter 统一集成代理与身份认证平台"}
	config.Flags(root.PersistentFlags())
	root.AddCommand(serveCmd(), migrateCmd(), bootstrapCmd(), keyrotateCmd(), versionCmd())
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func loadCfg(cmd *cobra.Command) (*config.Config, error) {
	return config.Load(cmd.Flags())
}

var _ = pflag.ErrHelp
