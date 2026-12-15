package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"authz/pkg/config"
)

func main() {
	root := &cobra.Command{Use: "authz", Short: "authz unified integration proxy and identity authentication platform"}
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
