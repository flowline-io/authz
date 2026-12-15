package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"authz/version"
)

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "显示版本信息",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("authz %s (commit %s, built %s, %s)\n", version.Version, version.GitCommit, version.BuildTime, version.GoVersion())
		},
	}
}
