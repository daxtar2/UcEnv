package main

import "github.com/spf13/cobra"

func newRootCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "pce",
		Short: "PentestControlEnv host control plane",
	}
	cmd.AddCommand(newValidateCmd())
	cmd.AddCommand(newApproveCmd())
	return cmd
}
