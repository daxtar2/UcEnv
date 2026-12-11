package main

import "github.com/spf13/cobra"

func newRootCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "pce",
		Short: "PentestControlEnv host control plane",
	}
	cmd.AddCommand(newValidateCmd())
	cmd.AddCommand(newApproveCmd())
	cmd.AddCommand(newVerifyLogCmd())
	cmd.AddCommand(newExportCmd())
	cmd.AddCommand(newReplayCmd())
	return cmd
}
