package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/pentest-control-env/pce/internal/config"
)

func newValidateCmd() *cobra.Command {
	var file string
	cmd := &cobra.Command{
		Use:     "validate",
		Short:   "Validate an engagement.yaml file",
		Example: "  pce validate -f engagement.yaml",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			eng, err := config.Load(file)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "valid engagement %q (profile %s, %d effective rules)\n",
				eng.Metadata.Name, eng.Spec.Profile, len(eng.Spec.Policy.EffectiveRules))
			return err
		},
	}
	cmd.Flags().StringVarP(&file, "file", "f", "", "path to engagement.yaml")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}
