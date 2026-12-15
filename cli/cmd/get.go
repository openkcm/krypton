package cmd

import (
	"github.com/spf13/cobra"
)

func getCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "get",
		Short: "Get a resource",
	}

	cmd.AddCommand(getTenantCmd())
	cmd.AddCommand(getTenantsCmd())
	cmd.AddCommand(getKeyCmd())
	cmd.AddCommand(getKeyParentsCmd())
	cmd.AddCommand(getKeyDescendantsCmd())
	cmd.AddCommand(getKeysCmd())
	cmd.AddCommand(getKeyVersionsCmd())

	return cmd
}
