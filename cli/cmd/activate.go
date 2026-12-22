package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/openkcm/krypton/cli/output"
	"github.com/openkcm/krypton/pkg/api/v1/proto/admin/keys"
)

func activateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "activate",
		Short: "Activate a key",
	}
	cmd.AddCommand(activateKeyCmd())
	return cmd
}

func activateKeyCmd() *cobra.Command {
	var tenantID, keyID, keyName string
	var asJSON, isCascading bool

	cmd := &cobra.Command{
		Use:   keyCmd,
		Short: "Activate an existing key by tenant and key ID",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if tenantID == "" {
				tID, err := selectedTenantID()
				if err != nil {
					return fmt.Errorf("failed to get selected tenant: %w", err)
				}
				tenantID = tID
			}

			conn, err := newConnection(cmd.Context(), serverAddr)
			if err != nil {
				return fmt.Errorf("failed to connect: %w", err)
			}
			defer conn.Close()

			client := keys.NewKeyServiceClient(conn)

			req := &keys.ActivateKeyRequest{
				TenantId:  tenantID,
				Cascading: isCascading,
			}
			if keyID != "" {
				req.Key = &keys.ActivateKeyRequest_Id{Id: keyID}
			} else {
				req.Key = &keys.ActivateKeyRequest_Name{Name: keyName}
			}

			resp, err := client.ActivateKey(cmd.Context(), req)
			if err != nil {
				return fmt.Errorf("failed to activate key: %w", err)
			}

			builder, err := output.From(jobGroup{ID: resp.GetJobGroupId()})
			if err != nil {
				return fmt.Errorf("failed to format output: %w", err)
			}

			return formatOutput(builder, asJSON).To(cmd.OutOrStdout())
		},
	}

	cmd.Flags().StringVar(&keyID, "key-id", "", "id of the key")
	cmd.Flags().StringVar(&keyName, "name", "", "name of the key")
	cmd.Flags().StringVar(&tenantID, "tenant-id", "", "id of the tenant")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output in JSON format")
	cmd.Flags().BoolVar(&isCascading, "cascading", false, "cascade activation to all child keys (default: false)")
	cmd.MarkFlagsMutuallyExclusive("key-id", "name")
	cmd.MarkFlagsOneRequired("key-id", "name")

	return cmd
}
