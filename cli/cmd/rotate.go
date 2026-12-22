package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/openkcm/krypton/cli/output"
	"github.com/openkcm/krypton/pkg/api/v1/proto/admin/keys"
)

func rotateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rotate",
		Short: "Rotate a key",
	}
	cmd.AddCommand(rotateKeyCmd())
	return cmd
}

func rotateKeyCmd() *cobra.Command {
	var tenantID, keyID, keyName string
	var asJSON, isCascading bool

	cmd := &cobra.Command{
		Use:   keyCmd,
		Short: "Rotate a non-root key (root keys: use 'kr yok rotate-key')",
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

			req := &keys.RotateKeyRequest{
				TenantId:  tenantID,
				Cascading: isCascading,
			}
			if keyID != "" {
				req.Key = &keys.RotateKeyRequest_Id{Id: keyID}
			} else {
				req.Key = &keys.RotateKeyRequest_Name{Name: keyName}
			}

			resp, err := client.RotateKey(cmd.Context(), req)
			if err != nil {
				// The server reports NotFound both for unknown keys and for keys not eligible for rotation.
				if status.Code(err) == codes.NotFound {
					return fmt.Errorf("failed to rotate key: key not found or not eligible for rotation (already rotating or not active?): %w", err)
				}
				return fmt.Errorf("failed to rotate key: %w", err)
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
	cmd.Flags().BoolVar(&isCascading, "cascading", false, "cascade rotation to all child keys (default: false)")
	cmd.MarkFlagsMutuallyExclusive("key-id", "name")
	cmd.MarkFlagsOneRequired("key-id", "name")

	return cmd
}
