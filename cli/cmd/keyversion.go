package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/openkcm/krypton/cli/output"
	"github.com/openkcm/krypton/internal/clock"
	"github.com/openkcm/krypton/pkg/api/v1/proto/admin/keyversions"
	"github.com/openkcm/krypton/pkg/model"
)

type keyVersionRow struct {
	KeyID            string
	Version          int32
	Revision         int32
	ParentKeyID      string
	ParentKeyVersion int32
	LifeCycleState   model.KeyLifeCycleState
	ProcessingState  model.KeyVersionProcessingState
	CreatedAt        clock.UnixNano
	UpdatedAt        clock.UnixNano
	Labels           model.Labels
}

func newKeyVersionRow(kv *keyversions.KeyVersion) keyVersionRow {
	return keyVersionRow{
		KeyID:            kv.GetKeyId(),
		Version:          kv.GetVersion(),
		Revision:         kv.GetRevision(),
		ParentKeyID:      kv.GetParentKeyId(),
		ParentKeyVersion: kv.GetParentKeyVersion(),
		LifeCycleState:   model.KeyLifeCycleState(kv.GetLifeCycleState()),
		ProcessingState:  model.KeyVersionProcessingState(kv.GetProcessingState()),
		CreatedAt:        clock.UnixNano(kv.GetCreatedAt()),
		UpdatedAt:        clock.UnixNano(kv.GetUpdatedAt()),
		Labels:           kv.GetLabels(),
	}
}

func getKeyVersionsCmd() *cobra.Command {
	var keyID, name, tenantID string
	var limit int32
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "key-versions",
		Short: "List all versions and revisions of a key by its ID or name",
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

			client := keyversions.NewKeyVersionServiceClient(conn)

			req := &keyversions.ListKeyVersionsRequest{
				TenantId: tenantID,
				Limit:    limit,
			}
			keyRef := keyID
			if name != "" {
				req.Key = &keyversions.ListKeyVersionsRequest_Name{Name: name}
				keyRef = name
			} else {
				req.Key = &keyversions.ListKeyVersionsRequest_KeyId{KeyId: keyID}
			}

			resp, err := client.ListKeyVersions(cmd.Context(), req)
			if err != nil {
				if st, ok := status.FromError(err); ok && st.Code() == codes.NotFound {
					return fmt.Errorf("key for tenant:[%s] and key:[%s] not found", tenantID, keyRef)
				}
				return fmt.Errorf("failed to list key versions: %w", err)
			}

			kvs := resp.GetKeyVersions()
			rows := make([]keyVersionRow, 0, len(kvs))
			for _, kv := range kvs {
				rows = append(rows, newKeyVersionRow(kv))
			}

			builder, err := output.From(rows)
			if err != nil {
				return fmt.Errorf("failed to format output: %w", err)
			}

			return formatOutput(builder, asJSON).To(cmd.OutOrStdout())
		},
	}

	cmd.Flags().StringVar(&keyID, "key-id", "", "id of the key")
	cmd.Flags().StringVar(&name, "name", "", "name of the key")
	cmd.Flags().StringVar(&tenantID, "tenant-id", "", "id of the tenant")
	cmd.Flags().Int32Var(&limit, "limit", 0, "Maximum number of key versions to return (0 for no limit)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output in JSON format")
	cmd.MarkFlagsMutuallyExclusive("key-id", "name")
	cmd.MarkFlagsOneRequired("key-id", "name")

	return cmd
}
