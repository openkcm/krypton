package integration

import (
	"cmp"
	"encoding/json/v2"
	"slices"
	"testing"
	"time"
	"uuid"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"github.com/openkcm/krypton/pkg/api/v1/proto/admin"
	keyversionpb "github.com/openkcm/krypton/pkg/api/v1/proto/admin/keyversions"
	"github.com/openkcm/krypton/pkg/model"
	"github.com/openkcm/krypton/pkg/store"
	storesql "github.com/openkcm/krypton/pkg/store/sql"
)

type keyVersionRow struct {
	KeyID            string
	Version          int
	Revision         int
	ParentKeyID      string
	ParentKeyVersion int
	LifeCycleState   model.KeyLifeCycleState
	ProcessingState  model.KeyVersionProcessingState
	CreatedAt        string
	UpdatedAt        string
	Labels           model.Labels
}

func TestGetKeyVersions(t *testing.T) {
	// given
	db, _ := createDatabase(t, storesql.Root)
	tenantStore := newTenantStore(t, db, storesql.Root)
	keyStore := newKeyStore(t, db, storesql.Root)
	kvStore := newKeyVersionStore(t, db, storesql.Root)

	serverAddr := startGRPCServer(t, func(srv *grpc.Server) {
		admin.RegisterTenantServiceServer(srv, admin.NewTenantService(tenantStore))
		keyversionpb.RegisterKeyVersionServiceServer(srv, keyversionpb.NewService(keyStore, kvStore))
	})

	homeDir := t.TempDir()
	loginNoAuth(t, homeDir)

	tenant := model.NewTenant("tenant-"+uuid.New().String(), nil)
	_, err := tenantStore.UpsertTenant(t.Context(), store.UpsertTenantQuery{Tenant: tenant})
	require.NoError(t, err)
	seedSelectedTenant(t, homeDir, tenant.ID, tenant.Name)

	parent := createTestKey(t, keyStore, tenant.ID, "parent", nil)
	key := createTestKey(t, keyStore, tenant.ID, "rotated-key", &parent.ID)

	seeded := seedKeyVersions(t, kvStore, key, parent,
		model.KeyVersion{Version: 1, Revision: 2, Labels: model.Labels{"provider": "p-1"}},
		model.KeyVersion{Version: 2, Revision: 1},
		model.KeyVersion{Version: 1, Revision: 1, ProcessingState: model.KeyVersionResealing},
	)
	slices.SortFunc(seeded, func(a, b model.KeyVersion) int {
		return cmp.Or(cmp.Compare(b.Version, a.Version), cmp.Compare(b.Revision, a.Revision))
	})
	versionRows := make([]keyVersionRow, 0, len(seeded))
	for _, kv := range seeded {
		versionRows = append(versionRows, toKeyVersionRow(t, kv))
	}

	t.Run("should list key versions", func(t *testing.T) {
		tests := []struct {
			name string
			args []string
			want []keyVersionRow
		}{
			{
				name: "by key id",
				args: []string{"--tenant-id", tenant.ID, "--key-id", key.ID},
				want: versionRows,
			},
			{
				name: "by name",
				args: []string{"--tenant-id", tenant.ID, "--name", key.Name},
				want: versionRows,
			},
			{
				name: "with limit",
				args: []string{"--tenant-id", tenant.ID, "--name", key.Name, "--limit", "2"},
				want: versionRows[:2],
			},
			{
				name: "for selected tenant",
				args: []string{"--name", key.Name},
				want: versionRows,
			},
			{
				name: "for key without versions",
				args: []string{"--name", parent.Name},
				want: []keyVersionRow{},
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				output, err := runGetKeyVersions(t, homeDir, serverAddr, append(tt.args, "--json")...)
				require.NoError(t, err, "output: %s", output)
				assert.Equal(t, tt.want, decodeKeyVersionRows(t, output))
			})
		}
	})

	t.Run("should print table output", func(t *testing.T) {
		output, err := runGetKeyVersions(t, homeDir, serverAddr, "--name", key.Name)
		require.NoError(t, err, "output: %s", output)
		assert.Contains(t, string(output), "ProcessingState")
		assert.Contains(t, string(output), "provider=p-1")
	})

	t.Run("should fail", func(t *testing.T) {
		tests := []struct {
			name    string
			args    []string
			wantErr string
		}{
			{
				name:    "if key does not exist",
				args:    []string{"--name", "unknown"},
				wantErr: "not found",
			},
			{
				name:    "if neither key id nor name is provided",
				args:    []string{},
				wantErr: "at least one of the flags in the group [key-id name] is required",
			},
			{
				name:    "if both key id and name are provided",
				args:    []string{"--key-id", key.ID, "--name", key.Name},
				wantErr: "if any flags in the group [key-id name] are set none of the others can be",
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				output, err := runGetKeyVersions(t, homeDir, serverAddr, tt.args...)
				require.Error(t, err)
				assert.Contains(t, string(output), tt.wantErr)
			})
		}
	})
}

func runGetKeyVersions(t *testing.T, homeDir, serverAddr string, args ...string) ([]byte, error) {
	t.Helper()
	args = append([]string{"get", "key-versions", "--server", serverAddr}, args...)
	return newCLICommand(t.Context(), homeDir, args...).CombinedOutput()
}

func createTestKey(t *testing.T, s store.Key, tenantID, name string, parentID *string) model.Key {
	t.Helper()
	kind := "K0"
	if parentID != nil {
		kind = "K1"
	}
	key := model.NewKey(tenantID, name, kind, parentID, "root", nil)
	require.NoError(t, s.CreateKey(t.Context(), key))
	return key
}

func seedKeyVersions(t *testing.T, s store.KeyVersion, key, parent model.Key, kvs ...model.KeyVersion) []model.KeyVersion {
	t.Helper()
	seeded := make([]model.KeyVersion, 0, len(kvs))
	for _, kv := range kvs {
		base := model.NewKeyVersion(key.TenantID, key.ID, kv.Version, &parent.ID, new(1))
		base.Revision = cmp.Or(kv.Revision, base.Revision)
		base.LifeCycleState = cmp.Or(kv.LifeCycleState, base.LifeCycleState)
		base.ProcessingState = cmp.Or(kv.ProcessingState, base.ProcessingState)
		base.Labels = kv.Labels

		res, err := s.CreateKeyVersion(t.Context(), store.CreateKeyVersionQuery{KeyVersion: base})
		require.NoError(t, err)
		seeded = append(seeded, res.KeyVersion)
	}
	return seeded
}

func toKeyVersionRow(t *testing.T, kv model.KeyVersion) keyVersionRow {
	t.Helper()
	require.NotNil(t, kv.ParentKeyID)
	require.NotNil(t, kv.ParentKeyVersion)

	labels := kv.Labels
	if labels == nil {
		labels = model.Labels{}
	}
	return keyVersionRow{
		KeyID:            kv.KeyID,
		Version:          kv.Version,
		Revision:         kv.Revision,
		ParentKeyID:      *kv.ParentKeyID,
		ParentKeyVersion: *kv.ParentKeyVersion,
		LifeCycleState:   kv.LifeCycleState,
		ProcessingState:  kv.ProcessingState,
		CreatedAt:        kv.CreatedAt.Time().Format(time.RFC3339),
		UpdatedAt:        kv.UpdatedAt.Time().Format(time.RFC3339),
		Labels:           labels,
	}
}

func decodeKeyVersionRows(t *testing.T, output []byte) []keyVersionRow {
	t.Helper()
	var rows []keyVersionRow
	if err := json.Unmarshal(output, &rows); err != nil {
		assert.FailNowf(t, "failed to decode response", "output: %s, error: %v", string(output), err)
	}
	return rows
}
