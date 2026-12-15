package keyversions_test

import (
	"cmp"
	"slices"
	"testing"
	"uuid"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"github.com/openkcm/krypton/pkg/api/v1/proto"
	"github.com/openkcm/krypton/pkg/api/v1/proto/admin/keyversions"
	"github.com/openkcm/krypton/pkg/model"
)

func TestListKeyVersions(t *testing.T) {
	// given
	setup := setupServerAndClient(t)
	tenant := createTenant(t, setup.tenantStore)
	parent := createKey(t, setup.keyStore, tenant.ID, nil)
	key := createKey(t, setup.keyStore, tenant.ID, &parent.ID)
	keyWithoutVersions := createKey(t, setup.keyStore, tenant.ID, &parent.ID)

	parentVersions := seedKeyVersions(t, setup.kvStore, parent, nil,
		model.KeyVersion{Version: 1},
	)
	versionRows := seedKeyVersions(t, setup.kvStore, key, &parent,
		model.KeyVersion{Version: 1, Revision: 2, Labels: model.Labels{"provider": "p-1"}},
		model.KeyVersion{Version: 2, Revision: 1},
		model.KeyVersion{Version: 1, Revision: 1, ProcessingState: model.KeyVersionResealing},
	)
	slices.SortFunc(versionRows, func(a, b model.KeyVersion) int {
		return cmp.Or(cmp.Compare(b.Version, a.Version), cmp.Compare(b.Revision, a.Revision))
	})

	byID := func(id string) *keyversions.ListKeyVersionsRequest_KeyId {
		return &keyversions.ListKeyVersionsRequest_KeyId{KeyId: id}
	}
	byName := func(name string) *keyversions.ListKeyVersionsRequest_Name {
		return &keyversions.ListKeyVersionsRequest_Name{Name: name}
	}

	t.Run("should list key versions", func(t *testing.T) {
		tests := []struct {
			name string
			req  *keyversions.ListKeyVersionsRequest
			want []model.KeyVersion
		}{
			{
				name: "by key id",
				req:  &keyversions.ListKeyVersionsRequest{TenantId: tenant.ID, Key: byID(key.ID)},
				want: versionRows,
			},
			{
				name: "by name",
				req:  &keyversions.ListKeyVersionsRequest{TenantId: tenant.ID, Key: byName(key.Name)},
				want: versionRows,
			},
			{
				name: "with limit",
				req:  &keyversions.ListKeyVersionsRequest{TenantId: tenant.ID, Key: byID(key.ID), Limit: 2},
				want: versionRows[:2],
			},
			{
				name: "of root key without parent",
				req:  &keyversions.ListKeyVersionsRequest{TenantId: tenant.ID, Key: byID(parent.ID)},
				want: parentVersions,
			},
			{
				name: "of key without versions",
				req:  &keyversions.ListKeyVersionsRequest{TenantId: tenant.ID, Key: byID(keyWithoutVersions.ID)},
				want: nil,
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				resp, err := setup.cli.ListKeyVersions(t.Context(), tt.req)
				require.NoError(t, err)
				assertKeyVersions(t, tt.want, resp.GetKeyVersions())
			})
		}
	})

	t.Run("should fail", func(t *testing.T) {
		tests := []struct {
			name     string
			req      *keyversions.ListKeyVersionsRequest
			wantCode codes.Code
		}{
			{
				name:     "if key id is unknown",
				req:      &keyversions.ListKeyVersionsRequest{TenantId: tenant.ID, Key: byID(uuid.New().String())},
				wantCode: codes.NotFound,
			},
			{
				name:     "if name is unknown",
				req:      &keyversions.ListKeyVersionsRequest{TenantId: tenant.ID, Key: byName("unknown")},
				wantCode: codes.NotFound,
			},
			{
				name:     "if key belongs to another tenant",
				req:      &keyversions.ListKeyVersionsRequest{TenantId: uuid.New().String(), Key: byID(key.ID)},
				wantCode: codes.NotFound,
			},
			{
				name:     "if tenant id is missing",
				req:      &keyversions.ListKeyVersionsRequest{Key: byID(key.ID)},
				wantCode: codes.InvalidArgument,
			},
			{
				name:     "if key id and name are missing",
				req:      &keyversions.ListKeyVersionsRequest{TenantId: tenant.ID},
				wantCode: codes.InvalidArgument,
			},
			{
				name:     "if name is empty",
				req:      &keyversions.ListKeyVersionsRequest{TenantId: tenant.ID, Key: byName("")},
				wantCode: codes.InvalidArgument,
			},
			{
				name:     "if limit is negative",
				req:      &keyversions.ListKeyVersionsRequest{TenantId: tenant.ID, Key: byID(key.ID), Limit: -1},
				wantCode: codes.InvalidArgument,
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				_, err := setup.cli.ListKeyVersions(t.Context(), tt.req)
				assertStatus(t, err, tt.wantCode, proto.Code_ERROR_CODE_ABORT)
			})
		}
	})
}

func TestListKeyVersionsInternalError(t *testing.T) {
	// given
	setup := setupServerAndClient(t)
	tenant := createTenant(t, setup.tenantStore)
	key := createKey(t, setup.keyStore, tenant.ID, nil)

	_, err := setup.db.ExecContext(t.Context(), "ALTER TABLE key_versions RENAME TO key_versions_hidden")
	require.NoError(t, err)

	// when
	_, err = setup.cli.ListKeyVersions(t.Context(), &keyversions.ListKeyVersionsRequest{
		TenantId: tenant.ID,
		Key:      &keyversions.ListKeyVersionsRequest_KeyId{KeyId: key.ID},
	})

	// then
	assertStatus(t, err, codes.Internal, proto.Code_ERROR_CODE_RETRY)
}
