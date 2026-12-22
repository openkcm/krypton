package keys_test

import (
	"errors"
	"testing"
	"uuid"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/openkcm/krypton/internal/config"
	"github.com/openkcm/krypton/internal/orchestrator"
	"github.com/openkcm/krypton/pkg/api/v1/proto"
	keypb "github.com/openkcm/krypton/pkg/api/v1/proto/admin/keys"
	"github.com/openkcm/krypton/pkg/model"
	"github.com/openkcm/krypton/pkg/store"
	storesql "github.com/openkcm/krypton/pkg/store/sql"
)

func TestRotateKey(t *testing.T) {
	// given
	ctx := t.Context()
	db := createDatabase(t)
	require.NoError(t, storesql.Migrate(ctx, db, storesql.Root))
	keyStore := storesql.NewKeyStore(db)
	kvStore := storesql.NewKeyVersionStore(db)
	tenantStore := storesql.NewTenantStore(db)
	cfg := config.RootConfig{Hierarchy: defaultTestHierarchy()}
	svc := keypb.NewKeyService(
		cfg,
		storesql.NewTransactor(db),
		keyStore,
		&noopJobGroupPreparer{},
		nil,
	)

	// newActiveRoot creates an active and completed K0 key.
	newActiveRoot := func(t *testing.T, tenantID string) model.Key {
		t.Helper()
		return newTestKey(t, keyStore, tenantID, "K0", nil, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
	}

	t.Run("should return error if input is not valid", func(t *testing.T) {
		// given
		svc := keypb.NewKeyService(cfg, nil, nil, nil, nil)

		tts := []struct {
			name  string
			input *keypb.RotateKeyRequest
		}{
			{
				name:  "invalid uuid tenant id",
				input: &keypb.RotateKeyRequest{TenantId: "invalid", Key: &keypb.RotateKeyRequest_Id{Id: uuid.New().String()}},
			},
			{
				name:  "empty tenant id",
				input: &keypb.RotateKeyRequest{TenantId: "", Key: &keypb.RotateKeyRequest_Id{Id: uuid.New().String()}},
			},
			{
				name:  "invalid uuid key id",
				input: &keypb.RotateKeyRequest{TenantId: uuid.New().String(), Key: &keypb.RotateKeyRequest_Id{Id: "invalid"}},
			},
			{
				name:  "empty key id",
				input: &keypb.RotateKeyRequest{TenantId: uuid.New().String(), Key: &keypb.RotateKeyRequest_Id{Id: ""}},
			},
			{
				name:  "both tenant id and key id are invalid",
				input: &keypb.RotateKeyRequest{TenantId: "not-a-uuid", Key: &keypb.RotateKeyRequest_Id{Id: "also-not-a-uuid"}},
			},
			{
				name:  "invalid tenant id with valid name",
				input: &keypb.RotateKeyRequest{TenantId: "invalid", Key: &keypb.RotateKeyRequest_Name{Name: "my-key"}},
			},
			{
				name:  "missing key identifier",
				input: &keypb.RotateKeyRequest{TenantId: uuid.New().String()},
			},
		}
		for _, tt := range tts {
			t.Run(tt.name, func(t *testing.T) {
				// when
				res, err := svc.RotateKey(ctx, tt.input)

				// then
				require.Error(t, err)
				assert.Nil(t, res)
				assert.Equal(t, codes.InvalidArgument, status.Code(err))
				assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
			})
		}
	})

	t.Run("should return error if tenant is not found", func(t *testing.T) {
		// when
		res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{
			TenantId: uuid.New().String(),
			Key:      &keypb.RotateKeyRequest_Id{Id: uuid.New().String()},
		})

		// then
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Equal(t, codes.FailedPrecondition, status.Code(err))
		assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
	})

	t.Run("should return error if key ID is not found", func(t *testing.T) {
		for _, cascading := range []bool{false, true} {
			// given
			tenant := createTenant(t, tenantStore)

			// when
			res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{
				TenantId:  tenant.ID,
				Key:       &keypb.RotateKeyRequest_Id{Id: uuid.New().String()},
				Cascading: cascading,
			})

			// then
			require.Error(t, err)
			assert.Nil(t, res)
			assert.Equal(t, codes.NotFound, status.Code(err), err)
			assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
		}
	})

	t.Run("should reject root keys", func(t *testing.T) {
		for _, cascading := range []bool{false, true} {
			// given
			spy := &spyJobGroupPreparer{}
			svc := keypb.NewKeyService(cfg, storesql.NewTransactor(db), keyStore, spy, nil)
			tenant := createTenant(t, tenantStore)
			for _, processing := range []model.KeyProcessingStatus{model.KeyProcessingCompleted, model.KeyProcessingFailed} {
				root := newTestKey(t, keyStore, tenant.ID, "K0", nil, model.KeyLifeCycleActive, processing)
				newTestKeyWithMaterial(t, keyStore, kvStore, tenant.ID, "K1", &root.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

				// when
				res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{
					TenantId:  tenant.ID,
					Key:       &keypb.RotateKeyRequest_Id{Id: root.ID},
					Cascading: cascading,
				})

				// then
				require.Error(t, err)
				assert.Nil(t, res)
				assert.Equal(t, codes.InvalidArgument, status.Code(err))
				assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
				assertKeyUnchanged(t, keyStore, root)
			}
			assert.Empty(t, spy.groups)
		}
	})

	t.Run("should return error if key kind is not in the hierarchy", func(t *testing.T) {
		// given
		tenant := createTenant(t, tenantStore)
		root := newActiveRoot(t, tenant.ID)
		key := newTestKey(t, keyStore, tenant.ID, "unknown", &root.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

		// when
		res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{TenantId: tenant.ID, Key: &keypb.RotateKeyRequest_Id{Id: key.ID}})

		// then
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Equal(t, codes.InvalidArgument, status.Code(err))
		assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
	})

	t.Run("should reject keys without material", func(t *testing.T) {
		tts := []struct {
			name     string
			versions []model.KeyVersionProcessingState
		}{
			{name: "no version"},
			{name: "only an activating version", versions: []model.KeyVersionProcessingState{model.KeyVersionActivating}},
		}
		for _, tt := range tts {
			t.Run(tt.name, func(t *testing.T) {
				for _, processing := range []model.KeyProcessingStatus{model.KeyProcessingCompleted, model.KeyProcessingFailed} {
					// given
					spy := &spyJobGroupPreparer{}
					svc := keypb.NewKeyService(cfg, storesql.NewTransactor(db), keyStore, spy, nil)
					tenant := createTenant(t, tenantStore)
					root := newActiveRoot(t, tenant.ID)
					key := newTestKey(t, keyStore, tenant.ID, "K1", &root.ID, model.KeyLifeCycleActive, processing)
					for i, state := range tt.versions {
						kv := model.NewKeyVersion(tenant.ID, key.ID, i+1, &root.ID, nil)
						kv.ProcessingState = state
						_, err := kvStore.CreateKeyVersion(ctx, store.CreateKeyVersionQuery{KeyVersion: kv})
						require.NoError(t, err)
					}

					// when
					res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{TenantId: tenant.ID, Key: &keypb.RotateKeyRequest_Id{Id: key.ID}})

					// then
					require.Error(t, err)
					assert.Nil(t, res)
					assert.Equal(t, codes.FailedPrecondition, status.Code(err))
					assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
					assertKeyUnchanged(t, keyStore, key)
					assert.Empty(t, spy.groups)
				}
			})
		}
	})

	t.Run("should return error if key is not eligible for rotation", func(t *testing.T) {
		tts := []struct {
			name       string
			state      model.KeyLifeCycleState
			processing model.KeyProcessingStatus
		}{
			{name: "pre-activation", state: model.KeyLifeCyclePreActivation, processing: model.KeyProcessingCompleted},
			{name: "active and pending", state: model.KeyLifeCycleActive, processing: model.KeyProcessingPending},
			{name: "active and in-progress", state: model.KeyLifeCycleActive, processing: model.KeyProcessingInProgress},
			{name: "active and rotating", state: model.KeyLifeCycleActive, processing: model.KeyProcessingRotating},
			{name: "suspended", state: model.KeyLifeCycleSuspended, processing: model.KeyProcessingCompleted},
			{name: "deactivated", state: model.KeyLifeCycleDeactivated, processing: model.KeyProcessingCompleted},
			{name: "compromised", state: model.KeyLifeCycleCompromised, processing: model.KeyProcessingCompleted},
			{name: "destroyed", state: model.KeyLifeCycleDestroyed, processing: model.KeyProcessingCompleted},
		}
		for _, tt := range tts {
			t.Run(tt.name, func(t *testing.T) {
				for _, cascading := range []bool{false, true} {
					// given
					tenant := createTenant(t, tenantStore)
					root := newActiveRoot(t, tenant.ID)
					key := newTestKeyWithMaterial(t, keyStore, kvStore, tenant.ID, "K1", &root.ID, tt.state, tt.processing)

					// when
					res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{
						TenantId:  tenant.ID,
						Key:       &keypb.RotateKeyRequest_Id{Id: key.ID},
						Cascading: cascading,
					})

					// then
					require.Error(t, err)
					assert.Nil(t, res)
					assert.Equal(t, codes.NotFound, status.Code(err))
					assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
					assertKeyUnchanged(t, keyStore, key)
				}
			})
		}
	})

	t.Run("should return error if an ancestor is not active and completed", func(t *testing.T) {
		tts := []struct {
			name             string
			parentState      model.KeyLifeCycleState
			parentProcessing model.KeyProcessingStatus
		}{
			{name: "pre-activation", parentState: model.KeyLifeCyclePreActivation, parentProcessing: model.KeyProcessingCompleted},
			{name: "active and pending", parentState: model.KeyLifeCycleActive, parentProcessing: model.KeyProcessingPending},
			{name: "active and rotating", parentState: model.KeyLifeCycleActive, parentProcessing: model.KeyProcessingRotating},
			{name: "active and failed", parentState: model.KeyLifeCycleActive, parentProcessing: model.KeyProcessingFailed},
			{name: "suspended", parentState: model.KeyLifeCycleSuspended, parentProcessing: model.KeyProcessingCompleted},
			{name: "compromised", parentState: model.KeyLifeCycleCompromised, parentProcessing: model.KeyProcessingCompleted},
		}
		for _, tt := range tts {
			t.Run("direct parent "+tt.name, func(t *testing.T) {
				// given
				tenant := createTenant(t, tenantStore)
				root := newActiveRoot(t, tenant.ID)
				parent := newTestKeyWithMaterial(t, keyStore, kvStore, tenant.ID, "K1", &root.ID, tt.parentState, tt.parentProcessing)
				key := newTestKeyWithMaterial(t, keyStore, kvStore, tenant.ID, "K2", &parent.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

				// when
				res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{TenantId: tenant.ID, Key: &keypb.RotateKeyRequest_Id{Id: key.ID}})

				// then
				require.Error(t, err)
				assert.Nil(t, res)
				assert.Equal(t, codes.FailedPrecondition, status.Code(err))
				assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
				assertKeyUnchanged(t, keyStore, key)
			})

			t.Run("grandparent "+tt.name, func(t *testing.T) {
				// given
				tenant := createTenant(t, tenantStore)
				grandparent := newTestKey(t, keyStore, tenant.ID, "K0", nil, tt.parentState, tt.parentProcessing)
				parent := newTestKeyWithMaterial(t, keyStore, kvStore, tenant.ID, "K1", &grandparent.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
				key := newTestKeyWithMaterial(t, keyStore, kvStore, tenant.ID, "K2", &parent.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

				// when
				res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{TenantId: tenant.ID, Key: &keypb.RotateKeyRequest_Id{Id: key.ID}})

				// then
				require.Error(t, err)
				assert.Nil(t, res)
				assert.Equal(t, codes.FailedPrecondition, status.Code(err))
				assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
				assertKeyUnchanged(t, keyStore, key)
			})
		}
	})

	t.Run("should return error if key name is not found", func(t *testing.T) {
		// given
		tenant := createTenant(t, tenantStore)

		// when
		res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{
			TenantId: tenant.ID,
			Key:      &keypb.RotateKeyRequest_Name{Name: "non-existent-key-name"},
		})

		// then
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Equal(t, codes.NotFound, status.Code(err))
		assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
	})

	t.Run("should rotate key and create job group", func(t *testing.T) {
		for _, processing := range []model.KeyProcessingStatus{model.KeyProcessingCompleted, model.KeyProcessingFailed} {
			t.Run("from active and "+string(processing), func(t *testing.T) {
				// given
				spy := &spyJobGroupPreparer{}
				svc := keypb.NewKeyService(cfg, storesql.NewTransactor(db), keyStore, spy, nil)
				tenant := createTenant(t, tenantStore)
				root := newActiveRoot(t, tenant.ID)
				key := newTestKeyWithMaterial(t, keyStore, kvStore, tenant.ID, "K1", &root.ID, model.KeyLifeCycleActive, processing)
				child := newTestKeyWithMaterial(t, keyStore, kvStore, tenant.ID, "K2", &key.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

				// when
				res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{TenantId: tenant.ID, Key: &keypb.RotateKeyRequest_Id{Id: key.ID}})

				// then
				require.NoError(t, err)
				require.NotNil(t, res)
				assert.NotEmpty(t, res.GetJobGroupId())
				assertKeyStatus(t, keyStore, key, model.KeyLifeCycleActive, model.KeyProcessingRotating)
				assertKeyUnchanged(t, keyStore, child)

				require.Len(t, spy.groups, 1)
				assert.Equal(t, orchestrator.RotateKey, spy.groups[0].Type)
				require.Len(t, spy.groups[0].Jobs, 1)
				assert.Equal(t, orchestrator.RotateKey, spy.groups[0].Jobs[0].Type)
				assertJobDataContainsKeys(t, spy.groups[0].Jobs[0].Data, key.ID)
				assertJobDataTenantID(t, spy.groups[0].Jobs[0].Data, tenant.ID)
				assert.Equal(t, jobGroupLabels(tenant.ID, key.ID, false), spy.groups[0].Labels)
			})
		}
	})

	t.Run("should rotate eligible descendants top-down with cascading", func(t *testing.T) {
		// given
		//
		//   K0 (active + completed)
		//     └── K1 (active + completed)        ← rotated, layer 1
		//           ├── K2 (active + completed)  ← rotated, layer 2
		//           ├── K2 (active + failed)     ← rotated, layer 2
		//           ├── K2 (failed, no material) ← claimed, the handler fails it
		//           ├── K2 (active + pending)    ← excluded
		//           └── K2 (suspended)           ← excluded
		//                 └── K3 (active)        ← excluded with its parent
		spy := &spyJobGroupPreparer{}
		svc := keypb.NewKeyService(cfg, storesql.NewTransactor(db), keyStore, spy, nil)
		tenant := createTenant(t, tenantStore)
		root := newActiveRoot(t, tenant.ID)
		key := newTestKeyWithMaterial(t, keyStore, kvStore, tenant.ID, "K1", &root.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		completed := newTestKeyWithMaterial(t, keyStore, kvStore, tenant.ID, "K2", &key.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		failed := newTestKeyWithMaterial(t, keyStore, kvStore, tenant.ID, "K2", &key.ID, model.KeyLifeCycleActive, model.KeyProcessingFailed)
		// Only the target key is checked for material here; descendants are guarded by the rotate handler.
		noMaterial := newTestKey(t, keyStore, tenant.ID, "K2", &key.ID, model.KeyLifeCycleActive, model.KeyProcessingFailed)
		pending := newTestKeyWithMaterial(t, keyStore, kvStore, tenant.ID, "K2", &key.ID, model.KeyLifeCycleActive, model.KeyProcessingPending)
		suspended := newTestKeyWithMaterial(t, keyStore, kvStore, tenant.ID, "K2", &key.ID, model.KeyLifeCycleSuspended, model.KeyProcessingCompleted)
		excluded := newTestKeyWithMaterial(t, keyStore, kvStore, tenant.ID, "K3", &suspended.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

		// when
		res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{
			TenantId:  tenant.ID,
			Key:       &keypb.RotateKeyRequest_Id{Id: key.ID},
			Cascading: true,
		})

		// then
		require.NoError(t, err)
		require.NotNil(t, res)
		assertKeyUnchanged(t, keyStore, root)
		for _, k := range []model.Key{key, completed, failed, noMaterial} {
			assertKeyStatus(t, keyStore, k, model.KeyLifeCycleActive, model.KeyProcessingRotating)
		}
		for _, k := range []model.Key{pending, suspended, excluded} {
			assertKeyUnchanged(t, keyStore, k)
		}

		require.Len(t, spy.groups, 1)
		group := spy.groups[0]
		assert.Equal(t, orchestrator.RotateKey, group.Type)
		assert.Equal(t, jobGroupLabels(tenant.ID, key.ID, true), group.Labels)
		require.Len(t, group.Jobs, 2)
		assertJobDataContainsKeys(t, group.Jobs[0].Data, key.ID)
		assertJobDataContainsKeys(t, group.Jobs[1].Data, completed.ID, failed.ID, noMaterial.ID)
		for _, job := range group.Jobs {
			assert.Equal(t, orchestrator.RotateKey, job.Type)
			assertJobDataTenantID(t, job.Data, tenant.ID)
		}
	})

	t.Run("should not schedule a second rotation while rotating", func(t *testing.T) {
		// given
		tenant := createTenant(t, tenantStore)
		root := newActiveRoot(t, tenant.ID)
		key := newTestKeyWithMaterial(t, keyStore, kvStore, tenant.ID, "K1", &root.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		req := &keypb.RotateKeyRequest{TenantId: tenant.ID, Key: &keypb.RotateKeyRequest_Id{Id: key.ID}}
		_, err := svc.RotateKey(ctx, req)
		require.NoError(t, err)

		// when
		res, err := svc.RotateKey(ctx, req)

		// then
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Equal(t, codes.NotFound, status.Code(err))
		assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
		assertKeyStatus(t, keyStore, key, model.KeyLifeCycleActive, model.KeyProcessingRotating)
	})

	t.Run("should return error if UpdateKeyStates fails", func(t *testing.T) {
		// given
		transactor := &failingKeyTx{
			Transactor: storesql.NewTransactor(db),
			err:        errors.New("injected update-key-states failure"),
		}
		svc := keypb.NewKeyService(cfg, transactor, keyStore, &noopJobGroupPreparer{}, nil)
		tenant := createTenant(t, tenantStore)
		root := newActiveRoot(t, tenant.ID)
		key := newTestKeyWithMaterial(t, keyStore, kvStore, tenant.ID, "K1", &root.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

		// when
		res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{TenantId: tenant.ID, Key: &keypb.RotateKeyRequest_Id{Id: key.ID}})

		// then
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Equal(t, codes.Internal, status.Code(err))
		assertErrorDetails(t, proto.Code_ERROR_CODE_RETRY, err)
		assertKeyUnchanged(t, keyStore, key)
	})

	t.Run("should return error if PrepareJobGroup fails", func(t *testing.T) {
		// given
		svc := keypb.NewKeyService(
			cfg,
			storesql.NewTransactor(db),
			keyStore,
			&spyJobGroupPreparer{err: errors.New("injected preparer failure")},
			nil,
		)
		tenant := createTenant(t, tenantStore)
		root := newActiveRoot(t, tenant.ID)
		key := newTestKeyWithMaterial(t, keyStore, kvStore, tenant.ID, "K1", &root.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

		// when
		res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{TenantId: tenant.ID, Key: &keypb.RotateKeyRequest_Id{Id: key.ID}})

		// then
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Equal(t, codes.Internal, status.Code(err))
		assertErrorDetails(t, proto.Code_ERROR_CODE_RETRY, err)
		assertKeyUnchanged(t, keyStore, key)
	})
}

func assertKeyStatus(t *testing.T, ks store.Key, key model.Key, state model.KeyLifeCycleState, processing model.KeyProcessingStatus) {
	t.Helper()
	got, err := ks.GetKeyByID(t.Context(), key.ID, key.TenantID)
	require.NoError(t, err)
	assert.Equal(t, state, got.LifeCycleState)
	assert.Equal(t, processing, got.KeyProcessingState.Status)
}

func assertKeyUnchanged(t *testing.T, ks store.Key, key model.Key) {
	t.Helper()
	assertKeyStatus(t, ks, key, key.LifeCycleState, key.KeyProcessingState.Status)
}

// newTestKeyWithMaterial creates a key with a usable first version, so it has
// material to rotate.
func newTestKeyWithMaterial(t *testing.T, ks store.Key, kvs store.KeyVersion, tenantID, kind string, parentID *string, state model.KeyLifeCycleState, processing model.KeyProcessingStatus) model.Key {
	t.Helper()
	key := newTestKey(t, ks, tenantID, kind, parentID, state, processing)
	_, err := kvs.CreateKeyVersion(t.Context(), store.CreateKeyVersionQuery{
		KeyVersion: model.NewKeyVersion(tenantID, key.ID, 1, parentID, nil),
	})
	require.NoError(t, err)
	return key
}
