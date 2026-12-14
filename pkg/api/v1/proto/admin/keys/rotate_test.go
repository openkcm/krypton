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
				input: &keypb.RotateKeyRequest{TenantId: "invalid", Id: uuid.New().String()},
			},
			{
				name:  "empty tenant id",
				input: &keypb.RotateKeyRequest{TenantId: "", Id: uuid.New().String()},
			},
			{
				name:  "invalid uuid key id",
				input: &keypb.RotateKeyRequest{TenantId: uuid.New().String(), Id: "invalid"},
			},
			{
				name:  "empty key id",
				input: &keypb.RotateKeyRequest{TenantId: uuid.New().String(), Id: ""},
			},
			{
				name:  "both tenant id and key id are invalid",
				input: &keypb.RotateKeyRequest{TenantId: "not-a-uuid", Id: "also-not-a-uuid"},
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
			Id:       uuid.New().String(),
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
				Id:        uuid.New().String(),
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
				newTestKey(t, keyStore, tenant.ID, "K1", &root.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

				// when
				res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{
					TenantId:  tenant.ID,
					Id:        root.ID,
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
		res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{TenantId: tenant.ID, Id: key.ID})

		// then
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Equal(t, codes.InvalidArgument, status.Code(err))
		assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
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
					key := newTestKey(t, keyStore, tenant.ID, "K1", &root.ID, tt.state, tt.processing)

					// when
					res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{
						TenantId:  tenant.ID,
						Id:        key.ID,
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
				parent := newTestKey(t, keyStore, tenant.ID, "K1", &root.ID, tt.parentState, tt.parentProcessing)
				key := newTestKey(t, keyStore, tenant.ID, "K2", &parent.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

				// when
				res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{TenantId: tenant.ID, Id: key.ID})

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
				parent := newTestKey(t, keyStore, tenant.ID, "K1", &grandparent.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
				key := newTestKey(t, keyStore, tenant.ID, "K2", &parent.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

				// when
				res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{TenantId: tenant.ID, Id: key.ID})

				// then
				require.Error(t, err)
				assert.Nil(t, res)
				assert.Equal(t, codes.FailedPrecondition, status.Code(err))
				assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
				assertKeyUnchanged(t, keyStore, key)
			})
		}
	})

	t.Run("should rotate key and create job group", func(t *testing.T) {
		for _, processing := range []model.KeyProcessingStatus{model.KeyProcessingCompleted, model.KeyProcessingFailed} {
			t.Run("from active and "+string(processing), func(t *testing.T) {
				// given
				spy := &spyJobGroupPreparer{}
				svc := keypb.NewKeyService(cfg, storesql.NewTransactor(db), keyStore, spy, nil)
				tenant := createTenant(t, tenantStore)
				root := newActiveRoot(t, tenant.ID)
				key := newTestKey(t, keyStore, tenant.ID, "K1", &root.ID, model.KeyLifeCycleActive, processing)
				child := newTestKey(t, keyStore, tenant.ID, "K2", &key.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

				// when
				res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{TenantId: tenant.ID, Id: key.ID})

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
		//           ├── K2 (active + pending)    ← excluded
		//           └── K2 (suspended)           ← excluded
		//                 └── K3 (active)        ← excluded with its parent
		spy := &spyJobGroupPreparer{}
		svc := keypb.NewKeyService(cfg, storesql.NewTransactor(db), keyStore, spy, nil)
		tenant := createTenant(t, tenantStore)
		root := newActiveRoot(t, tenant.ID)
		key := newTestKey(t, keyStore, tenant.ID, "K1", &root.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		completed := newTestKey(t, keyStore, tenant.ID, "K2", &key.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		failed := newTestKey(t, keyStore, tenant.ID, "K2", &key.ID, model.KeyLifeCycleActive, model.KeyProcessingFailed)
		pending := newTestKey(t, keyStore, tenant.ID, "K2", &key.ID, model.KeyLifeCycleActive, model.KeyProcessingPending)
		suspended := newTestKey(t, keyStore, tenant.ID, "K2", &key.ID, model.KeyLifeCycleSuspended, model.KeyProcessingCompleted)
		excluded := newTestKey(t, keyStore, tenant.ID, "K3", &suspended.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

		// when
		res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{
			TenantId:  tenant.ID,
			Id:        key.ID,
			Cascading: true,
		})

		// then
		require.NoError(t, err)
		require.NotNil(t, res)
		assertKeyUnchanged(t, keyStore, root)
		for _, k := range []model.Key{key, completed, failed} {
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
		assertJobDataContainsKeys(t, group.Jobs[1].Data, completed.ID, failed.ID)
		for _, job := range group.Jobs {
			assert.Equal(t, orchestrator.RotateKey, job.Type)
			assertJobDataTenantID(t, job.Data, tenant.ID)
		}
	})

	t.Run("should not schedule a second rotation while rotating", func(t *testing.T) {
		// given
		tenant := createTenant(t, tenantStore)
		root := newActiveRoot(t, tenant.ID)
		key := newTestKey(t, keyStore, tenant.ID, "K1", &root.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		req := &keypb.RotateKeyRequest{TenantId: tenant.ID, Id: key.ID}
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
		key := newTestKey(t, keyStore, tenant.ID, "K1", &root.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

		// when
		res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{TenantId: tenant.ID, Id: key.ID})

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
		key := newTestKey(t, keyStore, tenant.ID, "K1", &root.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

		// when
		res, err := svc.RotateKey(ctx, &keypb.RotateKeyRequest{TenantId: tenant.ID, Id: key.ID})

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
