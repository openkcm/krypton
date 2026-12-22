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
	storesql "github.com/openkcm/krypton/pkg/store/sql"
)

func TestDestroy(t *testing.T) {
	// given
	ctx := t.Context()
	db := createDatabase(t)
	require.NoError(t, storesql.Migrate(ctx, db, storesql.Root))
	keyStore := storesql.NewKeyStore(db)
	tenantStore := storesql.NewTenantStore(db)
	svc := keypb.NewKeyService(
		config.RootConfig{},
		storesql.NewTransactor(db),
		keyStore,
		&noopJobGroupPreparer{},
		nil,
	)

	t.Run("should return error if input is not valid", func(t *testing.T) {
		// given
		svc := keypb.NewKeyService(config.RootConfig{}, nil, nil, nil, nil)

		tts := []struct {
			name  string
			input *keypb.DestroyKeyRequest
		}{
			{
				name:  "invalid uuid tenant id",
				input: &keypb.DestroyKeyRequest{TenantId: "invalid", Key: &keypb.DestroyKeyRequest_Id{Id: uuid.New().String()}},
			},
			{
				name:  "empty tenant id",
				input: &keypb.DestroyKeyRequest{TenantId: "", Key: &keypb.DestroyKeyRequest_Id{Id: uuid.New().String()}},
			},
			{
				name:  "invalid uuid key id",
				input: &keypb.DestroyKeyRequest{TenantId: uuid.New().String(), Key: &keypb.DestroyKeyRequest_Id{Id: "invalid"}},
			},
			{
				name:  "empty key id",
				input: &keypb.DestroyKeyRequest{TenantId: uuid.New().String(), Key: &keypb.DestroyKeyRequest_Id{Id: ""}},
			},
			{
				name:  "both tenant id and key id are invalid",
				input: &keypb.DestroyKeyRequest{TenantId: "not-a-uuid", Key: &keypb.DestroyKeyRequest_Id{Id: "also-not-a-uuid"}},
			},
			{
				name:  "invalid tenant id with valid name",
				input: &keypb.DestroyKeyRequest{TenantId: "invalid", Key: &keypb.DestroyKeyRequest_Name{Name: "my-key"}},
			},
			{
				name:  "missing key identifier",
				input: &keypb.DestroyKeyRequest{TenantId: uuid.New().String()},
			},
		}
		for _, tt := range tts {
			t.Run(tt.name, func(t *testing.T) {
				// when
				res, err := svc.DestroyKey(ctx, tt.input)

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
		res, err := svc.DestroyKey(ctx, &keypb.DestroyKeyRequest{
			TenantId: uuid.New().String(),
			Key:      &keypb.DestroyKeyRequest_Id{Id: uuid.New().String()},
		})

		// then
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Equal(t, codes.FailedPrecondition, status.Code(err))
		assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
	})

	t.Run("should return error if key ID is not found", func(t *testing.T) {
		// given
		tenant := createTenant(t, tenantStore)

		// when
		res, err := svc.DestroyKey(ctx, &keypb.DestroyKeyRequest{
			TenantId: tenant.ID,
			Key:      &keypb.DestroyKeyRequest_Id{Id: uuid.New().String()},
		})

		// then
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Equal(t, codes.NotFound, status.Code(err), err)
		assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
	})

	t.Run("should return error if key ID is not found for cascading", func(t *testing.T) {
		// given
		tenant := createTenant(t, tenantStore)

		// when
		res, err := svc.DestroyKey(ctx, &keypb.DestroyKeyRequest{
			TenantId:  tenant.ID,
			Key:       &keypb.DestroyKeyRequest_Id{Id: uuid.New().String()},
			Cascading: true,
		})

		// then
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Equal(t, codes.NotFound, status.Code(err), err)
		assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
	})

	t.Run("should return error if key state transition is not valid", func(t *testing.T) {
		tts := []struct {
			name    string
			state   model.KeyLifeCycleState
			status  model.KeyProcessingStatus
			expCode codes.Code
		}{
			{
				name:    "destroyed pending to destroyed",
				state:   model.KeyLifeCycleDestroyed,
				status:  model.KeyProcessingPending,
				expCode: codes.NotFound,
			},
			{
				name:    "destroyed completed to destroyed",
				state:   model.KeyLifeCycleDestroyed,
				status:  model.KeyProcessingCompleted,
				expCode: codes.FailedPrecondition,
			},
		}
		for _, tt := range tts {
			t.Run(tt.name, func(t *testing.T) {
				// given
				keyStore := storesql.NewKeyStore(db)
				tenantStore := storesql.NewTenantStore(db)
				svc := keypb.NewKeyService(
					config.RootConfig{},
					storesql.NewTransactor(db),
					keyStore,
					&noopJobGroupPreparer{},
					nil,
				)

				tenant := createTenant(t, tenantStore)

				key := newTestKey(
					t,
					keyStore,
					tenant.ID,
					"K0",
					nil,
					tt.state,
					tt.status,
				)

				// when
				res, err := svc.DestroyKey(ctx, &keypb.DestroyKeyRequest{
					TenantId: tenant.ID,
					Key:      &keypb.DestroyKeyRequest_Id{Id: key.ID},
				})

				// then
				require.Error(t, err)
				assert.Nil(t, res)
				assert.Equal(t, tt.expCode, status.Code(err))
				assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
			})
		}
	})

	t.Run("should return error if key name is not found", func(t *testing.T) {
		// given
		tenant := createTenant(t, tenantStore)

		// when
		res, err := svc.DestroyKey(ctx, &keypb.DestroyKeyRequest{
			TenantId: tenant.ID,
			Key:      &keypb.DestroyKeyRequest_Name{Name: "non-existent-key-name"},
		})

		// then
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Equal(t, codes.NotFound, status.Code(err))
		assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
	})

	t.Run("should destroy key by name", func(t *testing.T) {
		// given
		spy := &spyJobGroupPreparer{}
		svc := keypb.NewKeyService(
			config.RootConfig{},
			storesql.NewTransactor(db),
			keyStore,
			spy,
			nil,
		)

		tenant := createTenant(t, tenantStore)
		keyName := "destroy-by-name-" + uuid.New().String()
		key := newNamedTestKey(t, keyStore, tenant.ID, keyName, "K0", nil, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

		// when
		res, err := svc.DestroyKey(ctx, &keypb.DestroyKeyRequest{
			TenantId: tenant.ID,
			Key:      &keypb.DestroyKeyRequest_Name{Name: keyName},
		})

		// then
		require.NoError(t, err)
		require.NotNil(t, res)
		assert.NotEmpty(t, res.GetJobGroupId())

		updatedKey, err := keyStore.GetKeyByID(ctx, key.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, updatedKey.LifeCycleState)
		assert.Equal(t, model.KeyProcessingPending, updatedKey.KeyProcessingState.Status)

		require.Len(t, spy.groups, 1)
		assertJobDataContainsKeys(t, spy.groups[0].Jobs[0].Data, key.ID)
	})

	t.Run("should destroy key and create job group", func(t *testing.T) {
		// given
		tenant := createTenant(t, tenantStore)

		tts := []struct {
			name                string
			fromState           model.KeyLifeCycleState
			fromProcessingState model.KeyProcessingStatus
		}{
			{
				name:                "from preactive and completed",
				fromState:           model.KeyLifeCyclePreActivation,
				fromProcessingState: model.KeyProcessingCompleted,
			},
			{
				name:                "from preactive and failed",
				fromState:           model.KeyLifeCyclePreActivation,
				fromProcessingState: model.KeyProcessingFailed,
			},
			{
				name:                "from preactive and pending",
				fromState:           model.KeyLifeCyclePreActivation,
				fromProcessingState: model.KeyProcessingPending,
			},
			{
				name:                "from active and completed",
				fromState:           model.KeyLifeCycleActive,
				fromProcessingState: model.KeyProcessingCompleted,
			},
			{
				name:                "from active and pending",
				fromState:           model.KeyLifeCycleActive,
				fromProcessingState: model.KeyProcessingPending,
			},
			{
				name:                "from active and failed",
				fromState:           model.KeyLifeCycleActive,
				fromProcessingState: model.KeyProcessingFailed,
			},
			{
				name:                "from deactive and completed",
				fromState:           model.KeyLifeCycleDeactivated,
				fromProcessingState: model.KeyProcessingCompleted,
			},
			{
				name:                "from deactive and pending",
				fromState:           model.KeyLifeCycleDeactivated,
				fromProcessingState: model.KeyProcessingPending,
			},
			{
				name:                "from deactive and failed",
				fromState:           model.KeyLifeCycleDeactivated,
				fromProcessingState: model.KeyProcessingFailed,
			},
			{
				name:                "from suspended and completed",
				fromState:           model.KeyLifeCycleSuspended,
				fromProcessingState: model.KeyProcessingCompleted,
			},
			{
				name:                "from suspended and pending",
				fromState:           model.KeyLifeCycleSuspended,
				fromProcessingState: model.KeyProcessingPending,
			},
			{
				name:                "from suspended and failed",
				fromState:           model.KeyLifeCycleSuspended,
				fromProcessingState: model.KeyProcessingFailed,
			},
			{
				name:                "from compromised and completed",
				fromState:           model.KeyLifeCycleCompromised,
				fromProcessingState: model.KeyProcessingCompleted,
			},
			{
				name:                "from compromised and pending",
				fromState:           model.KeyLifeCycleCompromised,
				fromProcessingState: model.KeyProcessingPending,
			},
			{
				name:                "from compromised and failed",
				fromState:           model.KeyLifeCycleCompromised,
				fromProcessingState: model.KeyProcessingFailed,
			},
			{
				name:                "from destroyed and failed",
				fromState:           model.KeyLifeCycleDestroyed,
				fromProcessingState: model.KeyProcessingFailed,
			},
		}

		for _, tt := range tts {
			t.Run(tt.name, func(t *testing.T) {
				// given
				spy := &spyJobGroupPreparer{}
				svc := keypb.NewKeyService(
					config.RootConfig{},
					storesql.NewTransactor(db),
					keyStore,
					spy,
					nil,
				)
				key := newTestKey(t, keyStore, tenant.ID, "K0", nil, tt.fromState, tt.fromProcessingState)

				// when
				res, err := svc.DestroyKey(ctx, &keypb.DestroyKeyRequest{
					TenantId: tenant.ID,
					Key:      &keypb.DestroyKeyRequest_Id{Id: key.ID},
				})

				// then
				require.NoError(t, err)
				require.NotNil(t, res)
				assert.NotEmpty(t, res.GetJobGroupId())

				// verify the key state was updated
				updatedKey, err := keyStore.GetKeyByID(ctx, key.ID, tenant.ID)
				require.NoError(t, err)
				assert.Equal(t, model.KeyLifeCycleDestroyed, updatedKey.LifeCycleState)
				assert.Equal(t, model.KeyProcessingPending, updatedKey.KeyProcessingState.Status)

				// verify a job group was prepared with one job
				require.Len(t, spy.groups, 1)
				assert.Equal(t, orchestrator.DestroyKey, spy.groups[0].Type)
				require.Len(t, spy.groups[0].Jobs, 1)
				assert.Equal(t, orchestrator.DestroyKey, spy.groups[0].Jobs[0].Type)
				assertJobDataContainsKeys(t, spy.groups[0].Jobs[0].Data, key.ID)
				assertJobDataTenantID(t, spy.groups[0].Jobs[0].Data, tenant.ID)
				assert.Equal(t, jobGroupLabels(tenant.ID, key.ID, false), spy.groups[0].Labels)
			})
		}
	})

	t.Run("should return error if UpdateKeyStates fails", func(t *testing.T) {
		// given
		errInjected := errors.New("injected update-key-states failure")
		transactor := &failingKeyTx{
			Transactor: storesql.NewTransactor(db),
			err:        errInjected,
		}
		svc := keypb.NewKeyService(
			config.RootConfig{},
			transactor,
			keyStore,
			&noopJobGroupPreparer{},
			nil,
		)

		tenant := createTenant(t, tenantStore)

		key := newTestKey(
			t,
			keyStore,
			tenant.ID,
			"K0",
			nil,
			model.KeyLifeCycleActive,
			model.KeyProcessingCompleted,
		)

		// when
		res, err := svc.DestroyKey(ctx, &keypb.DestroyKeyRequest{
			TenantId: tenant.ID,
			Key:      &keypb.DestroyKeyRequest_Id{Id: key.ID},
		})

		// then
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Equal(t, codes.Internal, status.Code(err))
		assertErrorDetails(t, proto.Code_ERROR_CODE_RETRY, err)
	})

	t.Run("should return error if PrepareJobGroup fails", func(t *testing.T) {
		// given
		errInjected := errors.New("injected preparer failure")
		svc := keypb.NewKeyService(
			config.RootConfig{},
			storesql.NewTransactor(db),
			keyStore,
			&spyJobGroupPreparer{err: errInjected},
			nil,
		)

		tenant := createTenant(t, tenantStore)

		key := newTestKey(
			t,
			keyStore,
			tenant.ID,
			"K0",
			nil,
			model.KeyLifeCycleActive,
			model.KeyProcessingCompleted,
		)

		// when
		res, err := svc.DestroyKey(ctx, &keypb.DestroyKeyRequest{
			TenantId: tenant.ID,
			Key:      &keypb.DestroyKeyRequest_Id{Id: key.ID},
		})

		// then
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Equal(t, codes.Internal, status.Code(err))
		assertErrorDetails(t, proto.Code_ERROR_CODE_RETRY, err)
	})

	t.Run("should return error if key is already destroyed and completed", func(t *testing.T) {
		// given — key is already destroyed + completed; no transition needed.
		tenant := createTenant(t, tenantStore)
		key := newTestKey(
			t,
			keyStore,
			tenant.ID,
			"K0",
			nil,
			model.KeyLifeCycleDestroyed,
			model.KeyProcessingCompleted,
		)

		// when
		res, err := svc.DestroyKey(ctx, &keypb.DestroyKeyRequest{
			TenantId: tenant.ID,
			Key:      &keypb.DestroyKeyRequest_Id{Id: key.ID},
		})

		// then
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Equal(t, codes.FailedPrecondition, status.Code(err))
		assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)

		// verify the key state was not modified
		unchanged, err := keyStore.GetKeyByID(ctx, key.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, unchanged.LifeCycleState)
		assert.Equal(t, model.KeyProcessingCompleted, unchanged.KeyProcessingState.Status)
	})

	t.Run("should skip already destroyed root and destroy children with cascading", func(t *testing.T) {
		// given — root is already destroyed + completed, child is active + completed.
		//
		//   K0 (destroyed + completed) ← skipped (already in target state)
		//     └── K1 (active + completed) ← can be destroyed
		spy := &spyJobGroupPreparer{}
		svc := keypb.NewKeyService(
			config.RootConfig{},
			storesql.NewTransactor(db),
			keyStore,
			spy,
			nil,
		)

		tenant := createTenant(t, tenantStore)
		root := newTestKey(
			t,
			keyStore,
			tenant.ID,
			"K0",
			nil,
			model.KeyLifeCycleDestroyed,
			model.KeyProcessingCompleted,
		)
		rootID := root.ID
		child := newTestKey(
			t,
			keyStore,
			tenant.ID,
			"K1",
			&rootID,
			model.KeyLifeCycleActive,
			model.KeyProcessingCompleted,
		)

		// when
		res, err := svc.DestroyKey(ctx, &keypb.DestroyKeyRequest{
			TenantId:  tenant.ID,
			Key:       &keypb.DestroyKeyRequest_Id{Id: root.ID},
			Cascading: true,
		})

		// then
		require.NoError(t, err)
		require.NotNil(t, res)
		assert.NotEmpty(t, res.GetJobGroupId())

		// verify root was not modified (already destroyed + completed)
		unchangedRoot, err := keyStore.GetKeyByID(ctx, root.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, unchangedRoot.LifeCycleState)
		assert.Equal(t, model.KeyProcessingCompleted, unchangedRoot.KeyProcessingState.Status)

		// verify child was destroyed
		updatedChild, err := keyStore.GetKeyByID(ctx, child.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, updatedChild.LifeCycleState)
		assert.Equal(t, model.KeyProcessingPending, updatedChild.KeyProcessingState.Status)

		// verify 1 job was created (child only, root skipped)
		require.Len(t, spy.groups, 1)
		assert.Equal(t, orchestrator.DestroyKey, spy.groups[0].Type)
		require.Len(t, spy.groups[0].Jobs, 1)
		assert.Equal(t, orchestrator.DestroyKey, spy.groups[0].Jobs[0].Type)
		assertJobDataContainsKeys(t, spy.groups[0].Jobs[0].Data, child.ID)
		assertJobDataTenantID(t, spy.groups[0].Jobs[0].Data, tenant.ID)
	})

	t.Run("should exclude root with invalid transition and cascade exclude children", func(t *testing.T) {
		// given — root is destroyed + pending (not in filter),
		// child is active + completed (would be destroyed on its own).
		// Because the parent is excluded, the child is also excluded.
		//
		//   K0 (destroyed + pending) ← excluded (destroyed + pending does not match any filter)
		//     └── K1 (active + completed) ← excluded (parent excluded)
		tenant := createTenant(t, tenantStore)
		root := newTestKey(
			t,
			keyStore,
			tenant.ID,
			"K0",
			nil,
			model.KeyLifeCycleDestroyed,
			model.KeyProcessingPending,
		)
		rootID := root.ID
		child := newTestKey(
			t,
			keyStore,
			tenant.ID,
			"K1",
			&rootID,
			model.KeyLifeCycleActive,
			model.KeyProcessingCompleted,
		)

		// when
		res, err := svc.DestroyKey(ctx, &keypb.DestroyKeyRequest{
			TenantId:  tenant.ID,
			Key:       &keypb.DestroyKeyRequest_Id{Id: root.ID},
			Cascading: true,
		})

		// then
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Equal(t, codes.NotFound, status.Code(err))
		assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)

		// verify neither key was modified
		unchangedRoot, err := keyStore.GetKeyByID(ctx, root.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, unchangedRoot.LifeCycleState)
		assert.Equal(t, model.KeyProcessingPending, unchangedRoot.KeyProcessingState.Status)

		unchangedChild, err := keyStore.GetKeyByID(ctx, child.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleActive, unchangedChild.LifeCycleState)
		assert.Equal(t, model.KeyProcessingCompleted, unchangedChild.KeyProcessingState.Status)
	})

	t.Run("should destroy valid branch and ignore invalid branch with cascading", func(t *testing.T) {
		// given — root with two branches:
		//
		//              K0 (active + completed)             ← destroyable
		//              /                               \
		//   K1a (deactivated + failed)     K1b (destroyed + pending)
		//        |                                      |
		//   K2a (suspended + completed)     K2b (active + completed)
		//
		// Branch A (K1a, K2a): fully destroyable.
		// Branch B: K1b is destroyed+pending (does not match filter),
		//   so K1b and K2b are excluded via cascading parent exclusion.
		spy := &spyJobGroupPreparer{}
		svc := keypb.NewKeyService(
			config.RootConfig{},
			storesql.NewTransactor(db),
			keyStore,
			spy,
			nil,
		)

		tenant := createTenant(t, tenantStore)

		// layer 0: root
		k0 := newTestKey(t, keyStore, tenant.ID, "K0", nil, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		k0ID := k0.ID

		// layer 1: two branches
		k1a := newTestKey(t, keyStore, tenant.ID, "K1", &k0ID, model.KeyLifeCycleDeactivated, model.KeyProcessingFailed)
		k1b := newTestKey(t, keyStore, tenant.ID, "K1", &k0ID, model.KeyLifeCycleDestroyed, model.KeyProcessingPending)
		k1aID := k1a.ID
		k1bID := k1b.ID

		// layer 2: grandchildren
		k2a := newTestKey(t, keyStore, tenant.ID, "K2", &k1aID, model.KeyLifeCycleSuspended, model.KeyProcessingCompleted)
		k2b := newTestKey(t, keyStore, tenant.ID, "K2", &k1bID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

		// when
		res, err := svc.DestroyKey(ctx, &keypb.DestroyKeyRequest{
			TenantId:  tenant.ID,
			Key:       &keypb.DestroyKeyRequest_Id{Id: k0.ID},
			Cascading: true,
		})

		// then
		require.NoError(t, err)
		require.NotNil(t, res)
		assert.NotEmpty(t, res.GetJobGroupId())

		// verify branch A was destroyed (K0, K1a, K2a)
		updatedK0, err := keyStore.GetKeyByID(ctx, k0.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, updatedK0.LifeCycleState)
		assert.Equal(t, model.KeyProcessingPending, updatedK0.KeyProcessingState.Status)

		updatedK1a, err := keyStore.GetKeyByID(ctx, k1a.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, updatedK1a.LifeCycleState)
		assert.Equal(t, model.KeyProcessingPending, updatedK1a.KeyProcessingState.Status)

		updatedK2a, err := keyStore.GetKeyByID(ctx, k2a.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, updatedK2a.LifeCycleState)
		assert.Equal(t, model.KeyProcessingPending, updatedK2a.KeyProcessingState.Status)

		// verify branch B was not modified (K1b, K2b)
		unchangedK1b, err := keyStore.GetKeyByID(ctx, k1b.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, unchangedK1b.LifeCycleState)
		assert.Equal(t, model.KeyProcessingPending, unchangedK1b.KeyProcessingState.Status)

		unchangedK2b, err := keyStore.GetKeyByID(ctx, k2b.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleActive, unchangedK2b.LifeCycleState)
		assert.Equal(t, model.KeyProcessingCompleted, unchangedK2b.KeyProcessingState.Status)

		// verify 3 jobs: layer 0 (K0), layer 1 (K1a only), layer 2 (K2a only)
		require.Len(t, spy.groups, 1)
		assert.Equal(t, orchestrator.DestroyKey, spy.groups[0].Type)
		require.Len(t, spy.groups[0].Jobs, 3)
		assert.Equal(t, orchestrator.DestroyKey, spy.groups[0].Jobs[0].Type)
		assert.Equal(t, orchestrator.DestroyKey, spy.groups[0].Jobs[1].Type)
		assert.Equal(t, orchestrator.DestroyKey, spy.groups[0].Jobs[2].Type)
		assertJobDataContainsKeys(t, spy.groups[0].Jobs[0].Data, k2a.ID)
		assertJobDataContainsKeys(t, spy.groups[0].Jobs[1].Data, k1a.ID)
		assertJobDataContainsKeys(t, spy.groups[0].Jobs[2].Data, k0.ID)
		for _, job := range spy.groups[0].Jobs {
			assertJobDataTenantID(t, job.Data, tenant.ID)
		}
	})

	t.Run("should destroy 2 layers out of 3 and create 2 jobs", func(t *testing.T) {
		// given
		//   K0 (active + completed) ← destroyable
		//     └── K1 (suspended + completed) ← destroyable
		//           └── K2 (destroyed + pending) ← excluded (does not match filter)
		spy := &spyJobGroupPreparer{}
		svc := keypb.NewKeyService(
			config.RootConfig{},
			storesql.NewTransactor(db),
			keyStore,
			spy,
			nil,
		)

		tenant := createTenant(t, tenantStore)

		// layer 0: root key
		k0 := newTestKey(t, keyStore, tenant.ID, "K0", nil, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

		// layer 1: child key
		k0ID := k0.ID
		k1 := newTestKey(t, keyStore, tenant.ID, "K1", &k0ID, model.KeyLifeCycleSuspended, model.KeyProcessingCompleted)

		// layer 2: grandchild key — destroyed + pending, does not match filter
		k1ID := k1.ID
		k2 := newTestKey(t, keyStore, tenant.ID, "K2", &k1ID, model.KeyLifeCycleDestroyed, model.KeyProcessingPending)

		res, err := svc.DestroyKey(ctx, &keypb.DestroyKeyRequest{
			TenantId:  tenant.ID,
			Key:       &keypb.DestroyKeyRequest_Id{Id: k0.ID},
			Cascading: true,
		})

		// then
		require.NoError(t, err)
		require.NotNil(t, res)
		assert.NotEmpty(t, res.GetJobGroupId())

		// verify K0 and K1 are destroyed
		updatedK0, err := keyStore.GetKeyByID(ctx, k0.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, updatedK0.LifeCycleState)
		assert.Equal(t, model.KeyProcessingPending, updatedK0.KeyProcessingState.Status)

		updatedK1, err := keyStore.GetKeyByID(ctx, k1.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, updatedK1.LifeCycleState)
		assert.Equal(t, model.KeyProcessingPending, updatedK1.KeyProcessingState.Status)

		// verify K2 was not modified (still destroyed+pending)
		updatedK2, err := keyStore.GetKeyByID(ctx, k2.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, updatedK2.LifeCycleState)
		assert.Equal(t, model.KeyProcessingPending, updatedK2.KeyProcessingState.Status)

		// verify 2 jobs were created (one per destroyable layer)
		require.Len(t, spy.groups, 1)
		assert.Equal(t, orchestrator.DestroyKey, spy.groups[0].Type)
		require.Len(t, spy.groups[0].Jobs, 2)
		assert.Equal(t, orchestrator.DestroyKey, spy.groups[0].Jobs[0].Type)
		assert.Equal(t, orchestrator.DestroyKey, spy.groups[0].Jobs[1].Type)
		assertJobDataContainsKeys(t, spy.groups[0].Jobs[0].Data, k1.ID)
		assertJobDataContainsKeys(t, spy.groups[0].Jobs[1].Data, k0.ID)
		for _, job := range spy.groups[0].Jobs {
			assertJobDataTenantID(t, job.Data, tenant.ID)
		}
		assert.Equal(t, jobGroupLabels(tenant.ID, k0.ID, true), spy.groups[0].Labels)
	})

	t.Run("should ignore destroyed and completed keys in the tree path", func(t *testing.T) {
		// given
		//   K0 (active + completed) ← destroyable
		//     └── K1 (destroyed + completed) ← should ignore this (already at target state)
		//           └── K2 (suspended + completed) ← should not ignore this
		spy := &spyJobGroupPreparer{}
		svc := keypb.NewKeyService(
			config.RootConfig{},
			storesql.NewTransactor(db),
			keyStore,
			spy,
			nil,
		)

		tenant := createTenant(t, tenantStore)

		// layer 0: root key
		k0 := newTestKey(t, keyStore, tenant.ID, "K0", nil, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

		// layer 1: child key
		k0ID := k0.ID
		k1 := newTestKey(t, keyStore, tenant.ID, "K1", &k0ID, model.KeyLifeCycleDestroyed, model.KeyProcessingCompleted)

		// layer 2: grandchild key — suspended, can transition to destroyed
		k1ID := k1.ID
		k2 := newTestKey(t, keyStore, tenant.ID, "K2", &k1ID, model.KeyLifeCycleSuspended, model.KeyProcessingCompleted)

		res, err := svc.DestroyKey(ctx, &keypb.DestroyKeyRequest{
			TenantId:  tenant.ID,
			Key:       &keypb.DestroyKeyRequest_Id{Id: k0.ID},
			Cascading: true,
		})

		// then
		require.NoError(t, err)
		require.NotNil(t, res)
		assert.NotEmpty(t, res.GetJobGroupId())

		// verify K0 was destroyed
		updatedK0, err := keyStore.GetKeyByID(ctx, k0.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, updatedK0.LifeCycleState)
		assert.Equal(t, model.KeyProcessingPending, updatedK0.KeyProcessingState.Status)

		// verify K1 was not modified (already destroyed + completed)
		updatedK1, err := keyStore.GetKeyByID(ctx, k1.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, updatedK1.LifeCycleState)
		assert.Equal(t, model.KeyProcessingCompleted, updatedK1.KeyProcessingState.Status)

		// verify K2 was destroyed
		updatedK2, err := keyStore.GetKeyByID(ctx, k2.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, updatedK2.LifeCycleState)
		assert.Equal(t, model.KeyProcessingPending, updatedK2.KeyProcessingState.Status)

		// verify 2 jobs were created (one per destroyed layer)
		require.Len(t, spy.groups, 1)
		assert.Equal(t, orchestrator.DestroyKey, spy.groups[0].Type)
		require.Len(t, spy.groups[0].Jobs, 2)
		assert.Equal(t, orchestrator.DestroyKey, spy.groups[0].Jobs[0].Type)
		assert.Equal(t, orchestrator.DestroyKey, spy.groups[0].Jobs[1].Type)
		assertJobDataContainsKeys(t, spy.groups[0].Jobs[0].Data, k2.ID)
		assertJobDataContainsKeys(t, spy.groups[0].Jobs[1].Data, k0.ID)
		for _, job := range spy.groups[0].Jobs {
			assertJobDataTenantID(t, job.Data, tenant.ID)
		}
	})

	t.Run("should return error if all descendants are already destroyed and completed with cascading", func(t *testing.T) {
		// given — entire tree is already at the target state (destroyed + completed).
		// All keys are skipped during iteration → ErrNoEligibleKeys → FailedPrecondition.
		//
		//   K0 (destroyed + completed) ← skipped
		//     └── K1 (destroyed + completed) ← skipped
		tenant := createTenant(t, tenantStore)
		root := newTestKey(
			t,
			keyStore,
			tenant.ID,
			"K0",
			nil,
			model.KeyLifeCycleDestroyed,
			model.KeyProcessingCompleted,
		)
		rootID := root.ID
		child := newTestKey(
			t,
			keyStore,
			tenant.ID,
			"K1",
			&rootID,
			model.KeyLifeCycleDestroyed,
			model.KeyProcessingCompleted,
		)

		// when
		res, err := svc.DestroyKey(ctx, &keypb.DestroyKeyRequest{
			TenantId:  tenant.ID,
			Key:       &keypb.DestroyKeyRequest_Id{Id: root.ID},
			Cascading: true,
		})

		// then
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Equal(t, codes.FailedPrecondition, status.Code(err))
		assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)

		// verify neither key was modified
		unchangedRoot, err := keyStore.GetKeyByID(ctx, root.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, unchangedRoot.LifeCycleState)
		assert.Equal(t, model.KeyProcessingCompleted, unchangedRoot.KeyProcessingState.Status)

		unchangedChild, err := keyStore.GetKeyByID(ctx, child.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, unchangedChild.LifeCycleState)
		assert.Equal(t, model.KeyProcessingCompleted, unchangedChild.KeyProcessingState.Status)
	})

	t.Run("should not destroy children when cascading is false", func(t *testing.T) {
		// given — root is active + completed, child is active + completed.
		// Only the root should be destroyed; the child must remain untouched.
		//
		//   K0 (active + completed) ← destroyed
		//     └── K1 (active + completed) ← should remain active
		spy := &spyJobGroupPreparer{}
		svc := keypb.NewKeyService(
			config.RootConfig{},
			storesql.NewTransactor(db),
			keyStore,
			spy,
			nil,
		)

		tenant := createTenant(t, tenantStore)
		root := newTestKey(
			t,
			keyStore,
			tenant.ID,
			"K0",
			nil,
			model.KeyLifeCycleActive,
			model.KeyProcessingCompleted,
		)
		rootID := root.ID
		child := newTestKey(
			t,
			keyStore,
			tenant.ID,
			"K1",
			&rootID,
			model.KeyLifeCycleActive,
			model.KeyProcessingCompleted,
		)

		// when
		res, err := svc.DestroyKey(ctx, &keypb.DestroyKeyRequest{
			TenantId: tenant.ID,
			Key:      &keypb.DestroyKeyRequest_Id{Id: root.ID},
			// Cascading is false (default)
		})

		// then
		require.NoError(t, err)
		require.NotNil(t, res)
		assert.NotEmpty(t, res.GetJobGroupId())

		// verify root was destroyed
		updatedRoot, err := keyStore.GetKeyByID(ctx, root.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, updatedRoot.LifeCycleState)
		assert.Equal(t, model.KeyProcessingPending, updatedRoot.KeyProcessingState.Status)

		// verify child was NOT destroyed
		unchangedChild, err := keyStore.GetKeyByID(ctx, child.ID, tenant.ID)
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleActive, unchangedChild.LifeCycleState)
		assert.Equal(t, model.KeyProcessingCompleted, unchangedChild.KeyProcessingState.Status)

		// verify only 1 job was created for the root
		require.Len(t, spy.groups, 1)
		assert.Equal(t, orchestrator.DestroyKey, spy.groups[0].Type)
		require.Len(t, spy.groups[0].Jobs, 1)
		assertJobDataContainsKeys(t, spy.groups[0].Jobs[0].Data, root.ID)
		assertJobDataTenantID(t, spy.groups[0].Jobs[0].Data, tenant.ID)
	})

	t.Run("should destroy multiple siblings in same layer into a single job with cascading", func(t *testing.T) {
		// given — root with three eligible children at the same layer.
		// All children should appear in a single job; root in another.
		//
		//            K0 (active + completed)
		//          /          |            \
		//   K1a (active)  K1b (suspended)  K1c (active)   ← all completed, all eligible
		//
		// Bottom-up: job[0] = [K1a, K1b, K1c], job[1] = [K0]
		spy := &spyJobGroupPreparer{}
		svc := keypb.NewKeyService(
			config.RootConfig{},
			storesql.NewTransactor(db),
			keyStore,
			spy,
			nil,
		)

		tenant := createTenant(t, tenantStore)

		// layer 0: root
		k0 := newTestKey(t, keyStore, tenant.ID, "K0", nil, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		k0ID := k0.ID

		// layer 1: three siblings
		k1a := newTestKey(t, keyStore, tenant.ID, "K1", &k0ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
		k1b := newTestKey(t, keyStore, tenant.ID, "K1", &k0ID, model.KeyLifeCycleSuspended, model.KeyProcessingCompleted)
		k1c := newTestKey(t, keyStore, tenant.ID, "K1", &k0ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)

		// when
		res, err := svc.DestroyKey(ctx, &keypb.DestroyKeyRequest{
			TenantId:  tenant.ID,
			Key:       &keypb.DestroyKeyRequest_Id{Id: k0.ID},
			Cascading: true,
		})

		// then
		require.NoError(t, err)
		require.NotNil(t, res)
		assert.NotEmpty(t, res.GetJobGroupId())

		// verify all keys were destroyed
		for _, key := range []model.Key{k0, k1a, k1b, k1c} {
			updated, err := keyStore.GetKeyByID(ctx, key.ID, tenant.ID)
			require.NoError(t, err)
			assert.Equal(t, model.KeyLifeCycleDestroyed, updated.LifeCycleState, "key %s should be destroyed", key.ID)
			assert.Equal(t, model.KeyProcessingPending, updated.KeyProcessingState.Status, "key %s should be pending", key.ID)
		}

		// verify 2 jobs: job[0] = siblings (bottom-up), job[1] = root
		require.Len(t, spy.groups, 1)
		assert.Equal(t, orchestrator.DestroyKey, spy.groups[0].Type)
		require.Len(t, spy.groups[0].Jobs, 2)

		// job[0] should contain all three siblings (order-independent)
		assertJobDataContainsKeys(t, spy.groups[0].Jobs[0].Data, k1a.ID, k1b.ID, k1c.ID)

		// job[1] should contain the root
		assertJobDataContainsKeys(t, spy.groups[0].Jobs[1].Data, k0.ID)

		for _, job := range spy.groups[0].Jobs {
			assertJobDataTenantID(t, job.Data, tenant.ID)
		}
	})
}
