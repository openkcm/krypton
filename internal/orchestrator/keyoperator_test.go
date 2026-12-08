package orchestrator_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"math"
	"strconv"
	"testing"
	"uuid"

	"github.com/openkcm/orbital"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openkcm/krypton/internal/config"
	"github.com/openkcm/krypton/internal/cryptor"
	"github.com/openkcm/krypton/internal/grpcconn"
	"github.com/openkcm/krypton/internal/keyprocessor"
	"github.com/openkcm/krypton/internal/orchestrator"
	"github.com/openkcm/krypton/internal/spec"
	"github.com/openkcm/krypton/pkg/model"
	"github.com/openkcm/krypton/pkg/store"
	storesql "github.com/openkcm/krypton/pkg/store/sql"
)

func TestNewKeyOperator(t *testing.T) {
	db := newRootDB(t)
	kStore := storesql.NewKeyStore(db)
	kvStore := storesql.NewKeyVersionStore(db)
	stores := store.Stores{Keys: kStore, KeyVersions: kvStore, Tenants: storesql.NewTenantStore(db)}

	cfg := &config.RootConfig{
		Name: "test-root",
		Hierarchy: spec.KeyHierarchy{
			Name: "test-hierarchy",
			KeySpecs: []spec.KeySpec{
				{Kind: "K0", Role: spec.KeyRoleRoot, Algorithm: cryptor.KeyAlgorithmAES256},
				{Kind: "K1", Role: spec.KeyRoleKek, Algorithm: cryptor.KeyAlgorithmAES256},
			},
		},
	}

	t.Run("should create processor with zero-valued outputs", func(t *testing.T) {
		// when
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager:    nil,
				RootConfig: cfg,
				Registry:   nil,
				Stores:     stores,
			})

		// then
		require.NotNil(t, p)
		assert.Nil(t, p.Key)
		assert.Nil(t, p.KeyVersion)
	})
}

func TestLoadKey(t *testing.T) {
	db := newRootDB(t)
	tenant := createTenant(t, db)
	kStore := storesql.NewKeyStore(db)
	kvStore := storesql.NewKeyVersionStore(db)
	stores := store.Stores{Keys: kStore, KeyVersions: kvStore, Tenants: storesql.NewTenantStore(db)}

	rootName := "test-root"
	cfg := &config.RootConfig{
		Name: rootName,
		Hierarchy: spec.KeyHierarchy{
			Name: "test-hierarchy",
			KeySpecs: []spec.KeySpec{
				{Kind: "K0", Role: spec.KeyRoleRoot, Algorithm: cryptor.KeyAlgorithmAES256},
				{Kind: "K1", Role: spec.KeyRoleKek, Algorithm: cryptor.KeyAlgorithmAES256},
			},
		},
	}

	t.Run("should return error if KID is nil", func(t *testing.T) {
		// given
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager:    nil,
				RootConfig: cfg,
				Registry:   nil,
				Stores:     stores,
				KID:        nil,
			})

		// when
		or := p.LoadKey(t.Context())

		// then
		assert.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
	})

	t.Run("should load the requested key", func(t *testing.T) {
		// given
		key := model.NewKey(tenant.ID, "test-key", "K0", nil, rootName, model.Labels{"purpose": "load"})
		require.NoError(t, kStore.CreateKey(t.Context(), key))
		p := orchestrator.NewKeyOperator(orchestrator.KeyOperatorConfig{
			Stores: stores, KID: &orchestrator.KeyIdentifier{ID: key.ID, TenantID: tenant.ID},
		})

		// when
		or := p.LoadKey(t.Context())

		// then
		require.Nil(t, or)
		require.NotNil(t, p.Key)
		assert.Equal(t, key, *p.Key)
	})

	t.Run("should return OrbitalFail when key is not found", func(t *testing.T) {
		// given
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager: nil, RootConfig: cfg, Registry: nil, Stores: stores,
				KID: &orchestrator.KeyIdentifier{ID: uuid.New().String(), TenantID: tenant.ID},
			})

		// when
		or := p.LoadKey(t.Context())

		// then
		require.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
	})

	t.Run("should retry when LoadKey returns an internal DB error", func(t *testing.T) {
		// given — "non-uuid" triggers a SQL error (not ErrKeyNotFound)
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager: nil, RootConfig: cfg, Registry: nil, Stores: stores,
				KID: &orchestrator.KeyIdentifier{ID: "non-uuid", TenantID: tenant.ID},
			})

		// when
		or := p.LoadKey(t.Context())

		// then
		require.NotNil(t, or)
		resp := applyResponse(t, or)
		assert.Equal(t, string(orbital.TaskStatusProcessing), resp.Status)
		assert.Positive(t, resp.ReconcileAfterSec)
	})
}

func TestCreateVersion(t *testing.T) {
	db := newRootDB(t)
	tenant := createTenant(t, db)
	kStore := storesql.NewKeyStore(db)
	kvStore := storesql.NewKeyVersionStore(db)
	stores := store.Stores{Keys: kStore, KeyVersions: kvStore, Tenants: storesql.NewTenantStore(db)}

	rootName := "test-root"
	cfg := &config.RootConfig{
		Name: rootName,
		Hierarchy: spec.KeyHierarchy{
			Name: "test-hierarchy",
			KeySpecs: []spec.KeySpec{
				{Kind: "K0", Role: spec.KeyRoleRoot, Algorithm: cryptor.KeyAlgorithmAES256},
				{Kind: "K1", Role: spec.KeyRoleKek, Algorithm: cryptor.KeyAlgorithmAES256},
			},
		},
	}

	t.Run("should return error if key is nil", func(t *testing.T) {
		// given
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager:    nil,
				RootConfig: cfg,
				Registry:   nil,
				Stores:     stores,
				KID:        nil,
			})

		// when
		or := p.CreateVersion(t.Context())

		// then
		assert.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
	})

	t.Run("should persist new root key version before materialization", func(t *testing.T) {
		// given
		key := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K0", ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		state := &orbital.WorkingState{}
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager:      nil,
				RootConfig:   cfg,
				Registry:     nil,
				Stores:       stores,
				KID:          &orchestrator.KeyIdentifier{ID: key.ID, TenantID: tenant.ID},
				WorkingState: state,
			})
		p.Key = &key
		ctx := t.Context()

		// when
		or := p.CreateVersion(ctx)

		// then
		require.Nil(t, or)
		versions, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID: tenant.ID, KeyID: key.ID,
		})
		require.NoError(t, err)
		require.Len(t, versions.KeyVersions, 1)
		assert.Equal(t, model.KeyVersionActivating, versions.KeyVersions[0].ProcessingState)
		assert.Equal(t, 1, versions.KeyVersions[0].Version)
		assertTargetVersion(t, state, versions.KeyVersions[0])
	})

	t.Run("should reuse existing usable version", func(t *testing.T) {
		// given
		key := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K0", ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		createKeyVersion(t, kvStore, tenant.ID, key.ID, 2, nil, nil, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionUsable
			kv.LifeCycleState = model.KeyLifeCycleSuspended
		})
		state := &orbital.WorkingState{}
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager:      nil,
				RootConfig:   cfg,
				Registry:     nil,
				Stores:       stores,
				KID:          &orchestrator.KeyIdentifier{ID: key.ID, TenantID: tenant.ID},
				WorkingState: state,
			})

		p.Key = &key
		ctx := t.Context()

		// when
		or := p.CreateVersion(ctx)

		// then
		require.Nil(t, or)
		assertKeyState(t, kStore, key, model.KeyProcessingPending, model.KeyLifeCycleActive)
		result, err := kvStore.GetKeyVersion(ctx, store.GetKeyVersionQuery{
			TenantID: tenant.ID, KeyID: key.ID, Version: 2, Revision: 1,
		})
		require.NoError(t, err)
		assert.Equal(t, model.KeyVersionUsable, result.KeyVersion.ProcessingState)
		assert.Equal(t, model.KeyLifeCycleSuspended, result.KeyVersion.LifeCycleState)
		assertTargetVersion(t, state, result.KeyVersion)
		versions, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID: tenant.ID, KeyID: key.ID,
		})
		require.NoError(t, err)
		require.Len(t, versions.KeyVersions, 1)
	})

	t.Run("should fail key when parent key version is not found", func(t *testing.T) {
		// given
		key0 := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K0", ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
		})
		createKeyVersion(t, kvStore, tenant.ID, key0.ID, 100, nil, nil, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionUsable
			kv.LifeCycleState = model.KeyLifeCycleDeactivated
		})
		key1 := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K1", ParentID: new(key0.ID), ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager:    nil,
				RootConfig: cfg,
				Registry:   nil,
				Stores:     stores,
				KID:        &orchestrator.KeyIdentifier{ID: key1.ID, TenantID: tenant.ID},
			})

		p.Key = &key1
		ctx := t.Context()

		// when
		or := p.CreateVersion(ctx)

		// then
		require.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
		assertKeyState(t, kStore, key1, model.KeyProcessingFailed, model.KeyLifeCycleActive)
	})

	for _, existingVersion := range []int{1, 2} {
		t.Run("should reject resealing version "+strconv.Itoa(existingVersion), func(t *testing.T) {
			env, pc := newPublicationEnv(t)
			key := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, rootName, model.KeyLifeCycleActive)
			old := createMaterialVersion(t, env, key, 1, pc.kv1)
			want := material(t, env.mgr, key, 1)
			createKeyVersion(t, env.rootKvs, key.TenantID, key.ID, existingVersion, &pc.key1.ID, &pc.kv1.Version, func(kv *model.KeyVersion) {
				kv.Revision = 2
				kv.ProcessingState = model.KeyVersionResealing
			})
			p := newTestKeyOperator(env, key, &orbital.WorkingState{})

			// when
			or := p.CreateVersion(t.Context())

			// then
			require.NotNil(t, or)
			assertTaskFailed(t, applyResponse(t, or))
			assertKeyState(t, env.rootKs, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
			assert.Equal(t, model.KeyVersionResealing, getKeyVersion(t, env.rootKvs, key, existingVersion, 2).ProcessingState)
			current, err := orchestrator.CurrentKeyVersion(t.Context(), env.rootKvs, key.TenantID, key.ID)
			require.NoError(t, err)
			assert.Equal(t, old, current)
			assert.Equal(t, want, material(t, env.mgr, key, 1))
		})
	}

	t.Run("should create version using the current parent", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		key := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, rootName, model.KeyLifeCycleActive)
		state := &orbital.WorkingState{}
		p := newTestKeyOperator(env, key, state)

		// when
		or := p.CreateVersion(t.Context())

		// then
		require.Nil(t, or)
		kv := getKeyVersion(t, env.rootKvs, key, 1, 1)
		assert.Equal(t, model.KeyVersionActivating, kv.ProcessingState)
		assert.Equal(t, &pc.key1.ID, kv.ParentKeyID)
		assert.Equal(t, &pc.kv1.Version, kv.ParentKeyVersion)
		assertTargetVersion(t, state, kv)
		assertVersionCount(t, env.rootKvs, key, 1)
	})

	t.Run("should reuse an existing activating version", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		key := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, rootName, model.KeyLifeCycleActive)
		kv := createActivatingVersion(t, env.rootKvs, key)
		state := &orbital.WorkingState{}
		p := newTestKeyOperator(env, key, state)

		// when
		or := p.CreateVersion(t.Context())

		// then
		require.Nil(t, or)
		assertTargetVersion(t, state, kv)
		assert.Equal(t, kv, getKeyVersion(t, env.rootKvs, key, kv.Version, kv.Revision))
		assertVersionCount(t, env.rootKvs, key, 1)
	})

	t.Run("should wait while the parent is rotating", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		require.NoError(t, env.rootKs.UpdateKeyStates(t.Context(), store.UpdateKeyStatesQuery{
			ID: pc.key1.ID, TenantID: pc.key1.TenantID,
			FromState: []model.KeyLifeCycleState{model.KeyLifeCycleActive}, ToState: model.KeyLifeCycleActive,
			FromStatus: []model.KeyProcessingStatus{model.KeyProcessingCompleted}, ToStatus: model.KeyProcessingRotating,
		}))
		key := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, rootName, model.KeyLifeCycleActive)
		state := &orbital.WorkingState{}
		p := newTestKeyOperator(env, key, state)

		// when
		or := p.CreateVersion(t.Context())

		// then
		require.NotNil(t, or)
		assertTaskRetry(t, applyResponse(t, or))
		require.NoError(t, or.CheckRollback())
		_, ok := state.Value("target_version")
		assert.False(t, ok)
		assertVersionCount(t, env.rootKvs, key, 0)
	})

	t.Run("should retry on database error", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		p := newTestKeyOperator(env, pc.key1, &orbital.WorkingState{})
		dropKeyVersionsTable(t, env.rootDB)

		// when
		or := p.CreateVersion(t.Context())

		// then
		require.NotNil(t, or)
		assertTaskRetry(t, applyResponse(t, or))
		require.Error(t, or.CheckRollback())
	})
}

func TestBumpVersion(t *testing.T) {
	for _, tt := range []struct {
		name        string
		existing    model.KeyVersionProcessingState
		wantVersion int
		wantCount   int
	}{
		{name: "should create version one when none exists", wantVersion: 1, wantCount: 1},
		{name: "should create the next material version", existing: model.KeyVersionUsable, wantVersion: 2, wantCount: 2},
		{name: "should reuse an activating version", existing: model.KeyVersionActivating, wantVersion: 1, wantCount: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// given
			env, pc := newPublicationEnv(t)
			key := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, rootName, model.KeyLifeCycleActive)
			if tt.existing != "" {
				createKeyVersion(t, env.rootKvs, key.TenantID, key.ID, 1, &pc.key1.ID, &pc.kv1.Version, func(kv *model.KeyVersion) {
					kv.ProcessingState = tt.existing
				})
			}
			state := &orbital.WorkingState{}
			p := newTestKeyOperator(env, key, state)

			// when
			or := p.BumpVersion(t.Context())

			// then
			require.Nil(t, or)
			kv := getKeyVersion(t, env.rootKvs, key, tt.wantVersion, 1)
			assert.Equal(t, model.KeyVersionActivating, kv.ProcessingState)
			assert.Equal(t, &pc.kv1.Version, kv.ParentKeyVersion)
			assertTargetVersion(t, state, kv)
			assertVersionCount(t, env.rootKvs, key, tt.wantCount)
		})
	}

	t.Run("should reject root material rotation", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		pc.key0.LifeCycleState = model.KeyLifeCycleActive
		p := newTestKeyOperator(env, pc.key0, &orbital.WorkingState{})

		or := p.BumpVersion(t.Context())

		require.NotNil(t, or)
		assertTaskFailed(t, applyResponse(t, or))
		assertKeyState(t, env.rootKs, pc.key0, model.KeyProcessingFailed, model.KeyLifeCycleActive)
		assertVersionCount(t, env.rootKvs, pc.key0, 1)
	})

	t.Run("should fail if key is nil", func(t *testing.T) {
		p := orchestrator.NewKeyOperator(orchestrator.KeyOperatorConfig{})

		or := p.BumpVersion(t.Context())

		require.NotNil(t, or)
		assertTaskFailed(t, applyResponse(t, or))
	})

	t.Run("should retry on database error", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		p := newTestKeyOperator(env, pc.key1, &orbital.WorkingState{})
		dropKeyVersionsTable(t, env.rootDB)

		or := p.BumpVersion(t.Context())

		require.NotNil(t, or)
		assertTaskRetry(t, applyResponse(t, or))
		require.Error(t, or.CheckRollback())
	})
}

func TestGenerateAndSealLocalSecret(t *testing.T) {
	db := newRootDB(t)
	tenant := createTenant(t, db)
	kStore := storesql.NewKeyStore(db)
	kvStore := storesql.NewKeyVersionStore(db)
	stores := store.Stores{Keys: kStore, KeyVersions: kvStore, Tenants: storesql.NewTenantStore(db)}

	ctx := t.Context()
	rootName := "test-root"
	hierarchy := spec.KeyHierarchy{
		Name: "test-hierarchy",
		KeySpecs: []spec.KeySpec{
			{Kind: "K0", Role: spec.KeyRoleRoot, Algorithm: cryptor.KeyAlgorithmAES256},
			{Kind: "K1", Role: spec.KeyRoleKek, Algorithm: cryptor.KeyAlgorithmAES256},
			{Kind: "K2", Role: spec.KeyRoleTek, Algorithm: cryptor.KeyAlgorithmAES256},
		},
	}
	cfg := &config.RootConfig{
		Name:      rootName,
		Hierarchy: hierarchy,
	}

	rootMgr := newTestRootManager(t, db)

	mgr, err := keyprocessor.NewManager(ctx, keyprocessor.ManagerConfig{
		KeyStore: kStore, KeyVersionStore: kvStore,
		Bindings: map[model.KeyKind]spec.KeyBinding{
			"K0": newTestBinding(t),
			"K1": newTestBinding(t),
		},
		Hierarchy:   hierarchy,
		RootManager: rootMgr,
	})
	require.NoError(t, err)

	// mgrNoK2 has no binding for K2 — if GenerateAndSealSecret reaches the
	// manager call for a K2 key, it will fail, proving the skip didn't work.
	mgrNoK2, err := keyprocessor.NewManager(ctx, keyprocessor.ManagerConfig{
		KeyStore: kStore, KeyVersionStore: kvStore,
		Bindings: map[model.KeyKind]spec.KeyBinding{
			"K0": newTestBinding(t),
			"K1": newTestBinding(t),
		},
		Hierarchy:   hierarchy,
		RootManager: rootMgr,
	})
	require.NoError(t, err)

	// Seed the inputs directly so generation is the only operator step exercised.
	newProcessor := func(t *testing.T, manager *keyprocessor.Manager, key model.Key) *orchestrator.KeyOperator {
		t.Helper()
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager: manager, RootConfig: cfg, Stores: stores,
			})
		kv := createActivatingVersion(t, kvStore, key)
		p.Key = &key
		p.KeyVersion = &kv
		return p
	}

	t.Run("should skip generation if key is not managed by root", func(t *testing.T) {
		// given — K2 managed by agent, manager has no K2 binding
		key0 := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K0", ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
		})
		createKeyVersion(t, kvStore, tenant.ID, key0.ID, 100, nil, nil, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionUsable
			kv.LifeCycleState = model.KeyLifeCycleActive
		})
		key2 := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K2", ParentID: new(key0.ID), ManagedBy: "agent-1",
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		p := newProcessor(t, mgrNoK2, key2)
		require.Equal(t, model.KeyVersionActivating, p.KeyVersion.ProcessingState)

		// when
		or := p.GenerateAndSealLocalSecret(ctx)

		// then — nil means generation was skipped (manager would fail for K2)
		assert.Nil(t, or)
	})

	t.Run("should skip generation if key is a root key", func(t *testing.T) {
		// given — K0 is root role, managed by root, new KV
		key := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K0", ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		p := newProcessor(t, mgrNoK2, key)
		require.Equal(t, model.KeyVersionActivating, p.KeyVersion.ProcessingState)

		// when
		or := p.GenerateAndSealLocalSecret(ctx)

		// then
		assert.Nil(t, or)
	})

	t.Run("should skip generation if key version is usable", func(t *testing.T) {
		// given — K1 managed by root, with an existing usable version
		key0 := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K0", ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
		})
		kv0 := createKeyVersion(t, kvStore, tenant.ID, key0.ID, 100, nil, nil, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionUsable
			kv.LifeCycleState = model.KeyLifeCycleActive
		})
		key1 := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K1", ParentID: new(key0.ID), ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		kv1 := createKeyVersion(t, kvStore, tenant.ID, key1.ID, 1, &key0.ID, &kv0.Version, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionUsable
			kv.LifeCycleState = model.KeyLifeCycleSuspended
		})
		// Replaying materialization must retain usable material.
		p := orchestrator.NewKeyOperator(orchestrator.KeyOperatorConfig{
			Manager: mgrNoK2, RootConfig: cfg, Stores: stores,
		})
		p.Key = &key1
		p.KeyVersion = &kv1

		// when
		or := p.GenerateAndSealLocalSecret(ctx)

		// then
		assert.Nil(t, or)
	})

	t.Run("should generate and seal secret for new non-root key managed by root", func(t *testing.T) {
		// given — provision the root key (K0) through the RootManager so that a
		// provider spec is stored and version 1 carries the provider-key label.
		key0 := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K0", ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCyclePreActivation,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
		})
		require.NoError(t, rootMgr.CreateProvider(ctx, keyprocessor.CreateProviderInput{
			TenantID:      tenant.ID,
			KeyID:         key0.ID,
			Spec:          newInlineStaticSecretSpec(t),
			ProviderKeyID: "pk-1",
		}))
		activateRootKey(t, kStore, key0)

		key1 := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K1", ParentID: new(key0.ID), ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		p := newProcessor(t, mgr, key1)
		require.Equal(t, model.KeyVersionActivating, p.KeyVersion.ProcessingState)

		// when
		or := p.GenerateAndSealLocalSecret(ctx)

		// then
		assert.Nil(t, or)
	})

	t.Run("should retry if secret generation fails", func(t *testing.T) {
		// given — manager without K1 binding
		incompleteMgr, err := keyprocessor.NewManager(ctx, keyprocessor.ManagerConfig{
			KeyStore: kStore, KeyVersionStore: kvStore,
			Bindings:  map[model.KeyKind]spec.KeyBinding{"K0": newTestBinding(t)},
			Hierarchy: hierarchy,
		})
		require.NoError(t, err)

		key0 := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K0", ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
		})
		createKeyVersion(t, kvStore, tenant.ID, key0.ID, 100, nil, nil, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionUsable
			kv.LifeCycleState = model.KeyLifeCycleActive
		})
		key1 := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K1", ParentID: new(key0.ID), ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		p := newProcessor(t, incompleteMgr, key1)
		require.Equal(t, model.KeyVersionActivating, p.KeyVersion.ProcessingState)

		// when
		or := p.GenerateAndSealLocalSecret(ctx)

		// then
		require.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusProcessing), applyResponse(t, or).Status)
	})

	t.Run("should fail if key kind is not in hierarchy", func(t *testing.T) {
		// given — key with unknown kind
		key := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K-unknown", ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		kv := model.NewKeyVersion(tenant.ID, key.ID, 1, nil, nil)
		p := orchestrator.NewKeyOperator(orchestrator.KeyOperatorConfig{
			Manager: mgr, RootConfig: cfg, Stores: stores,
		})
		p.Key = &key
		p.KeyVersion = &kv
		kv.ProcessingState = model.KeyVersionActivating

		// when
		or := p.GenerateAndSealLocalSecret(ctx)

		// then
		require.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
		assertKeyState(t, kStore, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
	})

	t.Run("should fail key if config is nil", func(t *testing.T) {
		// given — nil config causes isRootKey to fail
		key := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K1", ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		kv := model.NewKeyVersion(tenant.ID, key.ID, 1, nil, nil)
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager:    mgr,
				RootConfig: nil, // nil config
				Registry:   nil,
				Stores:     stores,
			})
		p.Key = &key
		p.KeyVersion = &kv
		kv.ProcessingState = model.KeyVersionActivating

		// when
		or := p.GenerateAndSealLocalSecret(ctx)

		// then
		require.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
		assertKeyState(t, kStore, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
	})

	// ---- nil/empty guards ----

	t.Run("should fail if key is nil", func(t *testing.T) {
		// given
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager:    mgr,
				RootConfig: cfg,
				Registry:   nil,
				Stores:     stores,
			})
		// Key is nil (LoadKeyAndVersions not called)

		// when
		or := p.GenerateAndSealLocalSecret(ctx)

		// then
		require.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
	})

	t.Run("should fail key if key version is nil", func(t *testing.T) {
		// given
		key := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K1", ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager:    mgr,
				RootConfig: cfg,
				Registry:   nil,
				Stores:     stores,
			})
		p.Key = &key // set key but leave KeyVersion nil

		// when
		or := p.GenerateAndSealLocalSecret(ctx)

		// then
		require.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
		assertKeyState(t, kStore, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
	})

	t.Run("should fail key if manager is nil", func(t *testing.T) {
		// given
		key := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K1", ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		kv := model.NewKeyVersion(tenant.ID, key.ID, 1, nil, nil)
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager:    nil, // nil manager
				RootConfig: cfg,
				Registry:   nil,
				Stores:     stores,
			})
		p.Key = &key
		p.KeyVersion = &kv

		// when
		or := p.GenerateAndSealLocalSecret(ctx)

		// then
		require.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
		assertKeyState(t, kStore, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
	})
}

func TestMarkKeyFailed(t *testing.T) {
	db := newRootDB(t)
	tenant := createTenant(t, db)
	kStore := storesql.NewKeyStore(db)
	stores := store.Stores{Keys: kStore, KeyVersions: storesql.NewKeyVersionStore(db), Tenants: storesql.NewTenantStore(db)}

	rootName := "test-root"
	cfg := &config.RootConfig{}

	t.Run("should return OrbitalFail when key is nil", func(t *testing.T) {
		// given
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager:    nil,
				RootConfig: cfg,
				Registry:   nil,
				Stores:     stores,
			})
		// Key is nil (LoadKeyAndVersions not called)

		// when
		or := p.MarkKeyFailed(t.Context(), errors.New("something went wrong"))

		// then
		require.NotNil(t, or)
		assert.Contains(t, or.Error(), orchestrator.ErrInternal.Error()+": key is nil")
		assert.NoError(t, or.CheckRollback())
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
	})

	for _, tc := range []struct {
		status    model.KeyProcessingStatus
		lifecycle model.KeyLifeCycleState
	}{
		{model.KeyProcessingPending, model.KeyLifeCycleActive},
		{model.KeyProcessingRotating, model.KeyLifeCycleActive},
		{model.KeyProcessingPending, model.KeyLifeCycleSuspended},
	} {
		t.Run("should fail "+string(tc.status)+" "+string(tc.lifecycle)+" key", func(t *testing.T) {
			// given
			key := createKey(t, kStore, model.Key{
				TenantID: tenant.ID, Kind: "K0", ManagedBy: rootName,
				LifeCycleState:     tc.lifecycle,
				KeyProcessingState: model.KeyProcessingState{Status: tc.status},
			})
			p := orchestrator.NewKeyOperator(
				orchestrator.KeyOperatorConfig{
					Manager:    nil,
					RootConfig: cfg,
					Registry:   nil,
					Stores:     stores,
				})
			p.Key = &key

			// when
			or := p.MarkKeyFailed(t.Context(), errors.New("seal failed"))

			// then
			require.NotNil(t, or)
			assert.Contains(t, or.Error(), "seal failed")
			assert.NoError(t, or.CheckRollback())
			assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
			assertKeyState(t, kStore, key, model.KeyProcessingFailed, tc.lifecycle)
		})
	}

	t.Run("should return OrbitalContinue when DB update fails", func(t *testing.T) {
		// given
		brokenDB := newRootDB(t)
		brokenTenant := createTenant(t, brokenDB)
		brokenKStore := storesql.NewKeyStore(brokenDB)
		key := createKey(t, brokenKStore, model.Key{
			TenantID: brokenTenant.ID, Kind: "K0", ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})

		_, err := brokenDB.ExecContext(t.Context(), "ALTER TABLE keys RENAME TO keys_hidden")
		require.NoError(t, err)

		brokenStores := store.Stores{Keys: brokenKStore}
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager:    nil,
				RootConfig: cfg,
				Registry:   nil,
				Stores:     brokenStores,
			})
		p.Key = &key

		// when
		or := p.MarkKeyFailed(t.Context(), errors.New("original error"))

		// then
		require.NotNil(t, or)
		assert.Error(t, or.CheckRollback())
		assert.NotContains(t, or.Error(), "original error")
		assertTaskRetry(t, applyResponse(t, or))
	})
}

func TestUpsertRemoteKey(t *testing.T) {
	db := newRootDB(t)
	tenant := createTenant(t, db)
	kStore := storesql.NewKeyStore(db)
	kvStore := storesql.NewKeyVersionStore(db)
	stores := store.Stores{Keys: kStore, KeyVersions: kvStore, Tenants: storesql.NewTenantStore(db)}

	ctx := t.Context()
	rootName := "test-root"
	cfg := &config.RootConfig{
		Name: rootName,
		Hierarchy: spec.KeyHierarchy{
			Name: "test-hierarchy",
			KeySpecs: []spec.KeySpec{
				{Kind: "K0", Role: spec.KeyRoleRoot, Algorithm: cryptor.KeyAlgorithmAES256},
				{Kind: "K1", Role: spec.KeyRoleKek, Algorithm: cryptor.KeyAlgorithmAES256},
				{Kind: "K2", Role: spec.KeyRoleTek, Algorithm: cryptor.KeyAlgorithmAES256},
			},
		},
	}

	// helper: create K0 -> K1 parent chain with key versions, then K2 managed by agent
	createRemoteKeyHierarchy := func(t *testing.T) model.Key {
		t.Helper()
		key0 := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K0", ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
		})
		kv0 := createKeyVersion(t, kvStore, tenant.ID, key0.ID, 100, nil, nil, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionUsable
			kv.LifeCycleState = model.KeyLifeCycleActive
		})
		key1 := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K1", ParentID: new(key0.ID), ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
		})
		createKeyVersion(t, kvStore, tenant.ID, key1.ID, 100, &key0.ID, &kv0.Version, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionUsable
			kv.LifeCycleState = model.KeyLifeCycleActive
		})
		return createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K2", ParentID: new(key1.ID), ManagedBy: "agent-1",
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
	}

	// Upserting key metadata only needs the key itself.
	newProcessor := func(t *testing.T, key model.Key, registry *grpcconn.Registry) *orchestrator.KeyOperator {
		t.Helper()
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				RootConfig: cfg, Registry: registry, Stores: stores,
			})
		p.Key = &key
		return p
	}

	// ---- skip ----

	t.Run("should skip if key is managed by root", func(t *testing.T) {
		// given
		key := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K0", ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		p := newProcessor(t, key, emptyRegistry(t))

		// when
		or := p.UpsertRemoteKey(ctx)

		// then
		assert.Nil(t, or)
	})

	// ---- nil/empty guards ----

	t.Run("should fail if key is nil", func(t *testing.T) {
		// given
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager:    nil,
				RootConfig: cfg,
				Registry:   emptyRegistry(t),
				Stores:     stores,
			})

		// when
		or := p.UpsertRemoteKey(ctx)

		// then
		require.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
	})

	t.Run("should fail key if registry is nil", func(t *testing.T) {
		// given
		key := createRemoteKeyHierarchy(t)
		p := newProcessor(t, key, nil)

		// when
		or := p.UpsertRemoteKey(ctx)

		// then
		require.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
		assertKeyState(t, kStore, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
	})

	t.Run("should fail key if root config is nil", func(t *testing.T) {
		// given
		key := createRemoteKeyHierarchy(t)
		p2 := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager:    nil,
				RootConfig: nil,
				Registry:   emptyRegistry(t),
				Stores:     stores,
			})
		p2.Key = &key

		// when
		or := p2.UpsertRemoteKey(ctx)

		// then
		require.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
		assertKeyState(t, kStore, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
	})

	t.Run("should fail key if root name is empty", func(t *testing.T) {
		// given — empty root name means no key is considered "managed by root",
		// so the agent-managed key proceeds to registry lookup and fails.
		key := createRemoteKeyHierarchy(t)
		p2 := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager:    nil,
				RootConfig: &config.RootConfig{Name: "", Hierarchy: cfg.Hierarchy},
				Registry:   emptyRegistry(t),
				Stores:     stores,
			})
		p2.Key = &key

		// when
		or := p2.UpsertRemoteKey(ctx)

		// then
		require.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
		assertKeyState(t, kStore, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
	})

	// ---- agent not found ----

	t.Run("should fail key if agent is not in registry", func(t *testing.T) {
		// given
		key := createRemoteKeyHierarchy(t)
		p := newProcessor(t, key, emptyRegistry(t))

		// when
		or := p.UpsertRemoteKey(ctx)

		// then
		require.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
		assertKeyState(t, kStore, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
	})

	// ---- upsertRemoteKey ----

	t.Run("should retry if grpc returns a retryable error", func(t *testing.T) {
		// given
		key := createRemoteKeyHierarchy(t)
		agentSrv := startAgentServer(t, nil)
		dropTenantTable(t, agentSrv.db) // generic DB error -> ERROR_CODE_RETRY
		p := newProcessor(t, key, newRegistry(t, "agent-1", agentSrv))

		// when
		or := p.UpsertRemoteKey(ctx)

		// then
		require.NotNil(t, or)
		resp := applyResponse(t, or)
		assert.Equal(t, string(orbital.TaskStatusProcessing), resp.Status)
		assert.Positive(t, resp.ReconcileAfterSec)
		assertKeyState(t, kStore, key, model.KeyProcessingPending, model.KeyLifeCycleActive)
	})

	t.Run("should fail key if grpc returns a non-retryable error", func(t *testing.T) {
		// given
		key := createRemoteKeyHierarchy(t)
		agentSrv := startAgentServer(t, nil) // no tenant seeded -> ErrTenantNotFound -> ERROR_CODE_ABORT
		p := newProcessor(t, key, newRegistry(t, "agent-1", agentSrv))

		// when
		or := p.UpsertRemoteKey(ctx)

		// then
		require.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
		assertKeyState(t, kStore, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
	})

	// ---- happy path ----

	t.Run("should upsert key to agent", func(t *testing.T) {
		// given
		key := createRemoteKeyHierarchy(t)
		agentSrv := startAgentServer(t, nil)
		seedAgentTenant(t, agentSrv.db, tenant.ID)

		p := newProcessor(t, key, newRegistry(t, "agent-1", agentSrv))
		agentKey := *p.Key
		agentKey.KeyProcessingState = model.KeyProcessingState{Status: model.KeyProcessingCompleted}
		require.NoError(t, agentSrv.keyStore.CreateKey(ctx, agentKey))

		// when
		or := p.UpsertRemoteKey(ctx)

		// then
		assert.Nil(t, or)

		// verify agent DB: key upserted
		assertKeyState(t, agentSrv.keyStore, key, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
	})
}

func TestUpsertRemoteKeyVersion(t *testing.T) {
	db := newRootDB(t)
	tenant := createTenant(t, db)
	kStore := storesql.NewKeyStore(db)
	kvStore := storesql.NewKeyVersionStore(db)
	stores := store.Stores{Keys: kStore, KeyVersions: kvStore, Tenants: storesql.NewTenantStore(db)}

	ctx := t.Context()
	rootName := "test-root"
	cfg := &config.RootConfig{
		Name: rootName,
		Hierarchy: spec.KeyHierarchy{
			Name: "test-hierarchy",
			KeySpecs: []spec.KeySpec{
				{Kind: "K0", Role: spec.KeyRoleRoot, Algorithm: cryptor.KeyAlgorithmAES256},
				{Kind: "K1", Role: spec.KeyRoleKek, Algorithm: cryptor.KeyAlgorithmAES256},
				{Kind: "K2", Role: spec.KeyRoleTek, Algorithm: cryptor.KeyAlgorithmAES256},
			},
		},
	}

	// helper: create K0 -> K1 parent chain with key versions, then K2 managed by agent
	createRemoteKeyHierarchy := func(t *testing.T) model.Key {
		t.Helper()
		key0 := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K0", ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
		})
		kv0 := createKeyVersion(t, kvStore, tenant.ID, key0.ID, 100, nil, nil, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionUsable
			kv.LifeCycleState = model.KeyLifeCycleActive
		})
		key1 := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K1", ParentID: new(key0.ID), ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
		})
		createKeyVersion(t, kvStore, tenant.ID, key1.ID, 100, &key0.ID, &kv0.Version, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionUsable
			kv.LifeCycleState = model.KeyLifeCycleActive
		})
		return createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K2", ParentID: new(key1.ID), ManagedBy: "agent-1",
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
	}

	// Seed the target key and version directly.
	newProcessor := func(t *testing.T, key model.Key, registry *grpcconn.Registry) *orchestrator.KeyOperator {
		t.Helper()
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				RootConfig: cfg, Registry: registry, Stores: stores,
			})
		kv := createActivatingVersion(t, kvStore, key)
		p.Key = &key
		p.KeyVersion = &kv
		return p
	}

	// ---- skip ----

	t.Run("should skip if key is managed by root", func(t *testing.T) {
		// given
		key := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K0", ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		p := newProcessor(t, key, emptyRegistry(t))

		// when
		or := p.UpsertRemoteKeyVersion(ctx)

		// then
		assert.Nil(t, or)
	})

	// ---- nil/empty guards ----

	t.Run("should fail if key is nil", func(t *testing.T) {
		// given
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager:    nil,
				RootConfig: cfg,
				Registry:   emptyRegistry(t),
				Stores:     stores,
			})
		p.Key = nil

		// when
		or := p.UpsertRemoteKeyVersion(ctx)

		// then
		require.NotNil(t, or)
		assert.Contains(t, or.Error(), orchestrator.ErrInternal.Error()+": key is nil")
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
	})

	t.Run("should fail key if key version is nil", func(t *testing.T) {
		// given
		key := createRemoteKeyHierarchy(t)
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager:    nil,
				RootConfig: cfg,
				Registry:   emptyRegistry(t),
				Stores:     stores,
			})
		p.Key = &key

		// when
		or := p.UpsertRemoteKeyVersion(ctx)

		// then
		require.NotNil(t, or)
		assert.Contains(t, or.Error(), orchestrator.ErrInternal.Error()+": key version is nil")
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
		assertKeyState(t, kStore, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
	})

	t.Run("should fail key if registry is nil", func(t *testing.T) {
		// given
		key := createRemoteKeyHierarchy(t)
		p := newProcessor(t, key, nil)

		// when
		or := p.UpsertRemoteKeyVersion(ctx)

		// then
		require.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
		assertKeyState(t, kStore, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
	})

	t.Run("should fail key if root config is nil", func(t *testing.T) {
		// given
		key := createRemoteKeyHierarchy(t)
		kv := createActivatingVersion(t, kvStore, key)
		p2 := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager:    nil,
				RootConfig: nil,
				Registry:   emptyRegistry(t),
				Stores:     stores,
			})
		p2.Key = &key
		p2.KeyVersion = &kv

		// when
		or := p2.UpsertRemoteKeyVersion(ctx)

		// then
		require.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
		assertKeyState(t, kStore, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
	})

	t.Run("should fail key if root name is empty", func(t *testing.T) {
		// given — empty root name means no key is considered "managed by root",
		// so the agent-managed key proceeds to registry lookup and fails.
		key := createRemoteKeyHierarchy(t)
		kv := createActivatingVersion(t, kvStore, key)
		p2 := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager:    nil,
				RootConfig: &config.RootConfig{Name: "", Hierarchy: cfg.Hierarchy},
				Registry:   emptyRegistry(t),
				Stores:     stores,
			})
		p2.Key = &key
		p2.KeyVersion = &kv

		// when
		or := p2.UpsertRemoteKeyVersion(ctx)

		// then
		require.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
		assertKeyState(t, kStore, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
	})

	// ---- agent not found ----

	t.Run("should fail key if agent is not in registry", func(t *testing.T) {
		// given
		key := createRemoteKeyHierarchy(t)
		p := newProcessor(t, key, emptyRegistry(t))

		// when
		or := p.UpsertRemoteKeyVersion(ctx)

		// then
		require.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
		assertKeyState(t, kStore, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
	})

	t.Run("should fail key if grpc returns a non-retryable error", func(t *testing.T) {
		// given
		key := createRemoteKeyHierarchy(t)
		agentSrv := startAgentServer(t, nil) // no tenant seeded -> ErrTenantNotFound -> ERROR_CODE_ABORT
		p := newProcessor(t, key, newRegistry(t, "agent-1", agentSrv))

		// when
		or := p.UpsertRemoteKeyVersion(ctx)

		// then
		require.NotNil(t, or)
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
		assertKeyState(t, kStore, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
	})

	// ---- upsertRemoteKeyVersion ----

	t.Run("should retry if grpc returns a retryable error", func(t *testing.T) {
		// given
		key := createRemoteKeyHierarchy(t)
		agentSrv := startAgentServer(t, nil)
		dropTenantTable(t, agentSrv.db) // generic DB error -> ERROR_CODE_RETRY
		p := newProcessor(t, key, newRegistry(t, "agent-1", agentSrv))

		// when
		or := p.UpsertRemoteKeyVersion(ctx)

		// then
		require.NotNil(t, or)
		resp := applyResponse(t, or)
		assert.Equal(t, string(orbital.TaskStatusProcessing), resp.Status)
		assert.Positive(t, resp.ReconcileAfterSec)
		assertKeyState(t, kStore, key, model.KeyProcessingPending, model.KeyLifeCycleActive)
	})

	// ---- happy path ----

	t.Run("should upsert key version to agent", func(t *testing.T) {
		// given
		key := createRemoteKeyHierarchy(t)
		agentSrv := startAgentServer(t, nil)
		seedAgentTenant(t, agentSrv.db, tenant.ID)

		// pre-seed key and KV in agent DB so UpsertKeyVersion takes the update
		// path (skips generateAndSealSecret which needs a non-nil manager)
		p := newProcessor(t, key, newRegistry(t, "agent-1", agentSrv))
		agentKey := *p.Key
		agentKey.KeyProcessingState = model.KeyProcessingState{Status: model.KeyProcessingCompleted}
		require.NoError(t, agentSrv.keyStore.CreateKey(ctx, agentKey))
		createKeyVersion(t, agentSrv.kvStore, key.TenantID, key.ID, p.KeyVersion.Version,
			p.KeyVersion.ParentKeyID, p.KeyVersion.ParentKeyVersion, func(kv *model.KeyVersion) {
				kv.ProcessingState = model.KeyVersionResealing
				kv.LifeCycleState = model.KeyLifeCycleSuspended
			})

		// when
		or := p.UpsertRemoteKeyVersion(ctx)

		// then
		assert.Nil(t, or)

		// verify agent DB: key version updated
		agentKVs, err := agentSrv.kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID: key.TenantID, KeyID: key.ID,
		})
		require.NoError(t, err)
		require.Len(t, agentKVs.KeyVersions, 1)
		assert.Equal(t, p.KeyVersion.Version, agentKVs.KeyVersions[0].Version)
		assert.Equal(t, p.KeyVersion.Revision, agentKVs.KeyVersions[0].Revision)
		assert.Equal(t, model.KeyVersionUsable, agentKVs.KeyVersions[0].ProcessingState)
		assert.Equal(t, model.KeyLifeCycleActive, agentKVs.KeyVersions[0].LifeCycleState)
	})
}

func TestMarkKeyCompleted(t *testing.T) {
	db := newRootDB(t)
	tenant := createTenant(t, db)
	kStore := storesql.NewKeyStore(db)
	stores := store.Stores{Keys: kStore, KeyVersions: storesql.NewKeyVersionStore(db), Tenants: storesql.NewTenantStore(db)}

	rootName := "test-root"
	cfg := &config.RootConfig{}

	t.Run("should return OrbitalFail when key is nil", func(t *testing.T) {
		// given
		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager:    nil,
				RootConfig: cfg,
				Registry:   nil,
				Stores:     stores,
			})

		// when
		or := p.MarkKeyCompleted(t.Context())

		// then
		require.NotNil(t, or)
		assert.Contains(t, or.Error(), orchestrator.ErrInternal.Error()+": key is nil")
		assert.NoError(t, or.CheckRollback())
		assert.Equal(t, string(orbital.TaskStatusFailed), applyResponse(t, or).Status)
	})

	for _, tc := range []struct {
		status    model.KeyProcessingStatus
		lifecycle model.KeyLifeCycleState
	}{
		{model.KeyProcessingPending, model.KeyLifeCycleActive},
		{model.KeyProcessingRotating, model.KeyLifeCycleActive},
		{model.KeyProcessingPending, model.KeyLifeCycleSuspended},
	} {
		t.Run("should complete "+string(tc.status)+" "+string(tc.lifecycle)+" key", func(t *testing.T) {
			// given
			key := createKey(t, kStore, model.Key{
				TenantID: tenant.ID, Kind: "K0", ManagedBy: rootName,
				LifeCycleState:     tc.lifecycle,
				KeyProcessingState: model.KeyProcessingState{Status: tc.status},
			})
			p := orchestrator.NewKeyOperator(
				orchestrator.KeyOperatorConfig{
					Manager:    nil,
					RootConfig: cfg,
					Registry:   nil,
					Stores:     stores,
				})
			p.Key = &key

			// when
			or := p.MarkKeyCompleted(t.Context())

			// then
			assert.Nil(t, or)
			assertKeyState(t, kStore, key, model.KeyProcessingCompleted, tc.lifecycle)
		})
	}

	t.Run("should return OrbitalContinue when DB update fails", func(t *testing.T) {
		// given
		brokenDB := newRootDB(t)
		brokenTenant := createTenant(t, brokenDB)
		brokenKStore := storesql.NewKeyStore(brokenDB)
		key := createKey(t, brokenKStore, model.Key{
			TenantID: brokenTenant.ID, Kind: "K0", ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})

		_, err := brokenDB.ExecContext(t.Context(), "ALTER TABLE keys RENAME TO keys_hidden")
		require.NoError(t, err)

		p := orchestrator.NewKeyOperator(
			orchestrator.KeyOperatorConfig{
				Manager: nil, RootConfig: cfg, Registry: nil, Stores: store.Stores{Keys: brokenKStore},
			})
		p.Key = &key

		// when
		or := p.MarkKeyCompleted(t.Context())

		// then
		require.NotNil(t, or)
		assert.Error(t, or.CheckRollback())
		assertTaskRetry(t, applyResponse(t, or))
	})
}

func TestExecuteKeyOperator(t *testing.T) {
	p := orchestrator.NewKeyOperator(orchestrator.KeyOperatorConfig{})

	// helper: run Execute inside an orbital handler and return the task response.
	executeWith := func(t *testing.T, pipeline orchestrator.OperatorPipelineFunc) (orbital.TaskResponse, error) {
		t.Helper()
		var execErr error
		resp := orbital.ExecuteHandler(t.Context(), orbital.HandlerFunc(
			func(ctx context.Context, _ orbital.HandlerRequest, r *orbital.HandlerResponse) {
				if result := p.Execute(ctx, pipeline); result != nil {
					execErr = result.CheckRollback()
					result.Apply(r)
				} else {
					r.Complete()
				}
			},
		), orbital.TaskRequest{TaskID: uuid.New(), Type: "test"})
		return resp, execErr
	}

	t.Run("should complete when all steps succeed", func(t *testing.T) {
		// given
		var called []int
		pipeline := func(_ *orchestrator.KeyOperator) []orchestrator.OperatorStepFunc {
			return []orchestrator.OperatorStepFunc{
				func(_ context.Context) *orchestrator.OrbitalOperatorError { called = append(called, 1); return nil },
				func(_ context.Context) *orchestrator.OrbitalOperatorError { called = append(called, 2); return nil },
				func(_ context.Context) *orchestrator.OrbitalOperatorError { called = append(called, 3); return nil },
			}
		}

		// when
		resp, err := executeWith(t, pipeline)

		// then
		require.NoError(t, err)
		assert.Equal(t, string(orbital.TaskStatusDone), resp.Status)
		assert.Equal(t, []int{1, 2, 3}, called)
	})

	t.Run("should fail when pipelineFunc is nil", func(t *testing.T) {
		// given
		// when
		resp, err := executeWith(t, nil)

		// then
		require.NoError(t, err)
		assert.Equal(t, string(orbital.TaskStatusFailed), resp.Status)
	})

	t.Run("should complete with empty pipeline", func(t *testing.T) {
		// given
		pipeline := func(_ *orchestrator.KeyOperator) []orchestrator.OperatorStepFunc {
			return nil
		}

		// when
		resp, err := executeWith(t, pipeline)

		// then
		require.NoError(t, err)
		assert.Equal(t, string(orbital.TaskStatusDone), resp.Status)
	})

	t.Run("should fail when first step returns OrbitalFail", func(t *testing.T) {
		// given
		var called []int
		pipeline := func(_ *orchestrator.KeyOperator) []orchestrator.OperatorStepFunc {
			return []orchestrator.OperatorStepFunc{
				func(_ context.Context) *orchestrator.OrbitalOperatorError {
					called = append(called, 1)
					return orchestrator.OrbitalFail(errors.New("step 1 failed"))
				},
				func(_ context.Context) *orchestrator.OrbitalOperatorError { called = append(called, 2); return nil },
			}
		}

		// when
		resp, err := executeWith(t, pipeline)

		// then
		require.NoError(t, err) // Persist the failed state.
		assert.Equal(t, string(orbital.TaskStatusFailed), resp.Status)
		assert.Equal(t, []int{1}, called, "second step should not run")
	})

	t.Run("should retry when middle step returns OrbitalContinue", func(t *testing.T) {
		// given
		var called []int
		pipeline := func(_ *orchestrator.KeyOperator) []orchestrator.OperatorStepFunc {
			return []orchestrator.OperatorStepFunc{
				func(_ context.Context) *orchestrator.OrbitalOperatorError { called = append(called, 1); return nil },
				func(_ context.Context) *orchestrator.OrbitalOperatorError {
					called = append(called, 2)
					return orchestrator.OrbitalContinue(errors.New("transient"))
				},
				func(_ context.Context) *orchestrator.OrbitalOperatorError { called = append(called, 3); return nil },
			}
		}

		// when
		resp, err := executeWith(t, pipeline)

		// then
		require.Error(t, err) // Roll back the failed attempt.
		assert.Equal(t, string(orbital.TaskStatusProcessing), resp.Status)
		assert.Positive(t, resp.ReconcileAfterSec)
		assert.Equal(t, []int{1, 2}, called, "third step should not run")
	})
}

func TestPositiveStateInt(t *testing.T) {
	limit := math.Ldexp(1, strconv.IntSize-1)
	largestFloatInt := math.Trunc(math.Nextafter(limit, 0))
	for _, tc := range []struct {
		name  string
		value any
		want  int // Zero indicates an invalid value.
	}{
		{name: "integer", value: 1, want: 1},
		{name: "maximum integer", value: math.MaxInt, want: math.MaxInt},
		{name: "JSON number", value: float64(2), want: 2},
		{name: "largest valid float", value: largestFloatInt, want: int(largestFloatInt)},
		{name: "integer zero", value: 0},
		{name: "negative integer", value: -1},
		{name: "float zero", value: float64(0)},
		{name: "negative float", value: float64(-1)},
		{name: "fraction", value: 1.5},
		{name: "overflow boundary", value: limit},
		{name: "overflow", value: 1e30},
		{name: "NaN", value: math.NaN()},
		{name: "positive infinity", value: math.Inf(1)},
		{name: "negative infinity", value: math.Inf(-1)},
		{name: "string", value: "1"},
		{name: "boolean", value: true},
		{name: "nil", value: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := orchestrator.PositiveStateInt(tc.value)
			if tc.want == 0 {
				require.ErrorIs(t, err, orchestrator.ErrInternal)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestLoadTargetKeyVersion(t *testing.T) {
	t.Run("should fail if key is nil", func(t *testing.T) {
		p := orchestrator.NewKeyOperator(orchestrator.KeyOperatorConfig{})

		or := p.LoadTargetKeyVersion(t.Context())

		require.NotNil(t, or)
		assertTaskFailed(t, applyResponse(t, or))
	})

	t.Run("should fail if working state is nil", func(t *testing.T) {
		env := newTaskTestEnv(t)
		key := createKey(t, env.rootKs, model.Key{TenantID: env.tenant.ID, Kind: "K0"})
		p := newTestKeyOperator(env, key, nil)

		or := p.LoadTargetKeyVersion(t.Context())

		require.NotNil(t, or)
		assertTaskFailed(t, applyResponse(t, or))
	})

	t.Run("should retry on database error", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		p := newTestKeyOperator(env, pc.key1, targetWorkingState(pc.kv1))
		dropKeyVersionsTable(t, env.rootDB)

		or := p.LoadTargetKeyVersion(t.Context())

		require.NotNil(t, or)
		assertTaskRetry(t, applyResponse(t, or))
		require.Error(t, or.CheckRollback())
	})
	for _, processing := range []model.KeyVersionProcessingState{model.KeyVersionActivating, model.KeyVersionUsable} {
		t.Run("should load exact "+string(processing)+" revision", func(t *testing.T) {
			env := newTaskTestEnv(t)
			key := createKey(t, env.rootKs, model.Key{TenantID: env.tenant.ID, Kind: "K0"})
			createKeyVersion(t, env.rootKvs, key.TenantID, key.ID, 2, nil, nil)
			kv := createKeyVersion(t, env.rootKvs, key.TenantID, key.ID, 1, nil, nil, func(kv *model.KeyVersion) {
				kv.Revision = 2
				kv.ProcessingState = processing
			})
			p := newTestKeyOperator(env, key, targetWorkingState(kv))

			or := p.LoadTargetKeyVersion(t.Context())

			require.Nil(t, or)
			require.NotNil(t, p.KeyVersion)
			assert.Equal(t, kv, *p.KeyVersion)
		})
	}

	t.Run("should load target from JSON working state", func(t *testing.T) {
		env := newTaskTestEnv(t)
		key := createKey(t, env.rootKs, model.Key{TenantID: env.tenant.ID, Kind: "K0"})
		kv := createKeyVersion(t, env.rootKvs, key.TenantID, key.ID, 1, nil, nil, func(kv *model.KeyVersion) {
			kv.Revision = 2
			kv.ProcessingState = model.KeyVersionActivating
		})
		var values map[string]any
		require.NoError(t, json.Unmarshal([]byte(`{"target_version":1,"target_revision":2}`), &values))
		state := &orbital.WorkingState{}
		for key, value := range values {
			state.Set(key, value)
		}
		p := newTestKeyOperator(env, key, state)

		require.Nil(t, p.LoadTargetKeyVersion(t.Context()))
		require.NotNil(t, p.KeyVersion)
		assert.Equal(t, kv, *p.KeyVersion)
	})

	for _, exists := range []bool{false, true} {
		name := "should reject missing revision"
		if exists {
			name = "should reject resealing revision"
		}
		t.Run(name, func(t *testing.T) {
			env, pc := newPublicationEnv(t)
			child := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, rootName, model.KeyLifeCycleActive)
			kv := model.NewKeyVersion(child.TenantID, child.ID, 1, &pc.key1.ID, &pc.kv1.Version)
			kv.Revision = 2
			kv.ProcessingState = model.KeyVersionResealing
			if exists {
				_, err := env.rootKvs.CreateKeyVersion(t.Context(), store.CreateKeyVersionQuery{KeyVersion: kv})
				require.NoError(t, err)
			}
			p := newTestKeyOperator(env, child, targetWorkingState(kv))

			or := p.LoadTargetKeyVersion(t.Context())

			require.NotNil(t, or)
			assertTaskFailed(t, applyResponse(t, or))
			assert.Nil(t, p.KeyVersion)
			assertKeyState(t, env.rootKs, child, model.KeyProcessingFailed, model.KeyLifeCycleActive)

			result, err := env.rootKvs.GetKeyVersion(t.Context(), store.GetKeyVersionQuery{
				TenantID: child.TenantID, KeyID: child.ID, Version: 1, Revision: 2,
			})
			if exists {
				require.NoError(t, err)
				assert.Equal(t, model.KeyVersionResealing, result.KeyVersion.ProcessingState)
			} else {
				require.ErrorIs(t, err, store.ErrKeyVersionNotFound)
			}
		})
	}

	for _, checkpoint := range []string{
		`{}`,
		`{"target_version":1}`,
		`{"target_revision":1}`,
		`{"target_version":null,"target_revision":1}`,
		`{"target_version":1,"target_revision":null}`,
		`{"target_version":0,"target_revision":1}`,
		`{"target_version":1,"target_revision":-1}`,
		`{"target_version":1.5,"target_revision":1}`,
		`{"target_version":1,"target_revision":1.5}`,
		`{"target_version":1e30,"target_revision":1}`,
		`{"target_version":1,"target_revision":1e30}`,
		`{"target_version":"1","target_revision":1}`,
	} {
		t.Run("should reject invalid identity "+checkpoint, func(t *testing.T) {
			env, pc := newPublicationEnv(t)
			child := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, rootName, model.KeyLifeCycleActive)
			var values map[string]any
			require.NoError(t, json.Unmarshal([]byte(checkpoint), &values))
			state := &orbital.WorkingState{}
			for key, value := range values {
				state.Set(key, value)
			}
			p := newTestKeyOperator(env, child, state)

			or := p.LoadTargetKeyVersion(t.Context())

			require.NotNil(t, or)
			assertTaskFailed(t, applyResponse(t, or))
			assert.Nil(t, p.KeyVersion)
			versions, err := env.rootKvs.ListKeyVersions(t.Context(), store.ListKeyVersionsQuery{
				TenantID: child.TenantID, KeyID: child.ID,
			})
			require.NoError(t, err)
			assert.Empty(t, versions.KeyVersions)
		})
	}
}

func TestMarkKeyVersionUsable(t *testing.T) {
	for _, tc := range []struct {
		name       string
		keyVersion *model.KeyVersion
		wantError  string
	}{
		{name: "missing key and version", wantError: "key is nil"},
		{name: "missing key", keyVersion: &model.KeyVersion{}, wantError: "key is nil"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := orchestrator.NewKeyOperator(orchestrator.KeyOperatorConfig{})
			p.KeyVersion = tc.keyVersion

			or := p.MarkKeyVersionUsable(t.Context())

			require.NotNil(t, or)
			assert.Contains(t, or.Error(), orchestrator.ErrInternal.Error()+": "+tc.wantError)
			assertTaskFailed(t, applyResponse(t, or))
		})
	}

	t.Run("should fail key if key version is nil", func(t *testing.T) {
		env := newTaskTestEnv(t)
		key := createKey(t, env.rootKs, model.Key{
			TenantID: env.tenant.ID, Kind: "K0", LifeCycleState: model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		p := newTestKeyOperator(env, key, nil)

		or := p.MarkKeyVersionUsable(t.Context())

		require.NotNil(t, or)
		assert.Contains(t, or.Error(), orchestrator.ErrInternal.Error()+": key version is nil")
		assertTaskFailed(t, applyResponse(t, or))
		require.NoError(t, or.CheckRollback())
		assertKeyState(t, env.rootKs, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
	})

	for _, processing := range []model.KeyVersionProcessingState{model.KeyVersionActivating, model.KeyVersionUsable} {
		t.Run("should mark "+string(processing)+" target usable with key lifecycle", func(t *testing.T) {
			// given
			env := newTaskTestEnv(t)
			key := createKey(t, env.rootKs, model.Key{
				TenantID: env.tenant.ID, Kind: "K0", LifeCycleState: model.KeyLifeCycleActive,
			})
			old := createKeyVersion(t, env.rootKvs, key.TenantID, key.ID, 1, nil, nil)
			kv := createKeyVersion(t, env.rootKvs, key.TenantID, key.ID, 1, nil, nil, func(kv *model.KeyVersion) {
				kv.Revision = 2
				kv.ProcessingState = processing
				kv.LifeCycleState = model.KeyLifeCycleSuspended
			})
			p := newTestKeyOperator(env, key, nil)
			p.KeyVersion = &kv

			// when
			or := p.MarkKeyVersionUsable(t.Context())

			// then
			require.Nil(t, or)
			got := getKeyVersion(t, env.rootKvs, key, 1, 2)
			assert.Equal(t, model.KeyVersionUsable, got.ProcessingState)
			assert.Equal(t, key.LifeCycleState, got.LifeCycleState)
			assert.Equal(t, old, getKeyVersion(t, env.rootKvs, key, 1, 1))
		})
	}

	t.Run("should retry on database error", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		p := newTestKeyOperator(env, pc.key1, nil)
		p.KeyVersion = &pc.kv1
		dropKeyVersionsTable(t, env.rootDB)

		or := p.MarkKeyVersionUsable(t.Context())

		require.NotNil(t, or)
		assertTaskRetry(t, applyResponse(t, or))
		require.Error(t, or.CheckRollback())
	})
}

type staleKeyVersionsStore struct {
	store.KeyVersion

	versions []model.KeyVersion
}

func (s staleKeyVersionsStore) ListStaleKeyVersions(context.Context, store.ListStaleKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
	return store.ListKeyVersionsResult{KeyVersions: s.versions}, nil
}

func TestReconcileKeySealing(t *testing.T) {
	t.Run("should finish when there are no stale versions", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		p := newTestKeyOperator(env, pc.key1, nil)

		or := p.ReconcileKeySealing(t.Context())

		require.Nil(t, or)
		assertVersionCount(t, env.rootKvs, pc.key1, 1)
	})

	t.Run("should plan a successor revision without changing material", func(t *testing.T) {
		// given
		env, pc := newPublicationEnv(t)
		key := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, rootName, model.KeyLifeCycleActive)
		old := createMaterialVersion(t, env, key, 1, pc.kv1)
		want := material(t, env.mgr, key, 1)
		parent := createMaterialVersion(t, env, pc.key1, pc.kv1.Version+1, pc.kv0)
		p := newTestKeyOperator(env, key, nil)

		// when
		or := p.ReconcileKeySealing(t.Context())

		// then
		require.NotNil(t, or)
		assertTaskRetry(t, applyResponse(t, or))
		require.NoError(t, or.CheckRollback()) // Persist the plan before materializing it.
		planned := getKeyVersion(t, env.rootKvs, key, 1, 2)
		assert.Equal(t, model.KeyVersionResealing, planned.ProcessingState)
		assert.Equal(t, &parent.Version, planned.ParentKeyVersion)
		assert.Equal(t, old.Labels, planned.Labels)
		assert.Equal(t, old, getKeyVersion(t, env.rootKvs, key, 1, 1))
		assert.Equal(t, want, material(t, env.mgr, key, 1))
	})

	t.Run("should reseal a key version using a persisted plan", func(t *testing.T) {
		// given
		env, pc := newPublicationEnv(t)
		key := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, rootName, model.KeyLifeCycleActive)
		createMaterialVersion(t, env, key, 1, pc.kv1)
		want := material(t, env.mgr, key, 1)
		parent := createMaterialVersion(t, env, pc.key1, pc.kv1.Version+1, pc.kv0)
		createKeyVersion(t, env.rootKvs, key.TenantID, key.ID, 1, &pc.key1.ID, &parent.Version, func(kv *model.KeyVersion) {
			kv.Revision = 2
			kv.ProcessingState = model.KeyVersionResealing
		})
		p := newTestKeyOperator(env, key, nil)

		// when
		or := p.ReconcileKeySealing(t.Context())

		// then
		require.NotNil(t, or)
		assertTaskRetry(t, applyResponse(t, or))
		require.NoError(t, or.CheckRollback())
		assert.Equal(t, model.KeyVersionUsable, getKeyVersion(t, env.rootKvs, key, 1, 2).ProcessingState)
		assert.Equal(t, want, material(t, env.mgr, key, 1))
		assertVersionCount(t, env.rootKvs, key, 2)
	})

	t.Run("should retry without creating a revision when stale version has no parent key ID", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		stale := pc.kv1
		stale.ParentKeyID = nil
		// SQL discovery excludes missing parents; inject a malformed result to exercise the guard.
		p := orchestrator.NewKeyOperator(orchestrator.KeyOperatorConfig{
			Stores: store.Stores{
				Keys: env.rootKs,
				KeyVersions: staleKeyVersionsStore{
					KeyVersion: env.rootKvs,
					versions:   []model.KeyVersion{stale},
				},
			},
		})
		p.Key = &pc.key1

		or := p.ReconcileKeySealing(t.Context())

		require.NotNil(t, or)
		assertTaskRetry(t, applyResponse(t, or))
		assert.ErrorIs(t, or.CheckRollback(), keyprocessor.ErrInvalidResealRequest)
		assert.Contains(t, or.Error(), "missing parent key ID")
		assertVersionCount(t, env.rootKvs, pc.key1, 1)
		assert.Equal(t, pc.kv1, getKeyVersion(t, env.rootKvs, pc.key1, pc.kv1.Version, pc.kv1.Revision))
	})

	t.Run("should retry when resealing material fails", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		key := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, rootName, model.KeyLifeCycleActive)
		// Seed metadata only: the old vault material is missing.
		createKeyVersion(t, env.rootKvs, key.TenantID, key.ID, 1, &pc.key1.ID, &pc.kv1.Version)
		parent := createMaterialVersion(t, env, pc.key1, pc.kv1.Version+1, pc.kv0)
		createKeyVersion(t, env.rootKvs, key.TenantID, key.ID, 1, &pc.key1.ID, &parent.Version, func(kv *model.KeyVersion) {
			kv.Revision = 2
			kv.ProcessingState = model.KeyVersionResealing
		})
		p := newTestKeyOperator(env, key, nil)

		or := p.ReconcileKeySealing(t.Context())

		require.NotNil(t, or)
		assertTaskRetry(t, applyResponse(t, or))
		require.Error(t, or.CheckRollback())
		assert.Equal(t, model.KeyVersionResealing, getKeyVersion(t, env.rootKvs, key, 1, 2).ProcessingState)
	})

	t.Run("should retry on discovery error", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		p := newTestKeyOperator(env, pc.key1, nil)
		dropKeyVersionsTable(t, env.rootDB)

		or := p.ReconcileKeySealing(t.Context())

		require.NotNil(t, or)
		assertTaskRetry(t, applyResponse(t, or))
		require.Error(t, or.CheckRollback())
	})
}

func TestReconcileChildSealing(t *testing.T) {
	t.Run("should finish when there are no stale children", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		p := newTestKeyOperator(env, pc.key1, nil)

		or := p.ReconcileChildSealing(t.Context())

		require.Nil(t, or)
	})

	t.Run("should plan retained versions of suspended children", func(t *testing.T) {
		// given
		env, pc := newPublicationEnv(t)
		child := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, rootName, model.KeyLifeCycleSuspended)
		for _, version := range []int{1, 2} {
			createKeyVersion(t, env.rootKvs, child.TenantID, child.ID, version, &pc.key1.ID, &pc.kv1.Version)
		}
		parent := createMaterialVersion(t, env, pc.key1, pc.kv1.Version+1, pc.kv0)
		p := newTestKeyOperator(env, pc.key1, nil)

		// when
		or := p.ReconcileChildSealing(t.Context())

		// then
		require.NotNil(t, or)
		assertTaskRetry(t, applyResponse(t, or))
		require.NoError(t, or.CheckRollback())
		for _, version := range []int{1, 2} {
			kv := getKeyVersion(t, env.rootKvs, child, version, 2)
			assert.Equal(t, model.KeyVersionResealing, kv.ProcessingState)
			assert.Equal(t, model.KeyLifeCycleSuspended, kv.LifeCycleState)
			assert.Equal(t, &parent.Version, kv.ParentKeyVersion)
		}
		assertVersionCount(t, env.rootKvs, child, 4)
	})

	t.Run("should reseal a child version preserving material", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		child := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, rootName, model.KeyLifeCycleActive)
		createMaterialVersion(t, env, child, 1, pc.kv1)
		want := material(t, env.mgr, child, 1)
		parent := createMaterialVersion(t, env, pc.key1, pc.kv1.Version+1, pc.kv0)
		createKeyVersion(t, env.rootKvs, child.TenantID, child.ID, 1, &pc.key1.ID, &parent.Version, func(kv *model.KeyVersion) {
			kv.Revision = 2
			kv.ProcessingState = model.KeyVersionResealing
		})
		p := newTestKeyOperator(env, pc.key1, nil)

		or := p.ReconcileChildSealing(t.Context())

		require.NotNil(t, or)
		require.NoError(t, or.CheckRollback())
		assertTaskRetry(t, applyResponse(t, or))
		assert.Equal(t, model.KeyVersionUsable, getKeyVersion(t, env.rootKvs, child, 1, 2).ProcessingState)
		assert.Equal(t, want, material(t, env.mgr, child, 1))
	})

	t.Run("should retry unsupported remote resealing", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		child := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, "agent-1", model.KeyLifeCycleActive)
		createKeyVersion(t, env.rootKvs, child.TenantID, child.ID, 1, &pc.key1.ID, &pc.kv1.Version)
		parent := createMaterialVersion(t, env, pc.key1, pc.kv1.Version+1, pc.kv0)
		createKeyVersion(t, env.rootKvs, child.TenantID, child.ID, 1, &pc.key1.ID, &parent.Version, func(kv *model.KeyVersion) {
			kv.Revision = 2
			kv.ProcessingState = model.KeyVersionResealing
		})
		p := newTestKeyOperator(env, pc.key1, nil)

		or := p.ReconcileChildSealing(t.Context())

		require.NotNil(t, or)
		assertTaskRetry(t, applyResponse(t, or))
		require.Error(t, or.CheckRollback())
		assert.Equal(t, model.KeyVersionResealing, getKeyVersion(t, env.rootKvs, child, 1, 2).ProcessingState)
	})

	t.Run("should retry on discovery error", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		p := newTestKeyOperator(env, pc.key1, nil)
		dropKeyVersionsTable(t, env.rootDB)

		or := p.ReconcileChildSealing(t.Context())

		require.NotNil(t, or)
		assertTaskRetry(t, applyResponse(t, or))
		require.Error(t, or.CheckRollback())
	})
}
