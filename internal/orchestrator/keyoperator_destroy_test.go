package orchestrator_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openkcm/krypton/internal/config"
	"github.com/openkcm/krypton/internal/cryptor"
	"github.com/openkcm/krypton/internal/keyprocessor"
	"github.com/openkcm/krypton/internal/orchestrator"
	"github.com/openkcm/krypton/internal/spec"
	"github.com/openkcm/krypton/pkg/model"
	"github.com/openkcm/krypton/pkg/store"
	storesql "github.com/openkcm/krypton/pkg/store/sql"
)

// fakeListKeyVersionsStore wraps a real KeyVersion store but overrides
// ListKeyVersions to return injected versions. UpdateKeyVersionStates
// still hits the real DB, so a mismatch between the injected list and
// the actual rows causes the update to fail.
type fakeListKeyVersionsStore struct {
	store.KeyVersion

	versions []model.KeyVersion
}

func (s fakeListKeyVersionsStore) ListKeyVersions(context.Context, store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
	return store.ListKeyVersionsResult{KeyVersions: s.versions}, nil
}

func TestMarkKeyVersionsDestroying(t *testing.T) {
	// given
	env := newTaskTestEnv(t)

	t.Run("should fail if key is nil", func(t *testing.T) {
		// given
		p := orchestrator.NewKeyOperator(orchestrator.KeyOperatorConfig{})

		// when
		or := p.MarkKeyVersionsDestroying(t.Context())

		// then
		require.NotNil(t, or)
		assert.Contains(t, or.Error(), orchestrator.ErrInternal.Error()+": key is nil")
		assertTaskFailed(t, applyResponse(t, or))
	})

	t.Run("should return nil when no versions exist", func(t *testing.T) {
		// given
		key := createKey(t, env.rootKs, model.Key{
			TenantID: env.tenant.ID, Kind: "K0", LifeCycleState: model.KeyLifeCycleDestroyed,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		p := newTestKeyOperator(env, key)

		// when
		or := p.MarkKeyVersionsDestroying(t.Context())

		// then
		assert.Nil(t, or)
	})

	t.Run("should update key version states", func(t *testing.T) {
		// given
		type expectedStates struct {
			lifeCycle       model.KeyLifeCycleState
			processingState model.KeyVersionProcessingState
		}
		for _, tt := range []struct {
			name          string
			keyVersionFns []func(kv *model.KeyVersion)
			expStates     []expectedStates
			wantNil       bool
		}{
			{
				name: "should mark all non-destroyed versions as destroying",
				keyVersionFns: []func(kv *model.KeyVersion){
					func(kv *model.KeyVersion) {
						kv.Version = 1
						kv.Revision = 1
						kv.ProcessingState = model.KeyVersionUsable
						kv.LifeCycleState = model.KeyLifeCycleActive
					},
					func(kv *model.KeyVersion) {
						kv.Version = 2
						kv.Revision = 1
						kv.ProcessingState = model.KeyVersionResealing
						kv.LifeCycleState = model.KeyLifeCycleActive
					},
					func(kv *model.KeyVersion) {
						kv.Version = 2
						kv.Revision = 3
						kv.ProcessingState = model.KeyVersionActivating
						kv.LifeCycleState = model.KeyLifeCycleActive
					},
					func(kv *model.KeyVersion) {
						kv.Version = 2
						kv.Revision = 4
						kv.ProcessingState = model.KeyVersionDestroyFailed
						kv.LifeCycleState = model.KeyLifeCycleActive
					},
				},
				expStates: []expectedStates{
					{lifeCycle: model.KeyLifeCycleDestroyed, processingState: model.KeyVersionDestroying},
					{lifeCycle: model.KeyLifeCycleDestroyed, processingState: model.KeyVersionDestroying},
					{lifeCycle: model.KeyLifeCycleDestroyed, processingState: model.KeyVersionDestroying},
					{lifeCycle: model.KeyLifeCycleDestroyed, processingState: model.KeyVersionDestroying},
				},
			},
			{
				name: "should skip already destroyed versions",
				keyVersionFns: []func(kv *model.KeyVersion){
					func(kv *model.KeyVersion) {
						kv.Version = 1
						kv.Revision = 1
						kv.ProcessingState = model.KeyVersionDestroyed
						kv.LifeCycleState = model.KeyLifeCycleDestroyed
					},
				},
				expStates: []expectedStates{
					{lifeCycle: model.KeyLifeCycleDestroyed, processingState: model.KeyVersionDestroyed},
				},
				wantNil: true,
			},
			{
				name: "should skip already destroying versions",
				keyVersionFns: []func(kv *model.KeyVersion){
					func(kv *model.KeyVersion) {
						kv.Version = 1
						kv.Revision = 1
						kv.ProcessingState = model.KeyVersionDestroying
						kv.LifeCycleState = model.KeyLifeCycleDestroyed
					},
				},
				expStates: []expectedStates{
					{lifeCycle: model.KeyLifeCycleDestroyed, processingState: model.KeyVersionDestroying},
				},
				wantNil: true,
			},
			{
				name: "should mark only eligible versions when mixed with already destroyed",
				keyVersionFns: []func(kv *model.KeyVersion){
					func(kv *model.KeyVersion) {
						kv.Version = 1
						kv.Revision = 1
						kv.ProcessingState = model.KeyVersionDestroyed
						kv.LifeCycleState = model.KeyLifeCycleDestroyed
					},
					func(kv *model.KeyVersion) {
						kv.Version = 2
						kv.Revision = 1
						kv.ProcessingState = model.KeyVersionUsable
						kv.LifeCycleState = model.KeyLifeCycleActive
					},
				},
				expStates: []expectedStates{
					{lifeCycle: model.KeyLifeCycleDestroyed, processingState: model.KeyVersionDestroyed},
					{lifeCycle: model.KeyLifeCycleDestroyed, processingState: model.KeyVersionDestroying},
				},
			},
			{
				name: "should mark only eligible versions when mixed with already destroying",
				keyVersionFns: []func(kv *model.KeyVersion){
					func(kv *model.KeyVersion) {
						kv.Version = 1
						kv.Revision = 1
						kv.ProcessingState = model.KeyVersionDestroying
						kv.LifeCycleState = model.KeyLifeCycleDestroyed
					},
					func(kv *model.KeyVersion) {
						kv.Version = 2
						kv.Revision = 1
						kv.ProcessingState = model.KeyVersionActivating
						kv.LifeCycleState = model.KeyLifeCycleActive
					},
				},
				expStates: []expectedStates{
					{lifeCycle: model.KeyLifeCycleDestroyed, processingState: model.KeyVersionDestroying},
					{lifeCycle: model.KeyLifeCycleDestroyed, processingState: model.KeyVersionDestroying},
				},
			},
		} {
			t.Run(tt.name, func(t *testing.T) {
				// given
				key := createKey(t, env.rootKs, model.Key{
					TenantID:           env.tenant.ID,
					Kind:               "K0",
					LifeCycleState:     model.KeyLifeCycleDestroyed,
					KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
				})

				// version/revision are set by the keyVersionFn to allow non-sequential values.
				preProcessedKvs := make([]model.KeyVersion, 0, len(tt.keyVersionFns))
				for _, keyVersionFn := range tt.keyVersionFns {
					preProcessedKvs = append(preProcessedKvs, createKeyVersion(
						t, env.rootKvs, key.TenantID, key.ID, 0, nil, nil, keyVersionFn))
				}

				p := newTestKeyOperator(env, key)

				// when
				or := p.MarkKeyVersionsDestroying(t.Context())

				// then
				if tt.wantNil {
					assert.Nil(t, or)
				} else {
					require.NotNil(t, or)
					assertCommitAndRetryStage(t, applyResponse(t, or))
					require.NoError(t, or.CheckRollback())
				}

				require.Len(t, tt.expStates, len(preProcessedKvs))

				for i, kv := range preProcessedKvs {
					kv := getKeyVersion(t, env.rootKvs, key, kv.Version, kv.Revision)
					assert.Equal(t, tt.expStates[i].processingState, kv.ProcessingState)
					assert.Equal(t, tt.expStates[i].lifeCycle, kv.LifeCycleState)
				}
			})
		}
	})

	t.Run("should drain 33 versions across three batched calls", func(t *testing.T) {
		// given
		// batchSize is 32, so 33 eligible versions require:
		//   call 1 → marks 32, returns OrbitalContinue
		//   call 2 → marks  1, returns OrbitalContinue
		//   call 3 → finds  0, returns nil
		key := createKey(t, env.rootKs, model.Key{
			TenantID: env.tenant.ID, Kind: "K0", LifeCycleState: model.KeyLifeCycleDestroyed,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		const totalVersions = 33
		for v := 1; v <= totalVersions; v++ {
			createKeyVersion(t, env.rootKvs, key.TenantID, key.ID, v, nil, nil, func(kv *model.KeyVersion) {
				kv.ProcessingState = model.KeyVersionUsable
				kv.LifeCycleState = model.KeyLifeCycleActive
			})
		}
		p := newTestKeyOperator(env, key)
		ctx := t.Context()

		// when
		// call 1 — marks first batch of 32
		or := p.MarkKeyVersionsDestroying(ctx)
		// then
		require.NotNil(t, or)
		assertCommitAndRetryStage(t, applyResponse(t, or))
		require.NoError(t, or.CheckRollback())

		// when
		// call 2 — marks the remaining 1
		or = p.MarkKeyVersionsDestroying(ctx)
		// then
		require.NotNil(t, or)
		assertCommitAndRetryStage(t, applyResponse(t, or))
		require.NoError(t, or.CheckRollback())

		// when
		// call 3 — nothing left, returns nil
		or = p.MarkKeyVersionsDestroying(ctx)
		// then
		assert.Nil(t, or)

		// verify all 33 versions are now destroying/destroyed
		for v := 1; v <= totalVersions; v++ {
			kv := getKeyVersion(t, env.rootKvs, key, v, 1)
			assert.Equal(t, model.KeyVersionDestroying, kv.ProcessingState, "version %d", v)
			assert.Equal(t, model.KeyLifeCycleDestroyed, kv.LifeCycleState, "version %d", v)
		}
	})

	t.Run("should retry on database error", func(t *testing.T) {
		// given
		dbEnv := newTaskTestEnv(t)
		key := createKey(t, dbEnv.rootKs, model.Key{
			TenantID: dbEnv.tenant.ID, Kind: "K0", LifeCycleState: model.KeyLifeCycleDestroyed,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		p := newTestKeyOperator(dbEnv, key)
		dropKeyVersionsTable(t, dbEnv.rootDB)

		// when
		or := p.MarkKeyVersionsDestroying(t.Context())

		// then
		require.NotNil(t, or)
		assertTaskRetry(t, applyResponse(t, or))
		require.Error(t, or.CheckRollback())
	})

	t.Run("should retry when update fails mid-batch", func(t *testing.T) {
		// given
		// ListKeyVersions succeeds but updateKeyVersionStates fails on the
		// second version because the injected list entry has a processing
		// state that doesn't match the actual DB row.
		env := newTaskTestEnv(t)
		key := createKey(t, env.rootKs, model.Key{
			TenantID: env.tenant.ID, Kind: "K0", LifeCycleState: model.KeyLifeCycleDestroyed,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		kv1 := createKeyVersion(t, env.rootKvs, key.TenantID, key.ID, 1, nil, nil, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionUsable
			kv.LifeCycleState = model.KeyLifeCycleActive
		})
		kv2 := createKeyVersion(t, env.rootKvs, key.TenantID, key.ID, 2, nil, nil, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionUsable
			kv.LifeCycleState = model.KeyLifeCycleActive
		})

		// Inject a fake list: kv1 is correct, kv2 has a wrong ProcessingState
		// so the UPDATE WHERE processing_state = ANY(...) matches zero rows.
		fakeKv2 := kv2
		fakeKv2.ProcessingState = model.KeyVersionActivating

		p := orchestrator.NewKeyOperator(orchestrator.KeyOperatorConfig{
			Stores: store.Stores{
				Keys: env.rootKs,
				KeyVersions: fakeListKeyVersionsStore{
					KeyVersion: env.rootKvs,
					versions:   []model.KeyVersion{kv1, fakeKv2}, // swapping with fake record here so it fails while updating
				},
			},
		})
		p.Key = &key

		// when
		or := p.MarkKeyVersionsDestroying(t.Context())

		// then — update of kv2 fails, returns OrbitalContinue with error
		require.NotNil(t, or)
		assertTaskRetry(t, applyResponse(t, or))
		require.Error(t, or.CheckRollback())

		kv := getKeyVersion(t, env.rootKvs, key, kv2.Version, 1)
		assert.Equal(t, model.KeyVersionUsable, kv.ProcessingState)
		assert.Equal(t, model.KeyLifeCycleActive, kv.LifeCycleState)
	})
}

func TestMarkKeyVersionsDestroyed(t *testing.T) {
	t.Run("should fail if key is nil", func(t *testing.T) {
		// given
		p := orchestrator.NewKeyOperator(orchestrator.KeyOperatorConfig{})

		// when
		or := p.MarkKeyVersionsDestroyed(t.Context())

		// then
		require.NotNil(t, or)
		assert.Contains(t, or.Error(), orchestrator.ErrInternal.Error()+": key is nil")
		assertTaskFailed(t, applyResponse(t, or))
	})

	t.Run("should return nil when no destroying versions exist", func(t *testing.T) {
		// given
		env := newTaskTestEnv(t)
		key := createKey(t, env.rootKs, model.Key{
			TenantID: env.tenant.ID, Kind: "K0", LifeCycleState: model.KeyLifeCycleDestroyed,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		p := newTestKeyOperator(env, key)

		// when
		or := p.MarkKeyVersionsDestroyed(t.Context())

		// then
		assert.Nil(t, or)
	})

	t.Run("should retry on list error", func(t *testing.T) {
		// given
		env := newTaskTestEnv(t)
		key := createKey(t, env.rootKs, model.Key{
			TenantID: env.tenant.ID, Kind: "K0", LifeCycleState: model.KeyLifeCycleDestroyed,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		p := newTestKeyOperator(env, key)
		dropKeyVersionsTable(t, env.rootDB)

		// when
		or := p.MarkKeyVersionsDestroyed(t.Context())

		// then
		require.NotNil(t, or)
		assertTaskRetry(t, applyResponse(t, or))
		require.Error(t, or.CheckRollback())
	})

	t.Run("should fail key when root config is nil", func(t *testing.T) {
		// given — destroying version exists but RootConfig is nil,
		// so isKeyLocal returns an error.
		env := newTaskTestEnv(t)
		key := createKey(t, env.rootKs, model.Key{
			TenantID: env.tenant.ID, Kind: "K0", LifeCycleState: model.KeyLifeCycleDestroyed,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		kv := createKeyVersion(t, env.rootKvs, key.TenantID, key.ID, 1, nil, nil, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionDestroying
			kv.LifeCycleState = model.KeyLifeCycleDestroyed
		})
		p := orchestrator.NewKeyOperator(orchestrator.KeyOperatorConfig{
			RootConfig: nil,
			Stores:     store.Stores{Keys: env.rootKs, KeyVersions: env.rootKvs},
		})
		p.Key = &key

		// when
		or := p.MarkKeyVersionsDestroyed(t.Context())

		// then
		require.NotNil(t, or)
		assertTaskFailed(t, applyResponse(t, or))
		assertKeyState(t, env.rootKs, key, model.KeyProcessingFailed, model.KeyLifeCycleDestroyed)
		actKv := getKeyVersion(t, env.rootKvs, key, kv.Version, kv.Revision)
		assert.Equal(t, model.KeyVersionDestroying, actKv.ProcessingState)
		assert.Equal(t, model.KeyLifeCycleDestroyed, actKv.LifeCycleState)
	})

	t.Run("should fail key when key kind is not in hierarchy", func(t *testing.T) {
		// given — destroying version exists but key kind is unknown,
		// so isRootKey returns an error.
		env := newTaskTestEnv(t)
		key := createKey(t, env.rootKs, model.Key{
			TenantID: env.tenant.ID, Kind: "K-unknown", ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleDestroyed,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		createKeyVersion(t, env.rootKvs, key.TenantID, key.ID, 1, nil, nil, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionDestroying
			kv.LifeCycleState = model.KeyLifeCycleDestroyed
		})
		p := newTestKeyOperator(env, key)

		// when
		or := p.MarkKeyVersionsDestroyed(t.Context())

		// then
		require.NotNil(t, or)
		assertTaskFailed(t, applyResponse(t, or))
		assertKeyState(t, env.rootKs, key, model.KeyProcessingFailed, model.KeyLifeCycleDestroyed)
	})

	t.Run("should retry when update fails after listing destroying versions", func(t *testing.T) {
		// given — ListKeyVersions succeeds via a fake store that returns a
		// version with a mismatched ProcessingState, so updateKeyVersionStates
		// fails because the UPDATE WHERE filter matches zero rows.
		env := newTaskTestEnv(t)
		key := createKey(t, env.rootKs, model.Key{
			TenantID: env.tenant.ID, Kind: "K0", ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleDestroyed,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		realKV := createKeyVersion(t, env.rootKvs, key.TenantID, key.ID, 1, nil, nil, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionDestroying
			kv.LifeCycleState = model.KeyLifeCycleDestroyed
		})
		fakeKV := realKV
		fakeKV.ProcessingState = model.KeyVersionUsable // mismatch → update will fail

		p := orchestrator.NewKeyOperator(orchestrator.KeyOperatorConfig{
			RootConfig: env.rootCfg,
			Stores: store.Stores{
				Keys: env.rootKs,
				KeyVersions: fakeListKeyVersionsStore{
					KeyVersion: env.rootKvs,
					versions:   []model.KeyVersion{fakeKV},
				},
			},
		})
		p.Key = &key

		// when
		or := p.MarkKeyVersionsDestroyed(t.Context())

		// then
		require.NotNil(t, or)
		assertTaskRetry(t, applyResponse(t, or))
		require.Error(t, or.CheckRollback())
		kv := getKeyVersion(t, env.rootKvs, key, realKV.Version, realKV.Revision)
		assert.Equal(t, model.KeyVersionDestroying, kv.ProcessingState)
		assert.Equal(t, model.KeyLifeCycleDestroyed, kv.LifeCycleState)
	})

	t.Run("should mark local root version as destroyed without vault delete", func(t *testing.T) {
		// given — root key (K0) skips the vault delete step.
		env, pc := newPublicationEnv(t)
		require.NoError(t, env.rootKvs.UpdateKeyVersionStates(t.Context(), store.UpdateKeyVersionStatesQuery{
			TenantID: pc.key0.TenantID, KeyID: pc.key0.ID,
			Version: pc.kv0.Version, Revision: pc.kv0.Revision,
			FromProcessingState: []model.KeyVersionProcessingState{pc.kv0.ProcessingState},
			ToProcessingState:   model.KeyVersionDestroying,
			FromLifeCycleState:  []model.KeyLifeCycleState{pc.kv0.LifeCycleState},
			ToLifeCycleState:    model.KeyLifeCycleDestroyed,
		}))
		pc.key0.LifeCycleState = model.KeyLifeCycleDestroyed
		p := newTestKeyOperator(env, pc.key0)

		// when
		or := p.MarkKeyVersionsDestroyed(t.Context())

		// then
		require.NotNil(t, or)
		assertCommitAndRetryStage(t, applyResponse(t, or))
		require.NoError(t, or.CheckRollback())
		kv := getKeyVersion(t, env.rootKvs, pc.key0, pc.kv0.Version, pc.kv0.Revision)
		assert.Equal(t, model.KeyVersionDestroyed, kv.ProcessingState)
		assert.Equal(t, model.KeyLifeCycleDestroyed, kv.LifeCycleState)
	})

	t.Run("should delete vault and mark local non-root version as destroyed", func(t *testing.T) {
		// given — non-root local key with materialized vault secret.
		env, pc := newPublicationEnv(t)
		child := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, rootName, model.KeyLifeCycleActive)
		childKV := createMaterialVersion(t, env, child, 1, pc.kv1)
		beforeMaterial := material(t, env.mgr, child, childKV.Version)
		require.NotEmpty(t, beforeMaterial)
		require.NoError(t, env.rootKs.UpdateKeyLifeCycleState(t.Context(), store.UpdateKeyLifeCycleStateQuery{
			ID: child.ID, TenantID: child.TenantID, NewState: model.KeyLifeCycleDestroyed,
		}))
		child.LifeCycleState = model.KeyLifeCycleDestroyed
		require.NoError(t, env.rootKvs.UpdateKeyVersionStates(t.Context(), store.UpdateKeyVersionStatesQuery{
			TenantID: child.TenantID, KeyID: child.ID,
			Version: childKV.Version, Revision: childKV.Revision,
			FromProcessingState: []model.KeyVersionProcessingState{childKV.ProcessingState},
			ToProcessingState:   model.KeyVersionDestroying,
			FromLifeCycleState:  []model.KeyLifeCycleState{childKV.LifeCycleState},
			ToLifeCycleState:    model.KeyLifeCycleDestroyed,
		}))
		p := newTestKeyOperator(env, child)

		// when
		or := p.MarkKeyVersionsDestroyed(t.Context())

		// then
		require.NotNil(t, or)
		assertCommitAndRetryStage(t, applyResponse(t, or))
		require.NoError(t, or.CheckRollback())
		kv := getKeyVersion(t, env.rootKvs, child, childKV.Version, childKV.Revision)
		assert.Equal(t, model.KeyVersionDestroyed, kv.ProcessingState)
		assert.Equal(t, model.KeyLifeCycleDestroyed, kv.LifeCycleState)
		_, err := env.mgr.ExportSecret(t.Context(), keyprocessor.ExportSecretRequest{
			TenantID: child.TenantID, KeyID: child.ID, KeyVersion: childKV.Version,
		})
		assert.Error(t, err)
	})

	t.Run("remote agent", func(t *testing.T) {
		db := newRootDB(t)
		tenant := createTenant(t, db)
		kStore := storesql.NewKeyStore(db)
		kvStore := storesql.NewKeyVersionStore(db)
		stores := store.Stores{Keys: kStore, KeyVersions: kvStore, Tenants: storesql.NewTenantStore(db)}

		agentRootName := "test-root"
		cfg := &config.RootConfig{
			Name: agentRootName,
			Hierarchy: spec.KeyHierarchy{
				Name: "test-hierarchy",
				KeySpecs: []spec.KeySpec{
					{Kind: "K0", Role: spec.KeyRoleRoot, Algorithm: cryptor.KeyAlgorithmAES256},
					{Kind: "K1", Role: spec.KeyRoleKek, Algorithm: cryptor.KeyAlgorithmAES256},
					{Kind: "K2", Role: spec.KeyRoleTek, Algorithm: cryptor.KeyAlgorithmAES256},
				},
			},
		}

		// shared K0 → K1 parent chain
		key0 := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K0", ManagedBy: agentRootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
		})
		kv0 := createKeyVersion(t, kvStore, tenant.ID, key0.ID, 1, nil, nil, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionUsable
			kv.LifeCycleState = model.KeyLifeCycleActive
		})
		key1 := createKey(t, kStore, model.Key{
			TenantID: tenant.ID, Kind: "K1", ParentID: new(key0.ID), ManagedBy: agentRootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
		})
		createKeyVersion(t, kvStore, tenant.ID, key1.ID, 1, &key0.ID, &kv0.Version, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionUsable
			kv.LifeCycleState = model.KeyLifeCycleActive
		})

		newDestroyingKey := func(t *testing.T) (model.Key, model.KeyVersion) {
			t.Helper()
			key := createKey(t, kStore, model.Key{
				TenantID: tenant.ID, Kind: "K2", ParentID: new(key1.ID), ManagedBy: "agent-1",
				LifeCycleState:     model.KeyLifeCycleDestroyed,
				KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
			})
			kv := createKeyVersion(t, kvStore, tenant.ID, key.ID, 1, &key1.ID, &kv0.Version, func(kv *model.KeyVersion) {
				kv.ProcessingState = model.KeyVersionDestroying
				kv.LifeCycleState = model.KeyLifeCycleDestroyed
			})
			return key, kv
		}

		t.Run("should fail key when registry is nil", func(t *testing.T) {
			// given
			key2, _ := newDestroyingKey(t)
			p := orchestrator.NewKeyOperator(orchestrator.KeyOperatorConfig{
				RootConfig: cfg,
				Registry:   nil,
				Stores:     stores,
			})
			p.Key = &key2

			// when
			or := p.MarkKeyVersionsDestroyed(t.Context())

			// then
			require.NotNil(t, or)
			assertTaskFailed(t, applyResponse(t, or))
			assertKeyState(t, kStore, key2, model.KeyProcessingFailed, model.KeyLifeCycleDestroyed)
		})

		t.Run("should fail key when agent is not in registry", func(t *testing.T) {
			// given
			key2, _ := newDestroyingKey(t)
			p := orchestrator.NewKeyOperator(orchestrator.KeyOperatorConfig{
				RootConfig: cfg,
				Registry:   emptyRegistry(t),
				Stores:     stores,
			})
			p.Key = &key2

			// when
			or := p.MarkKeyVersionsDestroyed(t.Context())

			// then
			require.NotNil(t, or)
			assertTaskFailed(t, applyResponse(t, or))
			assertKeyState(t, kStore, key2, model.KeyProcessingFailed, model.KeyLifeCycleDestroyed)
		})

		t.Run("should destroy remote key version on agent", func(t *testing.T) {
			// given
			key2, kv2 := newDestroyingKey(t)
			agentSrv := startAgentServer(t, nil)
			seedAgentTenant(t, agentSrv.db, tenant.ID)
			agentKey := key2
			agentKey.KeyProcessingState = model.KeyProcessingState{Status: model.KeyProcessingCompleted}
			require.NoError(t, agentSrv.keyStore.CreateKey(t.Context(), agentKey))
			createKeyVersion(t, agentSrv.kvStore, key2.TenantID, key2.ID, kv2.Version,
				kv2.ParentKeyID, kv2.ParentKeyVersion, func(kv *model.KeyVersion) {
					kv.ProcessingState = model.KeyVersionDestroying
					kv.LifeCycleState = model.KeyLifeCycleDestroyed
				})
			p := orchestrator.NewKeyOperator(orchestrator.KeyOperatorConfig{
				RootConfig: cfg,
				Registry:   newRegistry(t, "agent-1", agentSrv),
				Stores:     stores,
			})
			p.Key = &key2

			// when
			or := p.MarkKeyVersionsDestroyed(t.Context())

			// then
			require.NotNil(t, or)
			assertCommitAndRetryStage(t, applyResponse(t, or))
			require.NoError(t, or.CheckRollback())
			rootKV := getKeyVersion(t, kvStore, key2, kv2.Version, kv2.Revision)
			assert.Equal(t, model.KeyVersionDestroyed, rootKV.ProcessingState)
			assert.Equal(t, model.KeyLifeCycleDestroyed, rootKV.LifeCycleState)
			agentKVs, err := agentSrv.kvStore.ListKeyVersions(t.Context(), store.ListKeyVersionsQuery{
				TenantID: key2.TenantID, KeyID: key2.ID,
			})
			require.NoError(t, err)
			require.Len(t, agentKVs.KeyVersions, 1)
			assert.Equal(t, model.KeyVersionDestroyed, agentKVs.KeyVersions[0].ProcessingState)
			assert.Equal(t, model.KeyLifeCycleDestroyed, agentKVs.KeyVersions[0].LifeCycleState)
		})

		t.Run("should retry when remote agent returns a retryable error", func(t *testing.T) {
			// given
			key2, kv2 := newDestroyingKey(t)
			agentSrv := startAgentServer(t, nil)
			dropTenantTable(t, agentSrv.db)
			p := orchestrator.NewKeyOperator(orchestrator.KeyOperatorConfig{
				RootConfig: cfg,
				Registry:   newRegistry(t, "agent-1", agentSrv),
				Stores:     stores,
			})
			p.Key = &key2

			// when
			or := p.MarkKeyVersionsDestroyed(t.Context())

			// then
			require.NotNil(t, or)
			assertTaskRetry(t, applyResponse(t, or))
			require.Error(t, or.CheckRollback())
			kv := getKeyVersion(t, kvStore, key2, kv2.Version, kv2.Revision)
			assert.Equal(t, model.KeyVersionDestroying, kv.ProcessingState)
			assert.Equal(t, model.KeyLifeCycleDestroyed, kv.LifeCycleState)
		})

		t.Run("should mark as destroy_failed when remote agent returns a non-retryable error", func(t *testing.T) {
			// given — no tenant seeded on agent → non-retryable abort.
			key2, kv2 := newDestroyingKey(t)
			agentSrv := startAgentServer(t, nil)
			p := orchestrator.NewKeyOperator(orchestrator.KeyOperatorConfig{
				RootConfig: cfg,
				Registry:   newRegistry(t, "agent-1", agentSrv),
				Stores:     stores,
			})
			p.Key = &key2

			// when
			or := p.MarkKeyVersionsDestroyed(t.Context())

			// then
			require.NotNil(t, or)
			assertCommitAndRetryStage(t, applyResponse(t, or))
			require.NoError(t, or.CheckRollback())
			kv := getKeyVersion(t, kvStore, key2, kv2.Version, kv2.Revision)
			assert.Equal(t, model.KeyVersionDestroyFailed, kv.ProcessingState)
			assert.Equal(t, model.KeyLifeCycleDestroyed, kv.LifeCycleState)
		})
	})
}

func TestMarkKeyDestroyed(t *testing.T) {
	t.Run("should fail if key is nil", func(t *testing.T) {
		// given
		p := orchestrator.NewKeyOperator(orchestrator.KeyOperatorConfig{})

		// when
		or := p.MarkKeyDestroyed(t.Context())

		// then
		require.NotNil(t, or)
		assert.Contains(t, or.Error(), orchestrator.ErrInternal.Error()+": key is nil")
		assertTaskFailed(t, applyResponse(t, or))
	})

	t.Run("should retry on list error", func(t *testing.T) {
		// given
		env := newTaskTestEnv(t)
		key := createKey(t, env.rootKs, model.Key{
			TenantID: env.tenant.ID, Kind: "K0", LifeCycleState: model.KeyLifeCycleDestroyed,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		p := newTestKeyOperator(env, key)
		dropKeyVersionsTable(t, env.rootDB)

		// when
		or := p.MarkKeyDestroyed(t.Context())

		// then
		require.NotNil(t, or)
		assertTaskRetry(t, applyResponse(t, or))
		require.Error(t, or.CheckRollback())
	})

	t.Run("should fail key when destroy_failed versions exist", func(t *testing.T) {
		// given
		env := newTaskTestEnv(t)
		key := createKey(t, env.rootKs, model.Key{
			TenantID: env.tenant.ID, Kind: "K0", LifeCycleState: model.KeyLifeCycleDestroyed,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		createKeyVersion(t, env.rootKvs, key.TenantID, key.ID, 1, nil, nil, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionDestroyFailed
			kv.LifeCycleState = model.KeyLifeCycleDestroyed
		})
		p := newTestKeyOperator(env, key)

		// when
		or := p.MarkKeyDestroyed(t.Context())

		// then
		require.NotNil(t, or)
		assertTaskFailed(t, applyResponse(t, or))
		assertKeyState(t, env.rootKs, key, model.KeyProcessingFailed, model.KeyLifeCycleDestroyed)
	})

	t.Run("should complete key when all versions are destroyed", func(t *testing.T) {
		// given — only destroyed versions remain (no destroy_failed).
		env := newTaskTestEnv(t)
		key := createKey(t, env.rootKs, model.Key{
			TenantID: env.tenant.ID, Kind: "K0", LifeCycleState: model.KeyLifeCycleDestroyed,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		createKeyVersion(t, env.rootKvs, key.TenantID, key.ID, 1, nil, nil, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionDestroyed
			kv.LifeCycleState = model.KeyLifeCycleDestroyed
		})
		p := newTestKeyOperator(env, key)

		// when
		or := p.MarkKeyDestroyed(t.Context())

		// then
		assert.Nil(t, or)
		assertKeyState(t, env.rootKs, key, model.KeyProcessingCompleted, model.KeyLifeCycleDestroyed)
	})

	t.Run("should complete key when no versions exist", func(t *testing.T) {
		// given — key has no versions at all.
		env := newTaskTestEnv(t)
		key := createKey(t, env.rootKs, model.Key{
			TenantID: env.tenant.ID, Kind: "K0", LifeCycleState: model.KeyLifeCycleDestroyed,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		p := newTestKeyOperator(env, key)

		// when
		or := p.MarkKeyDestroyed(t.Context())

		// then
		assert.Nil(t, or)
		assertKeyState(t, env.rootKs, key, model.KeyProcessingCompleted, model.KeyLifeCycleDestroyed)
	})

	t.Run("should fail key when mixed destroyed and destroy_failed versions exist", func(t *testing.T) {
		// given — one destroyed and one destroy_failed version.
		env := newTaskTestEnv(t)
		key := createKey(t, env.rootKs, model.Key{
			TenantID: env.tenant.ID, Kind: "K0", LifeCycleState: model.KeyLifeCycleDestroyed,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		createKeyVersion(t, env.rootKvs, key.TenantID, key.ID, 1, nil, nil, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionDestroyed
			kv.LifeCycleState = model.KeyLifeCycleDestroyed
		})
		createKeyVersion(t, env.rootKvs, key.TenantID, key.ID, 2, nil, nil, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionDestroyFailed
			kv.LifeCycleState = model.KeyLifeCycleDestroyed
		})
		p := newTestKeyOperator(env, key)

		// when
		or := p.MarkKeyDestroyed(t.Context())

		// then
		require.NotNil(t, or)
		assertTaskFailed(t, applyResponse(t, or))
		assertKeyState(t, env.rootKs, key, model.KeyProcessingFailed, model.KeyLifeCycleDestroyed)
	})
}
