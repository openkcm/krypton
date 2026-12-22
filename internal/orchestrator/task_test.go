package orchestrator_test

import (
	"database/sql"
	"encoding/json/v2"
	"fmt"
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

func Test_CommonHandlerSubtests(
	t *testing.T,
) {
	tts := []struct {
		name       string
		handlerCfg orchestrator.HandlerConfig
	}{
		{name: "activate", handlerCfg: orchestrator.ActivateHandlerConfig()},
		{name: "resume", handlerCfg: orchestrator.ResumeHandlerConfig()},
		{name: "suspend", handlerCfg: orchestrator.SuspendHandlerConfig()},
		{name: "compromise", handlerCfg: orchestrator.CompromiseHandlerConfig()},
		{name: "deactivate", handlerCfg: orchestrator.DeactivateHandlerConfig()},
	}

	for _, tt := range tts {
		t.Run(tt.name, func(t *testing.T) {
			env := newTaskTestEnv(t)
			cfg := tt.handlerCfg
			subj := env.handler(t, cfg)
			targetState := orchestrator.ToHandlerState(cfg)
			wrongState := model.KeyLifeCyclePreActivation

			// ---- input validation ----

			t.Run("should fail if task data is invalid JSON", func(t *testing.T) {
				resp := runTask(t, subj, []byte("not-valid-json"))

				assertTaskFailed(t, resp)
				assert.Zero(t, resp.ReconcileAfterSec)
			})

			// ---- tenant validation ----

			t.Run("should retry if tenant fetching fails", func(t *testing.T) {
				tmpDB := newRootDB(t)
				tmpStore := storesql.NewKeyStore(tmpDB)
				tmpTenant := createTenant(t, tmpDB)
				key := createKey(t, tmpStore, model.Key{
					TenantID:           tmpTenant.ID,
					Kind:               "K0",
					ManagedBy:          rootName,
					LifeCycleState:     targetState,
					KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
				})
				renameTenantTable(t, tmpDB)

				resp := runTask(t,
					env.handlerWith(cfg, storesql.NewTransactor(tmpDB), nil, nil),
					taskDataForKey(t, key),
				)

				assertTaskRetry(t, resp)
			})

			t.Run("should fail if tenant is not found", func(t *testing.T) {
				tmpDB := newRootDB(t)
				tmpStore := storesql.NewKeyStore(tmpDB)
				tmpTenant := createTenant(t, tmpDB)
				key := createKey(t, tmpStore, model.Key{
					TenantID:           tmpTenant.ID,
					Kind:               "K0",
					ManagedBy:          rootName,
					LifeCycleState:     targetState,
					KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
				})
				taskdata := jsonMarshal(t, orchestrator.KeyIdentifier{
					ID:       key.ID,
					TenantID: uuid.New().String(),
				})

				resp := runTask(t,
					env.handlerWith(cfg, storesql.NewTransactor(tmpDB), nil, nil),
					taskdata,
				)

				assertTaskFailed(t, resp)
			})

			// ---- key state guards ----

			t.Run("should skip if key lifecycle state does not match", func(t *testing.T) {
				key := createKey(t, env.rootKs, model.Key{
					TenantID:           env.tenant.ID,
					Kind:               "K0",
					ManagedBy:          rootName,
					LifeCycleState:     wrongState,
					KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
				})

				resp := runTask(t, subj, taskDataForKey(t, key))

				assertTaskDone(t, resp)
			})

			t.Run("should skip if key is not in pending status", func(t *testing.T) {
				key := createKey(t, env.rootKs, model.Key{
					TenantID:           env.tenant.ID,
					Kind:               "K0",
					ManagedBy:          rootName,
					LifeCycleState:     targetState,
					KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingFailed},
				})

				resp := runTask(t, subj, taskDataForKey(t, key))

				assertTaskDone(t, resp)
			})

			// ---- fetchKey ----

			t.Run("should fail if key is not found", func(t *testing.T) {
				taskdata := jsonMarshal(t, orchestrator.KeyIdentifier{
					ID:       uuid.New().String(),
					TenantID: env.tenant.ID,
				})

				resp := runTask(t, subj, taskdata)

				assertTaskFailed(t, resp)
			})

			t.Run("should retry if fetchKey returns an internal error", func(t *testing.T) {
				taskdata := jsonMarshal(t, orchestrator.KeyIdentifier{
					ID:       "non-uuid",
					TenantID: env.tenant.ID,
				})

				resp := runTask(t, subj, taskdata)

				assertTaskRetry(t, resp)
			})

			// ---- upsertRemote: registry errors ----

			t.Run("should fail if registry is nil", func(t *testing.T) {
				pc := createParentChain(t, env.rootMgr, env.rootKs, env.rootKvs, env.tenant.ID, rootName)
				key2 := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, "agent-1", targetState)

				resp := runTask(t,
					env.handlerWith(cfg, nil, nil, nil),
					taskDataForKey(t, key2),
				)

				assertTaskFailed(t, resp)
				assertKeyState(t, env.rootKs, key2, model.KeyProcessingFailed, targetState)
			})

			t.Run("should fail if agent is not in registry", func(t *testing.T) {
				pc := createParentChain(t, env.rootMgr, env.rootKs, env.rootKvs, env.tenant.ID, rootName)
				key2 := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, "agent-1", targetState)

				resp := runTask(t,
					env.handlerWith(cfg, nil, emptyRegistry(t), nil),
					taskDataForKey(t, key2),
				)

				assertTaskFailed(t, resp)
				assertKeyState(t, env.rootKs, key2, model.KeyProcessingFailed, targetState)
			})

			// ---- upsertRemoteKey ----

			t.Run("should retry if upsertRemoteKey returns a retryable error", func(t *testing.T) {
				pc := createParentChain(t, env.rootMgr, env.rootKs, env.rootKvs, env.tenant.ID, rootName)
				key2 := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, "agent-1", targetState)
				agentSrv := startAgentServer(t, nil)
				dropTenantTable(t, agentSrv.db) // generic DB error -> ERROR_CODE_RETRY

				resp := runTask(t,
					env.handlerWith(cfg, nil, newRegistry(t, "agent-1", agentSrv), nil),
					taskDataForKey(t, key2),
				)

				assertTaskRetry(t, resp)
				assertKeyState(t, env.rootKs, key2, model.KeyProcessingPending, targetState)
			})

			t.Run("should fail key if upsertRemoteKey returns a non-retryable error", func(t *testing.T) {
				pc := createParentChain(t, env.rootMgr, env.rootKs, env.rootKvs, env.tenant.ID, rootName)
				key2 := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, "agent-1", targetState)
				agentSrv := startAgentServer(t, nil) // no tenant seeded -> ErrTenantNotFound -> ERROR_CODE_ABORT

				resp := runTask(t,
					env.handlerWith(cfg, nil, newRegistry(t, "agent-1", agentSrv), nil),
					taskDataForKey(t, key2),
				)

				assertTaskFailed(t, resp)
				assertKeyState(t, env.rootKs, key2, model.KeyProcessingFailed, targetState)
			})
		})
	}
}

// ---------------------------------------------------------------------------
// TestActivate_Handler
// ---------------------------------------------------------------------------

func TestActivate_Handler(t *testing.T) {
	env := newTaskTestEnv(t)
	cfg := orchestrator.ActivateHandlerConfig()
	subj := env.handler(t, cfg)

	t.Run("should resume an existing activating version", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		key := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, rootName, model.KeyLifeCycleActive)
		target := createActivatingVersion(t, env.rootKvs, key)

		resp := runTask(t, env.handler(t, cfg), taskDataForKey(t, key))

		assertTaskDone(t, resp)
		assertKeyState(t, env.rootKs, key, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
		got := assertKeyVersionCreated(t, env.rootKvs, key.TenantID, key.ID)
		assert.Equal(t, target.Version, got.Version)
		assert.Equal(t, target.Revision, got.Revision)
	})

	t.Run("should reuse the usable version when provision is replayed", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		key := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, rootName, model.KeyLifeCycleActive)
		subj := env.handler(t, cfg)
		req := newTaskRequest(t, key)
		replay := req
		runTaskPhase(t, subj, &req) // Provision the target version, then lose the response.
		want := material(t, env.mgr, key, 1)

		runTaskPhase(t, subj, &replay)

		assert.JSONEq(t, `{"phase":"reconcile"}`, string(replay.WorkingState))
		assert.JSONEq(t, string(req.WorkingState), string(replay.WorkingState))
		assert.Equal(t, model.KeyVersionUsable, getKeyVersion(t, env.rootKvs, key, 1, 1).ProcessingState)
		assert.Equal(t, want, material(t, env.mgr, key, 1))
		runTaskToCompletion(t, subj, &replay)
		assertVersionCount(t, env.rootKvs, key, 1)
		assertKeyState(t, env.rootKs, key, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
	})

	t.Run("should reconcile a version created before parent rotation", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		key := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, rootName, model.KeyLifeCycleActive)
		createActivatingVersion(t, env.rootKvs, key) // Left behind under parent version 1.
		subj := env.handler(t, cfg)
		req := newTaskRequest(t, key)
		rotate, parentReq := beginRotation(t, env, pc.key1)
		runTaskToCompletion(t, rotate, &parentReq) // Complete parent rotation before child provisioning.
		runTaskPhase(t, subj, &req)                // Provision the child under parent version 1.
		want := material(t, env.mgr, key, 1)
		assertKeyState(t, env.rootKs, key, model.KeyProcessingPending, model.KeyLifeCycleActive)

		runTaskToCompletion(t, subj, &req)

		kv := getKeyVersion(t, env.rootKvs, key, 1, 2)
		assert.Equal(t, model.KeyVersionUsable, kv.ProcessingState)
		assert.Equal(t, new(pc.kv1.Version+1), kv.ParentKeyVersion)
		assert.Equal(t, want, material(t, env.mgr, key, 1))
		assertKeyState(t, env.rootKs, key, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
	})

	// ---- upsertAndResolveKeyVersion ----

	t.Run("should fail if parent key version is not found", func(t *testing.T) {
		key0 := createKey(t, env.rootKs, model.Key{
			TenantID:           env.tenant.ID,
			Kind:               "K0",
			ManagedBy:          rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		createKeyVersion(t, env.rootKvs, env.tenant.ID, key0.ID, 100, nil, nil, func(kv *model.KeyVersion) {
			kv.ProcessingState = model.KeyVersionUsable
			kv.LifeCycleState = model.KeyLifeCycleDeactivated // not active, so child won't find a usable parent
		})
		key1 := createKey(t, env.rootKs, model.Key{
			TenantID:           env.tenant.ID,
			Kind:               "K1",
			ParentID:           new(key0.ID),
			ManagedBy:          rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})

		resp := runTask(t, subj, taskDataForKey(t, key1))

		assertTaskFailed(t, resp)
		assertKeyState(t, env.rootKs, key1, model.KeyProcessingFailed, model.KeyLifeCycleActive)
	})

	// ---- generateAndSealSecret ----

	t.Run("should fail if key kind is not in hierarchy", func(t *testing.T) {
		key := createKey(t, env.rootKs, model.Key{
			TenantID:           env.tenant.ID,
			Kind:               "K0-wrong",
			ManagedBy:          rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})

		resp := runTask(t, subj, taskDataForKey(t, key))

		assertTaskFailed(t, resp)
		assertKeyState(t, env.rootKs, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
	})

	t.Run("should retry if secret generation fails", func(t *testing.T) {
		pc := createParentChain(t, env.rootMgr, env.rootKs, env.rootKvs, env.tenant.ID, rootName)
		key1 := createKey(t, env.rootKs, model.Key{
			TenantID:           env.tenant.ID,
			Kind:               "K1",
			ParentID:           new(pc.key0.ID),
			ManagedBy:          rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})

		// Manager with only K0 binding -- K1 generation will fail.
		incompleteMgr, err := keyprocessor.NewManager(t.Context(), keyprocessor.ManagerConfig{
			KeyStore:        env.rootKs,
			KeyVersionStore: env.rootKvs,
			Bindings:        map[model.KeyKind]spec.KeyBinding{"K0": newTestBinding(t)},
			Hierarchy:       env.hierarchy,
		})
		require.NoError(t, err)

		resp := runTask(t,
			env.handlerWith(cfg, nil, nil, incompleteMgr),
			taskDataForKey(t, key1),
		)

		assertTaskRetry(t, resp)
	})

	// ---- upsertRemoteKeyVersion ----

	t.Run("should retry if upsertRemoteKeyVersion returns a retryable error", func(t *testing.T) {
		pc := createParentChain(t, env.rootMgr, env.rootKs, env.rootKvs, env.tenant.ID, rootName)
		key2 := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, "agent-1", model.KeyLifeCycleActive)

		agentSrv := startAgentServer(t, nil)
		seedAgentTenant(t, agentSrv.db, env.tenant.ID)
		dropKeyVersionsTable(t, agentSrv.db) // upsertRemoteKey succeeds, key_versions missing -> ERROR_CODE_RETRY

		resp := runTask(t,
			env.handlerWith(cfg, nil, newRegistry(t, "agent-1", agentSrv), nil),
			taskDataForKey(t, key2),
		)

		assertTaskRetry(t, resp)
		assertKeyState(t, env.rootKs, key2, model.KeyProcessingPending, model.KeyLifeCycleActive)
	})

	// ---- happy path: root-managed keys ----

	t.Run("should activate root key and create key version", func(t *testing.T) {
		key0 := createKey(t, env.rootKs, model.Key{
			TenantID:           env.tenant.ID,
			Kind:               "K0",
			ManagedBy:          rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})

		resp := runTask(t, subj, taskDataForKey(t, key0))

		assertTaskDone(t, resp)
		assertKeyState(t, env.rootKs, key0, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
		assertKeyVersionCreated(t, env.rootKvs, key0.TenantID, key0.ID)
	})

	t.Run("should activate non-root key and create key version from parent", func(t *testing.T) {
		pc := createParentChain(t, env.rootMgr, env.rootKs, env.rootKvs, env.tenant.ID, rootName)
		key1 := createKey(t, env.rootKs, model.Key{
			TenantID:           env.tenant.ID,
			Kind:               "K1",
			ParentID:           new(pc.key0.ID),
			ManagedBy:          rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})

		resp := runTask(t, subj, taskDataForKey(t, key1))

		assertTaskDone(t, resp)
		assertKeyState(t, env.rootKs, key1, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
		kv := assertKeyVersionCreated(t, env.rootKvs, key1.TenantID, key1.ID)
		assert.Equal(t, pc.kv0.Version, *kv.ParentKeyVersion)
	})

	t.Run("should reactivate an existing usable key version", func(t *testing.T) {
		pc := createParentChain(t, env.rootMgr, env.rootKs, env.rootKvs, env.tenant.ID, rootName)
		key1 := createKey(t, env.rootKs, model.Key{
			TenantID:           env.tenant.ID,
			Kind:               "K1",
			ParentID:           new(pc.key0.ID),
			ManagedBy:          rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
		})
		kv1 := createKeyVersion(t, env.rootKvs, env.tenant.ID, key1.ID, 100,
			&pc.key0.ID, &pc.kv0.Version,
			func(kv *model.KeyVersion) {
				kv.ProcessingState = model.KeyVersionUsable
				kv.LifeCycleState = model.KeyLifeCycleSuspended
			},
		)

		resp := runTask(t, subj, taskDataForKey(t, key1))

		assertTaskDone(t, resp)
		assertKeyState(t, env.rootKs, key1, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
		versions, err := env.rootKvs.ListKeyVersions(t.Context(), store.ListKeyVersionsQuery{
			TenantID: key1.TenantID, KeyID: key1.ID,
		})
		require.NoError(t, err)
		require.Len(t, versions.KeyVersions, 1)
		kv := versions.KeyVersions[0]
		assert.Equal(t, kv1.Version, kv.Version)
		assert.Equal(t, kv1.Revision, kv.Revision)
		assert.Equal(t, pc.kv0.Version, *kv.ParentKeyVersion)
		assert.Equal(t, model.KeyVersionUsable, kv.ProcessingState)
		assert.Equal(t, model.KeyLifeCycleActive, kv.LifeCycleState)
	})

	// ---- happy path: remote-managed key with RPC sealer ----

	t.Run("should activate remote-managed key with RPC sealer", func(t *testing.T) {
		pc := createParentChain(t, env.rootMgr, env.rootKs, env.rootKvs, env.tenant.ID, rootName)
		key2 := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, "agent-1", model.KeyLifeCycleActive)

		agentSrv, _ := startRemoteAgent(t, env, "root")
		seedAgentTenant(t, agentSrv.db, env.tenant.ID)

		resp := runTask(t,
			env.handlerWith(cfg, nil, newRegistry(t, "agent-1", agentSrv), nil),
			taskDataForKey(t, key2),
		)

		assertTaskDone(t, resp)
		assertKeyState(t, env.rootKs, key2, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
		rootKV := assertKeyVersionCreated(t, env.rootKvs, key2.TenantID, key2.ID)

		assertKeyState(t, agentSrv.keyStore, key2, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
		agentKV := assertKeyVersionCreated(t, agentSrv.kvStore, key2.TenantID, key2.ID)
		assert.Equal(t, rootKV.Version, agentKV.Version)
	})

	t.Run("should re-activate remote-managed key when key already exists on agent", func(t *testing.T) {
		pc := createParentChain(t, env.rootMgr, env.rootKs, env.rootKvs, env.tenant.ID, rootName)
		key2 := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, "agent-1", model.KeyLifeCycleActive)

		agentSrv, agentStores := startRemoteAgent(t, env, "root")
		seedAgentTenant(t, agentSrv.db, env.tenant.ID)

		// Pre-seed key and key version on agent (simulates a previous activation).
		existingAgentKey := model.NewKey(key2.TenantID, key2.Name, string(key2.Kind), key2.ParentID, key2.ManagedBy, nil)
		existingAgentKey.ID = key2.ID
		existingAgentKey.LifeCycleState = model.KeyLifeCycleSuspended
		existingAgentKey.KeyProcessingState = model.KeyProcessingState{Status: model.KeyProcessingCompleted}
		require.NoError(t, agentStores.keyStore.CreateKey(t.Context(), existingAgentKey))

		createKeyVersion(t, agentStores.kvStore, key2.TenantID, key2.ID, 1,
			&pc.key1.ID, &pc.kv1.Version,
			func(kv *model.KeyVersion) {
				kv.ProcessingState = model.KeyVersionResealing
				kv.LifeCycleState = model.KeyLifeCycleSuspended
			},
		)

		resp := runTask(t,
			env.handlerWith(cfg, nil, newRegistry(t, "agent-1", agentSrv), nil),
			taskDataForKey(t, key2),
		)

		assertTaskDone(t, resp)
		assertKeyState(t, env.rootKs, key2, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
		rootKV := assertKeyVersionCreated(t, env.rootKvs, key2.TenantID, key2.ID)

		// Verify agent DB: key updated to active.
		assertKeyState(t, agentSrv.keyStore, key2, model.KeyProcessingCompleted, model.KeyLifeCycleActive)

		// Verify agent DB: key version updated.
		agentKV := assertKeyVersionCreated(t, agentSrv.kvStore, key2.TenantID, key2.ID)
		assert.Equal(t, rootKV.Version, agentKV.Version)
		assert.Equal(t, model.KeyVersionUsable, agentKV.ProcessingState)
		assert.Equal(t, model.KeyLifeCycleActive, agentKV.LifeCycleState)
	})
}

// ---------------------------------------------------------------------------
// TestCommon_Handlers (suspend, compromise, deactivate)
// ---------------------------------------------------------------------------

func TestCommon_Handlers(t *testing.T) {
	tts := []struct {
		name       string
		handlerCfg orchestrator.HandlerConfig
	}{
		{name: "suspend", handlerCfg: orchestrator.SuspendHandlerConfig()},
		{name: "compromise", handlerCfg: orchestrator.CompromiseHandlerConfig()},
		{name: "deactivate", handlerCfg: orchestrator.DeactivateHandlerConfig()},
	}

	for _, tt := range tts {
		t.Run(tt.name, func(t *testing.T) {
			env := newTaskTestEnv(t)
			cfg := tt.handlerCfg
			toState := orchestrator.ToHandlerState(cfg)
			subj := env.handler(t, cfg)

			// ---- happy path: root-managed keys ----

			t.Run(fmt.Sprintf("should %s root key", tt.name), func(t *testing.T) {
				key0 := createKey(t, env.rootKs, model.Key{
					TenantID:           env.tenant.ID,
					Kind:               "K0",
					ManagedBy:          rootName,
					LifeCycleState:     toState,
					KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
				})

				resp := runTask(t, subj, taskDataForKey(t, key0))

				assertTaskDone(t, resp)
				assertKeyState(t, env.rootKs, key0, model.KeyProcessingCompleted, toState)
			})

			t.Run(fmt.Sprintf("should %s non-root key", tt.name), func(t *testing.T) {
				pc := createParentChain(t, env.rootMgr, env.rootKs, env.rootKvs, env.tenant.ID, rootName)
				key1 := createKey(t, env.rootKs, model.Key{
					TenantID:           env.tenant.ID,
					Kind:               "K1",
					ParentID:           new(pc.key0.ID),
					ManagedBy:          rootName,
					LifeCycleState:     toState,
					KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
				})

				resp := runTask(t, subj, taskDataForKey(t, key1))

				assertTaskDone(t, resp)
				assertKeyState(t, env.rootKs, key1, model.KeyProcessingCompleted, toState)
			})

			// ---- happy path: remote-managed key with RPC sealer ----

			t.Run(fmt.Sprintf("should %s remote-managed key with RPC sealer", tt.name), func(t *testing.T) {
				pc := createParentChain(t, env.rootMgr, env.rootKs, env.rootKvs, env.tenant.ID, rootName)
				key2 := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, "agent-1", toState)

				agentSrv, _ := startRemoteAgent(t, env, "root")
				seedAgentTenant(t, agentSrv.db, env.tenant.ID)

				resp := runTask(t,
					env.handlerWith(cfg, nil, newRegistry(t, "agent-1", agentSrv), nil),
					taskDataForKey(t, key2),
				)

				assertTaskDone(t, resp)
				assertKeyState(t, env.rootKs, key2, model.KeyProcessingCompleted, toState)
				assertKeyState(t, agentSrv.keyStore, key2, model.KeyProcessingCompleted, toState)
			})

			t.Run(fmt.Sprintf("should %s remote-managed key when key already exists on agent", tt.name), func(t *testing.T) {
				pc := createParentChain(t, env.rootMgr, env.rootKs, env.rootKvs, env.tenant.ID, rootName)
				key2 := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, "agent-1", toState)

				agentSrv, agentStores := startRemoteAgent(t, env, "root")
				seedAgentTenant(t, agentSrv.db, env.tenant.ID)

				existingAgentKey := model.NewKey(key2.TenantID, key2.Name, string(key2.Kind), key2.ParentID, key2.ManagedBy, nil)
				existingAgentKey.ID = key2.ID
				existingAgentKey.LifeCycleState = model.KeyLifeCyclePreActivation
				existingAgentKey.KeyProcessingState = model.KeyProcessingState{Status: model.KeyProcessingCompleted}
				require.NoError(t, agentStores.keyStore.CreateKey(t.Context(), existingAgentKey))

				resp := runTask(t,
					env.handlerWith(cfg, nil, newRegistry(t, "agent-1", agentSrv), nil),
					taskDataForKey(t, key2),
				)

				assertTaskDone(t, resp)
				assertKeyState(t, env.rootKs, key2, model.KeyProcessingCompleted, toState)
				assertKeyState(t, agentSrv.keyStore, key2, model.KeyProcessingCompleted, toState)
			})
		})
	}
}

// ---------------------------------------------------------------------------
// Rotation handler
// ---------------------------------------------------------------------------

func TestRotate_Handler(t *testing.T) {
	t.Run("should provision the next key version", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		subj, req := beginRotation(t, env, pc.key1)
		want := material(t, env.mgr, pc.key1, pc.kv1.Version)

		runTaskToCompletion(t, subj, &req)

		kv := getKeyVersion(t, env.rootKvs, pc.key1, pc.kv1.Version+1, 1)
		assert.Equal(t, model.KeyVersionUsable, kv.ProcessingState)
		assert.NotEqual(t, want, material(t, env.mgr, pc.key1, kv.Version))
		assert.Equal(t, want, material(t, env.mgr, pc.key1, pc.kv1.Version))
		assertVersionCount(t, env.rootKvs, pc.key1, 2)
		assertKeyState(t, env.rootKs, pc.key1, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
	})

	// Accepted trade-off: a replay after a lost response bumps one extra version.
	t.Run("should bump again when a committed provision phase is replayed", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		subj, req := beginRotation(t, env, pc.key1)
		replay := req
		runTaskPhase(t, subj, &req)
		want := material(t, env.mgr, pc.key1, pc.kv1.Version+1)

		runTaskPhase(t, subj, &replay)

		assert.Equal(t, model.KeyVersionUsable, getKeyVersion(t, env.rootKvs, pc.key1, pc.kv1.Version+2, 1).ProcessingState)
		assert.Equal(t, want, material(t, env.mgr, pc.key1, pc.kv1.Version+1))
		runTaskToCompletion(t, subj, &replay)
		assertVersionCount(t, env.rootKvs, pc.key1, 3)
		assertKeyState(t, env.rootKs, pc.key1, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
	})

	for _, lifecycle := range []model.KeyLifeCycleState{model.KeyLifeCycleActive, model.KeyLifeCycleSuspended} {
		t.Run("should reseal retained versions of "+string(lifecycle)+" child", func(t *testing.T) {
			env, pc := newPublicationEnv(t)
			child := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, rootName, model.KeyLifeCycleActive)
			createMaterialVersion(t, env, child, 1, pc.kv1)
			createMaterialVersion(t, env, child, 2, pc.kv1)
			want := [][]byte{material(t, env.mgr, child, 1), material(t, env.mgr, child, 2)}
			require.NoError(t, env.rootKs.UpdateKeyStates(t.Context(), store.UpdateKeyStatesQuery{
				ID: child.ID, TenantID: child.TenantID,
				FromState: []model.KeyLifeCycleState{model.KeyLifeCycleActive}, ToState: lifecycle,
				FromStatus: []model.KeyProcessingStatus{model.KeyProcessingPending}, ToStatus: model.KeyProcessingCompleted,
			}))
			subj, req := beginRotation(t, env, pc.key1)

			runTaskToCompletion(t, subj, &req)

			for _, version := range []int{1, 2} {
				kv := getKeyVersion(t, env.rootKvs, child, version, 2)
				assert.Equal(t, new(pc.kv1.Version+1), kv.ParentKeyVersion)
				assert.Equal(t, lifecycle, kv.LifeCycleState)
				assert.Equal(t, model.KeyVersionUsable, kv.ProcessingState)
			}
			assertKeyState(t, env.rootKs, child, model.KeyProcessingCompleted, lifecycle)
			// Resume must retain both material versions and their sealing revisions.
			require.NoError(t, env.rootKs.UpdateKeyStates(t.Context(), store.UpdateKeyStatesQuery{
				ID: child.ID, TenantID: child.TenantID,
				FromState: []model.KeyLifeCycleState{lifecycle}, ToState: model.KeyLifeCycleActive,
				FromStatus: []model.KeyProcessingStatus{model.KeyProcessingCompleted}, ToStatus: model.KeyProcessingPending,
			}))
			resume := env.handler(t, orchestrator.ResumeHandlerConfig())
			assertTaskDone(t, runTask(t, resume, taskDataForKey(t, child)))
			assertVersionCount(t, env.rootKvs, child, 4)
			assertKeyState(t, env.rootKs, child, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
			assert.Equal(t, want[0], material(t, env.mgr, child, 1))
			assert.Equal(t, want[1], material(t, env.mgr, child, 2))
		})
	}

	t.Run("should finish an older resealing plan when the parent rotates again", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		child := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, rootName, model.KeyLifeCycleActive)
		createActivatingVersion(t, env.rootKvs, child) // Left behind under parent version 1.
		activate := env.handler(t, orchestrator.ActivateHandlerConfig())
		childReq := newTaskRequest(t, child)
		rotate, req := beginRotation(t, env, pc.key1)
		runTaskToCompletion(t, rotate, &req) // Complete rotation to parent version 2.
		runTaskPhase(t, activate, &childReq) // Provision the child under parent version 1.
		want := material(t, env.mgr, child, 1)
		runTaskPhase(t, activate, &childReq) // Create the resealing plan targeting parent version 2.

		rotate, req = beginRotation(t, env, pc.key1)
		runTaskToCompletion(t, rotate, &req) // Provision parent version 3 and reconcile both child revisions.
		runTaskToCompletion(t, activate, &childReq)

		kv, err := orchestrator.CurrentKeyVersion(t.Context(), env.rootKvs, child.TenantID, child.ID)
		require.NoError(t, err)
		assert.Equal(t, new(pc.kv1.Version+2), kv.ParentKeyVersion)
		assert.Equal(t, want, material(t, env.mgr, child, 1))
		assertKeyState(t, env.rootKs, child, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
	})

	t.Run("should reseal remote child without regenerating material", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		agent, remote := startRemoteAgent(t, env, rootName)
		seedAgentTenant(t, agent.db, env.tenant.ID)
		registry := newRegistry(t, "agent-1", agent)
		child := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, "agent-1", model.KeyLifeCycleActive)
		activate := env.handlerWith(orchestrator.ActivateHandlerConfig(), nil, registry, nil)
		assertTaskDone(t, runTask(t, activate, taskDataForKey(t, child)))
		want := material(t, remote.manager, child, 1)
		_, req := beginRotation(t, env, pc.key1)
		subj := env.handlerWith(orchestrator.RotateHandlerConfig(), nil, registry, nil)

		runTaskToCompletion(t, subj, &req)

		for _, versions := range []store.KeyVersion{env.rootKvs, agent.kvStore} {
			kv := getKeyVersion(t, versions, child, 1, 2)
			assert.Equal(t, new(pc.kv1.Version+1), kv.ParentKeyVersion)
			assert.Equal(t, model.KeyVersionUsable, kv.ProcessingState)
			assertVersionCount(t, versions, child, 2)
		}
		assert.Equal(t, want, material(t, remote.manager, child, 1))
		assertKeyState(t, env.rootKs, pc.key1, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
	})

	t.Run("should reseal remote child idempotently when root retries after the agent committed", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		agent, remote := startRemoteAgent(t, env, rootName)
		seedAgentTenant(t, agent.db, env.tenant.ID)
		registry := newRegistry(t, "agent-1", agent)
		child := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, "agent-1", model.KeyLifeCycleActive)
		activate := env.handlerWith(orchestrator.ActivateHandlerConfig(), nil, registry, nil)
		assertTaskDone(t, runTask(t, activate, taskDataForKey(t, child)))
		want := material(t, remote.manager, child, 1)
		_, req := beginRotation(t, env, pc.key1)
		subj := env.handlerWith(orchestrator.RotateHandlerConfig(), nil, registry, nil)
		broken := env.handlerWith(orchestrator.RotateHandlerConfig(), rollbackPhase{storesql.NewTransactor(env.rootDB)}, registry, nil)
		runTaskPhase(t, subj, &req) // Provision the target version.
		runTaskPhase(t, subj, &req) // Create the child resealing plan.

		resp := runTaskPhase(t, broken, &req) // The agent commits; root rolls back.

		assertTaskRetry(t, resp)
		assert.Equal(t, model.KeyVersionResealing, getKeyVersion(t, env.rootKvs, child, 1, 2).ProcessingState)
		resealed := getKeyVersion(t, agent.kvStore, child, 1, 2)
		assert.Equal(t, model.KeyVersionUsable, resealed.ProcessingState)

		runTaskToCompletion(t, subj, &req) // Root retries the same reseal.

		assert.Equal(t, resealed, getKeyVersion(t, agent.kvStore, child, 1, 2))
		assertVersionCount(t, agent.kvStore, child, 2)
		assert.Equal(t, want, material(t, remote.manager, child, 1))
		assert.Equal(t, model.KeyVersionUsable, getKeyVersion(t, env.rootKvs, child, 1, 2).ProcessingState)
		assertKeyState(t, env.rootKs, pc.key1, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
	})
}

// ---------------------------------------------------------------------------
// Rotation healing: Active+Failed keys are rotatable again
// ---------------------------------------------------------------------------

func TestRotate_Heal(t *testing.T) {
	rotate := orchestrator.RotateHandlerConfig()
	// noManager fails GenerateAndSealLocalSecret after the version step committed.
	noManager := func(env *taskTestEnv, cfg orchestrator.HandlerConfig) *orchestrator.TaskHandler {
		return orchestrator.NewTaskHandler(cfg, storesql.NewTransactor(env.rootDB), nil, nil, env.rootCfg)
	}

	t.Run("rotation failed -> rotate", func(t *testing.T) {
		t.Run("should reuse the activating version and reseal children", func(t *testing.T) {
			env, pc := newPublicationEnv(t)
			child := createKey(t, env.rootKs, model.Key{
				TenantID: env.tenant.ID, Kind: "K2", ParentID: &pc.key1.ID, ManagedBy: rootName,
				LifeCycleState:     model.KeyLifeCycleActive,
				KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
			})
			createMaterialVersion(t, env, child, 1, pc.kv1)
			want := material(t, env.mgr, child, 1)
			claimKey(t, env, pc.key1, rotate, rotateFilters...)
			assertTaskFailed(t, runTask(t, noManager(env, rotate), taskDataForKey(t, pc.key1)))
			assertKeyState(t, env.rootKs, pc.key1, model.KeyProcessingFailed, model.KeyLifeCycleActive)
			assert.Equal(t, model.KeyVersionActivating, getKeyVersion(t, env.rootKvs, pc.key1, pc.kv1.Version+1, 1).ProcessingState)

			req := claimKey(t, env, pc.key1, rotate, rotateFilters...)
			runTaskToCompletion(t, env.handler(t, rotate), &req)

			assertVersionCount(t, env.rootKvs, pc.key1, 2)
			assert.Equal(t, model.KeyVersionUsable, getKeyVersion(t, env.rootKvs, pc.key1, pc.kv1.Version+1, 1).ProcessingState)
			assertKeyState(t, env.rootKs, pc.key1, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
			kv := getKeyVersion(t, env.rootKvs, child, 1, 2)
			assert.Equal(t, model.KeyVersionUsable, kv.ProcessingState)
			assert.Equal(t, new(pc.kv1.Version+1), kv.ParentKeyVersion)
			assert.Equal(t, want, material(t, env.mgr, child, 1))
		})

		t.Run("should reuse the activating version of a remote key", func(t *testing.T) {
			env, pc := newPublicationEnv(t)
			agent, remote := startRemoteAgent(t, env, rootName)
			seedAgentTenant(t, agent.db, env.tenant.ID)
			registry := newRegistry(t, "agent-1", agent)
			key := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, "agent-1", model.KeyLifeCycleActive)
			assertTaskDone(t, runTask(t, env.handlerWith(orchestrator.ActivateHandlerConfig(), nil, registry, nil), taskDataForKey(t, key)))
			claimKey(t, env, key, rotate, rotateFilters...)
			// The agent is unreachable, so the bumped version is left activating.
			assertTaskFailed(t, runTask(t, env.handlerWith(rotate, nil, emptyRegistry(t), nil), taskDataForKey(t, key)))
			assertKeyState(t, env.rootKs, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
			assert.Equal(t, model.KeyVersionActivating, getKeyVersion(t, env.rootKvs, key, 2, 1).ProcessingState)

			req := claimKey(t, env, key, rotate, rotateFilters...)
			runTaskToCompletion(t, env.handlerWith(rotate, nil, registry, nil), &req)

			for _, versions := range []store.KeyVersion{env.rootKvs, agent.kvStore} {
				assertVersionCount(t, versions, key, 2)
				assert.Equal(t, model.KeyVersionUsable, getKeyVersion(t, versions, key, 2, 1).ProcessingState)
			}
			assert.NotEqual(t, material(t, remote.manager, key, 1), material(t, remote.manager, key, 2))
			assertKeyState(t, env.rootKs, key, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
		})
	})

	// A key that never finished activation has no material to rotate; it is
	// healed through activation instead.
	activationFailed := func(t *testing.T) (*taskTestEnv, model.Key, model.Key) {
		t.Helper()
		env, pc := newPublicationEnv(t)
		parent := createKey(t, env.rootKs, model.Key{
			TenantID: env.tenant.ID, Kind: "K1", ParentID: &pc.key0.ID, ManagedBy: rootName,
			LifeCycleState:     model.KeyLifeCycleActive,
			KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
		})
		child := createKeyWithState(t, env.rootKs, env.tenant.ID, parent.ID, rootName, model.KeyLifeCycleActive)
		// The parent has no usable version, so activation fails before creating one.
		assertTaskFailed(t, runTask(t, env.handler(t, orchestrator.ActivateHandlerConfig()), taskDataForKey(t, child)))
		assertKeyState(t, env.rootKs, child, model.KeyProcessingFailed, model.KeyLifeCycleActive)
		assertVersionCount(t, env.rootKvs, child, 0)
		// Resolve the cause.
		createMaterialVersion(t, env, parent, 1, pc.kv0)
		return env, parent, child
	}
	// activationFailedRemotely leaves an activating first version behind
	// because the agent was unreachable.
	activationFailedRemotely := func(t *testing.T) (*taskTestEnv, *agentServer, *grpcconn.Registry, model.Key) {
		t.Helper()
		env, pc := newPublicationEnv(t)
		agent, _ := startRemoteAgent(t, env, rootName)
		seedAgentTenant(t, agent.db, env.tenant.ID)
		registry := newRegistry(t, "agent-1", agent)
		key := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, "agent-1", model.KeyLifeCycleActive)
		assertTaskFailed(t, runTask(t,
			env.handlerWith(orchestrator.ActivateHandlerConfig(), nil, emptyRegistry(t), nil),
			taskDataForKey(t, key),
		))
		assertKeyState(t, env.rootKs, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
		assert.Equal(t, model.KeyVersionActivating, getKeyVersion(t, env.rootKvs, key, 1, 1).ProcessingState)
		return env, agent, registry, key
	}

	t.Run("activation failed -> rotate", func(t *testing.T) {
		t.Run("should fail without side effects when no version exists", func(t *testing.T) {
			env, _, child := activationFailed(t)
			claimKey(t, env, child, rotate, rotateFilters...)

			resp := runTask(t, env.handler(t, rotate), taskDataForKey(t, child))

			assertTaskFailed(t, resp)
			assertKeyState(t, env.rootKs, child, model.KeyProcessingFailed, model.KeyLifeCycleActive)
			assertVersionCount(t, env.rootKvs, child, 0)
		})

		t.Run("should fail without touching the activating first version", func(t *testing.T) {
			env, agent, registry, key := activationFailedRemotely(t)
			claimKey(t, env, key, rotate, rotateFilters...)

			resp := runTask(t, env.handlerWith(rotate, nil, registry, nil), taskDataForKey(t, key))

			assertTaskFailed(t, resp)
			assertKeyState(t, env.rootKs, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
			assertVersionCount(t, env.rootKvs, key, 1)
			assert.Equal(t, model.KeyVersionActivating, getKeyVersion(t, env.rootKvs, key, 1, 1).ProcessingState)
			assertVersionCount(t, agent.kvStore, key, 0)
		})

		t.Run("should fail a descendant without material during cascading rotation", func(t *testing.T) {
			env, parent, child := activationFailed(t)
			_, err := orchestrator.ApplyKeyAction(t.Context(), store.Stores{Keys: env.rootKs}, &stubPreparer{},
				orchestrator.ApplyKeyActionRequest{
					TenantID: parent.TenantID, KeyID: parent.ID, KeyFilters: rotateFilters,
					HandlerConfig: rotate, IsCascading: true,
				})
			require.NoError(t, err)
			assertKeyState(t, env.rootKs, child, model.KeyProcessingRotating, model.KeyLifeCycleActive)
			parentReq := newTaskRequest(t, parent)
			runTaskToCompletion(t, env.handler(t, rotate), &parentReq)

			resp := runTask(t, env.handler(t, rotate), taskDataForKey(t, child))

			assertTaskFailed(t, resp)
			assertKeyState(t, env.rootKs, child, model.KeyProcessingFailed, model.KeyLifeCycleActive)
			assertVersionCount(t, env.rootKvs, child, 0)
			assertKeyState(t, env.rootKs, parent, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
			assert.Equal(t, model.KeyVersionUsable, getKeyVersion(t, env.rootKvs, parent, 2, 1).ProcessingState)
		})
	})

	t.Run("activation failed -> activate", func(t *testing.T) {
		activate := orchestrator.ActivateHandlerConfig()

		t.Run("should create the first version", func(t *testing.T) {
			env, parent, child := activationFailed(t)
			req := claimKey(t, env, child, activate, activeFilter)

			runTaskToCompletion(t, env.handler(t, activate), &req)

			kv := assertKeyVersionCreated(t, env.rootKvs, child.TenantID, child.ID)
			assert.Equal(t, 1, kv.Version)
			assert.Equal(t, parent.ID, *kv.ParentKeyID)
			assert.Equal(t, new(1), kv.ParentKeyVersion)
			assert.NotEmpty(t, material(t, env.mgr, child, 1))
			assertKeyState(t, env.rootKs, child, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
		})

		t.Run("should reuse the activating first version", func(t *testing.T) {
			env, agent, registry, key := activationFailedRemotely(t)
			req := claimKey(t, env, key, activate, activeFilter)

			runTaskToCompletion(t, env.handlerWith(activate, nil, registry, nil), &req)

			rootKV := assertKeyVersionCreated(t, env.rootKvs, key.TenantID, key.ID)
			agentKV := assertKeyVersionCreated(t, agent.kvStore, key.TenantID, key.ID)
			assert.Equal(t, 1, rootKV.Version)
			assert.Equal(t, rootKV.Version, agentKV.Version)
			assertKeyState(t, env.rootKs, key, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
			assertKeyState(t, agent.keyStore, key, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
		})
	})

	t.Run("reactivation after suspension failed -> rotate", func(t *testing.T) {
		activate := orchestrator.ActivateHandlerConfig()

		t.Run("should activate the key on the agent before publishing the new version", func(t *testing.T) {
			env, pc := newPublicationEnv(t)
			agent, _ := startRemoteAgent(t, env, rootName)
			seedAgentTenant(t, agent.db, env.tenant.ID)
			registry := newRegistry(t, "agent-1", agent)
			key := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, "agent-1", model.KeyLifeCycleActive)
			assertTaskDone(t, runTask(t, env.handlerWith(activate, nil, registry, nil), taskDataForKey(t, key)))
			suspend := orchestrator.SuspendHandlerConfig()
			claimKey(t, env, key, suspend, orchestrator.KeyFilter{
				LifeCycleState: model.KeyLifeCycleActive, Status: []model.KeyProcessingStatus{model.KeyProcessingCompleted},
			})
			assertTaskDone(t, runTask(t, env.handlerWith(suspend, nil, registry, nil), taskDataForKey(t, key)))
			claimKey(t, env, key, activate, suspendedFilter)
			// The agent is unreachable, so it keeps the key suspended.
			assertTaskFailed(t, runTask(t, env.handlerWith(activate, nil, emptyRegistry(t), nil), taskDataForKey(t, key)))
			assertKeyState(t, env.rootKs, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)
			assertKeyState(t, agent.keyStore, key, model.KeyProcessingCompleted, model.KeyLifeCycleSuspended)

			req := claimKey(t, env, key, rotate, rotateFilters...)
			runTaskToCompletion(t, env.handlerWith(rotate, nil, registry, nil), &req)

			assertKeyState(t, env.rootKs, key, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
			assertKeyState(t, agent.keyStore, key, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
			for _, versions := range []store.KeyVersion{env.rootKvs, agent.kvStore} {
				kv := getKeyVersion(t, versions, key, 2, 1)
				assert.Equal(t, model.KeyVersionUsable, kv.ProcessingState)
				assert.Equal(t, model.KeyLifeCycleActive, kv.LifeCycleState)
			}
		})

		t.Run("should complete a pending resealing revision without duplicating it", func(t *testing.T) {
			env, pc := newPublicationEnv(t)
			key := createKey(t, env.rootKs, model.Key{
				TenantID: env.tenant.ID, Kind: "K2", ParentID: &pc.key1.ID, ManagedBy: rootName,
				LifeCycleState:     model.KeyLifeCycleActive,
				KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
			})
			createMaterialVersion(t, env, key, 1, pc.kv1)
			want := material(t, env.mgr, key, 1)
			setKeyState(t, env, key, model.KeyLifeCycleActive, model.KeyLifeCycleSuspended, model.KeyProcessingCompleted)
			// The parent rotation plans the reseal but is abandoned before publishing it.
			parentRotate, parentReq := beginRotation(t, env, pc.key1)
			runTaskPhase(t, parentRotate, &parentReq) // Provision the parent version.
			runTaskPhase(t, parentRotate, &parentReq) // Create the resealing plan.
			require.Equal(t, model.KeyVersionResealing, getKeyVersion(t, env.rootKvs, key, 1, 2).ProcessingState)
			require.NoError(t, env.rootKs.UpdateKeyStates(t.Context(), store.UpdateKeyStatesQuery{
				ID: pc.key1.ID, TenantID: pc.key1.TenantID,
				FromState: []model.KeyLifeCycleState{model.KeyLifeCycleActive}, ToState: model.KeyLifeCycleActive,
				FromStatus: []model.KeyProcessingStatus{model.KeyProcessingRotating}, ToStatus: model.KeyProcessingCompleted,
			}))
			// Reactivation refuses the resealing revision.
			claimKey(t, env, key, activate, suspendedFilter)
			assertTaskFailed(t, runTask(t, env.handler(t, activate), taskDataForKey(t, key)))
			assertKeyState(t, env.rootKs, key, model.KeyProcessingFailed, model.KeyLifeCycleActive)

			req := claimKey(t, env, key, rotate, rotateFilters...)
			runTaskToCompletion(t, env.handler(t, rotate), &req)

			assertVersionCount(t, env.rootKvs, key, 3)
			resealed := getKeyVersion(t, env.rootKvs, key, 1, 2)
			assert.Equal(t, model.KeyVersionUsable, resealed.ProcessingState)
			assert.Equal(t, new(pc.kv1.Version+1), resealed.ParentKeyVersion)
			assert.Equal(t, want, material(t, env.mgr, key, 1))
			rotated := getKeyVersion(t, env.rootKvs, key, 2, 1)
			assert.Equal(t, model.KeyVersionUsable, rotated.ProcessingState)
			assert.Equal(t, new(pc.kv1.Version+1), rotated.ParentKeyVersion)
			assertKeyState(t, env.rootKs, key, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
		})

		t.Run("should reseal a suspended child and keep it suspended", func(t *testing.T) {
			env, pc := newPublicationEnv(t)
			child := createKey(t, env.rootKs, model.Key{
				TenantID: env.tenant.ID, Kind: "K2", ParentID: &pc.key1.ID, ManagedBy: rootName,
				LifeCycleState:     model.KeyLifeCycleActive,
				KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
			})
			createMaterialVersion(t, env, child, 1, pc.kv1)
			want := material(t, env.mgr, child, 1)
			setKeyState(t, env, child, model.KeyLifeCycleActive, model.KeyLifeCycleSuspended, model.KeyProcessingCompleted)
			setKeyState(t, env, pc.key1, model.KeyLifeCycleActive, model.KeyLifeCycleSuspended, model.KeyProcessingCompleted)
			claimKey(t, env, pc.key1, activate, suspendedFilter)
			assertTaskFailed(t, runTask(t, noManager(env, activate), taskDataForKey(t, pc.key1)))
			assertKeyState(t, env.rootKs, pc.key1, model.KeyProcessingFailed, model.KeyLifeCycleActive)

			req := claimKey(t, env, pc.key1, rotate, rotateFilters...)
			runTaskToCompletion(t, env.handler(t, rotate), &req)

			assertKeyState(t, env.rootKs, pc.key1, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
			assertKeyState(t, env.rootKs, child, model.KeyProcessingCompleted, model.KeyLifeCycleSuspended)
			kv := getKeyVersion(t, env.rootKvs, child, 1, 2)
			assert.Equal(t, model.KeyVersionUsable, kv.ProcessingState)
			assert.Equal(t, model.KeyLifeCycleSuspended, kv.LifeCycleState)
			assert.Equal(t, new(pc.kv1.Version+1), kv.ParentKeyVersion)
			setKeyState(t, env, child, model.KeyLifeCycleSuspended, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
			assert.Equal(t, want, material(t, env.mgr, child, 1))
		})
	})
}

// rotateFilters mirrors the key filters of the RotateKey API.
var rotateFilters = []orchestrator.KeyFilter{{
	LifeCycleState: model.KeyLifeCycleActive,
	Status:         []model.KeyProcessingStatus{model.KeyProcessingCompleted, model.KeyProcessingFailed},
}}

// activeFilter mirrors the ActivateKey API filter for active keys.
var activeFilter = orchestrator.KeyFilter{
	LifeCycleState: model.KeyLifeCycleActive,
	Status:         []model.KeyProcessingStatus{model.KeyProcessingCompleted, model.KeyProcessingFailed},
}

var suspendedFilter = orchestrator.KeyFilter{
	LifeCycleState: model.KeyLifeCycleSuspended,
	Status:         []model.KeyProcessingStatus{model.KeyProcessingCompleted},
}

// claimKey claims a single key for cfg the way the key API does and returns a
// task request for it.
func claimKey(t *testing.T, env *taskTestEnv, key model.Key, cfg orchestrator.HandlerConfig, filters ...orchestrator.KeyFilter) orbital.TaskRequest {
	t.Helper()
	_, err := orchestrator.ApplyKeyAction(t.Context(), store.Stores{Keys: env.rootKs}, &stubPreparer{},
		orchestrator.ApplyKeyActionRequest{
			TenantID: key.TenantID, KeyID: key.ID, KeyFilters: filters, HandlerConfig: cfg,
		})
	require.NoError(t, err)
	return newTaskRequest(t, key)
}

func setKeyState(t *testing.T, env *taskTestEnv, key model.Key, from, to model.KeyLifeCycleState, status model.KeyProcessingStatus) {
	t.Helper()
	require.NoError(t, env.rootKs.UpdateKeyStates(t.Context(), store.UpdateKeyStatesQuery{
		ID: key.ID, TenantID: key.TenantID,
		FromState: []model.KeyLifeCycleState{from}, ToState: to,
		FromStatus: []model.KeyProcessingStatus{status}, ToStatus: status,
	}))
}

func TestTaskCheckpointRollback(t *testing.T) {
	for _, cfg := range []orchestrator.HandlerConfig{
		orchestrator.ActivateHandlerConfig(), orchestrator.SuspendHandlerConfig(),
	} {
		t.Run("should preserve working state for "+orchestrator.HandlerType(cfg), func(t *testing.T) {
			env, pc := newPublicationEnv(t)
			key := createKey(t, env.rootKs, model.Key{
				TenantID: env.tenant.ID, Kind: "K1", ParentID: &pc.key0.ID, ManagedBy: rootName,
				LifeCycleState:     orchestrator.ToHandlerState(cfg),
				KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
			})
			req := newTaskRequest(t, key)
			req.WorkingState = []byte(`{"memo":"keep"}`)
			subj := env.handlerWith(cfg, rollbackPhase{storesql.NewTransactor(env.rootDB)}, nil, nil)

			resp := orbital.ExecuteHandler(t.Context(), subj.Handle, req)

			assertTaskRetry(t, resp)
			assert.Equal(t, req.WorkingState, resp.WorkingState)
			assertKeyState(t, env.rootKs, key, model.KeyProcessingPending, key.LifeCycleState)
			runTaskToCompletion(t, env.handler(t, cfg), &req)
			var state map[string]any
			require.NoError(t, json.Unmarshal(req.WorkingState, &state))
			assert.Equal(t, "keep", state["memo"])
			assertKeyState(t, env.rootKs, key, model.KeyProcessingCompleted, key.LifeCycleState)
		})
	}

	t.Run("should reuse remote material after root rollback", func(t *testing.T) {
		env, pc := newPublicationEnv(t)
		agent, remote := startRemoteAgent(t, env, rootName)
		seedAgentTenant(t, agent.db, env.tenant.ID)
		registry := newRegistry(t, "agent-1", agent)
		key := createKeyWithState(t, env.rootKs, env.tenant.ID, pc.key1.ID, "agent-1", model.KeyLifeCycleActive)
		cfg := orchestrator.ActivateHandlerConfig()
		subj := env.handlerWith(cfg, nil, registry, nil)
		req := newTaskRequest(t, key)
		broken := env.handlerWith(cfg, rollbackPhase{storesql.NewTransactor(env.rootDB)}, registry, nil)

		resp := runTaskPhase(t, broken, &req) // The agent write survives the root rollback.

		assertTaskRetry(t, resp)
		assertVersionCount(t, env.rootKvs, key, 0)
		assert.Equal(t, model.KeyVersionUsable, getKeyVersion(t, agent.kvStore, key, 1, 1).ProcessingState)
		want := material(t, remote.manager, key, 1)
		runTaskToCompletion(t, subj, &req)
		assert.Equal(t, want, material(t, remote.manager, key, 1))
		assertVersionCount(t, env.rootKvs, key, 1)
		assertVersionCount(t, agent.kvStore, key, 1)
		assertKeyState(t, env.rootKs, key, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
	})
}

// ---------------------------------------------------------------------------
// Shared test environment
// ---------------------------------------------------------------------------

// taskTestEnv bundles the common infrastructure every task handler test needs:
// a database, stores, a tenant, the key hierarchy, and a fully wired manager.
type taskTestEnv struct {
	rootDB    *sql.DB
	rootKs    store.Key
	rootKvs   store.KeyVersion
	tenant    model.Tenant
	hierarchy spec.KeyHierarchy
	rootCfg   *config.RootConfig
	rootMgr   *keyprocessor.RootManager
	mgr       *keyprocessor.Manager
}

// ---------------------------------------------------------------------------
// Remote agent helpers
// ---------------------------------------------------------------------------

// agentStores gives direct access to the agent-side stores used during a test.
type agentStores struct {
	keyStore store.Key
	kvStore  store.KeyVersion
	manager  *keyprocessor.Manager
}

func newTaskTestEnv(t *testing.T) *taskTestEnv {
	t.Helper()

	db := newRootDB(t)
	ks := storesql.NewKeyStore(db)
	kvs := storesql.NewKeyVersionStore(db)
	tenant := createTenant(t, db)

	hierarchy := spec.KeyHierarchy{
		Name: "production-hierarchy",
		KeySpecs: []spec.KeySpec{
			{Kind: "K0", Role: spec.KeyRoleRoot, Algorithm: cryptor.KeyAlgorithmAES256},
			{Kind: "K1", Role: spec.KeyRoleKek, Algorithm: cryptor.KeyAlgorithmAES256},
			{Kind: "K2", Role: spec.KeyRoleTek, Algorithm: cryptor.KeyAlgorithmAES256},
			{Kind: "K3", Role: spec.KeyRoleDek, Algorithm: cryptor.KeyAlgorithmAES256},
		},
	}

	rootMgr := newTestRootManager(t, db)

	mgr, err := keyprocessor.NewManager(t.Context(), keyprocessor.ManagerConfig{
		KeyStore:        ks,
		KeyVersionStore: kvs,
		Bindings: map[model.KeyKind]spec.KeyBinding{
			"K0": newTestBinding(t),
			"K1": newTestBinding(t),
		},
		Hierarchy:   hierarchy,
		RootManager: rootMgr,
	})
	require.NoError(t, err)

	return &taskTestEnv{
		rootDB:    db,
		rootKs:    ks,
		rootKvs:   kvs,
		tenant:    tenant,
		hierarchy: hierarchy,
		rootCfg: &config.RootConfig{
			Name:      rootName,
			Hierarchy: hierarchy,
		},
		rootMgr: rootMgr,
		mgr:     mgr,
	}
}

// handler returns the default TaskHandler backed by the env's stores, an empty
// registry, and the env's key-processor manager.
func (e *taskTestEnv) handler(t *testing.T, cfg orchestrator.HandlerConfig) *orchestrator.TaskHandler {
	t.Helper()
	return orchestrator.NewTaskHandler(
		cfg, storesql.NewTransactor(e.rootDB), emptyRegistry(t), e.mgr, e.rootCfg,
	)
}

// handlerWith builds a TaskHandler, applying non-nil overrides on top of the
// env defaults (nil transactor -> env DB, nil manager -> env manager).
func (e *taskTestEnv) handlerWith(
	cfg orchestrator.HandlerConfig,
	transactor store.Transactor,
	registry *grpcconn.Registry,
	manager *keyprocessor.Manager,
) *orchestrator.TaskHandler {
	if transactor == nil {
		transactor = storesql.NewTransactor(e.rootDB)
	}
	if manager == nil {
		manager = e.mgr
	}
	return orchestrator.NewTaskHandler(cfg, transactor, registry, manager, e.rootCfg)
}

// startRemoteAgent spins up a gRPC agent server whose K2 key binding uses an
// RPC sealer backed by rootSealerName. It returns the running server and the
// underlying agent-side stores for assertion purposes.
func startRemoteAgent(t *testing.T, env *taskTestEnv, rootSealerName string) (*agentServer, agentStores) {
	t.Helper()

	rootSealerSrv := startAgentServerFromDB(t, newAgentDB(t), nil, newTestSealer(t))

	agentDB := newAgentDB(t)
	agentKeyStore := storesql.NewKeyStore(agentDB)
	agentKVStore := storesql.NewKeyVersionStore(agentDB)

	agentMgr, err := keyprocessor.NewManager(t.Context(), keyprocessor.ManagerConfig{
		KeyStore:        agentKeyStore,
		KeyVersionStore: agentKVStore,
		Bindings: map[model.KeyKind]spec.KeyBinding{
			"K2": {
				SealerSpec:        newTestSealerSpec(t),
				CryptorSpec:       newTestCryptorSpec(),
				VaultSpec:         newTestVaultSpec(),
				ParentKeyProvider: &spec.ParentKeyProviderRef{AgentName: rootSealerName},
			},
		},
		Hierarchy: env.hierarchy,
		Registry:  newRegistry(t, rootSealerName, rootSealerSrv),
	})
	require.NoError(t, err)

	srv := startAgentServerFromDB(t, agentDB, agentMgr, nil)
	return srv, agentStores{keyStore: agentKeyStore, kvStore: agentKVStore, manager: agentMgr}
}

// ---------------------------------------------------------------------------
// Helpers local to this file
// ---------------------------------------------------------------------------

func jsonMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

func renameTenantTable(t *testing.T, db *sql.DB) {
	t.Helper()
	_, err := db.ExecContext(t.Context(), "ALTER TABLE tenants RENAME TO tenants_hidden")
	require.NoError(t, err)
}

func createKeyVersion(
	t *testing.T,
	db store.KeyVersion,
	tenantID, keyID string,
	version int,
	parentID *string,
	parentKeyVersion *int,
	opts ...func(*model.KeyVersion),
) model.KeyVersion {
	t.Helper()
	kv := model.NewKeyVersion(tenantID, keyID, version, parentID, parentKeyVersion)
	for _, opt := range opts {
		opt(&kv)
	}
	res, err := db.CreateKeyVersion(t.Context(), store.CreateKeyVersionQuery{KeyVersion: kv})
	require.NoError(t, err)
	return res.KeyVersion
}
