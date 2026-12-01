package orchestrator_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"testing"
	"time"
	"uuid"

	"github.com/openkcm/orbital"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openkcm/krypton/internal/keyoperator"
	"github.com/openkcm/krypton/internal/keyprocessor"
	"github.com/openkcm/krypton/internal/orchestrator"
	keypb "github.com/openkcm/krypton/pkg/api/v1/proto/admin/keys"
	"github.com/openkcm/krypton/pkg/model"
	"github.com/openkcm/krypton/pkg/store"
	storesql "github.com/openkcm/krypton/pkg/store/sql"
)

func TestApplyRotation(t *testing.T) {
	db := newRootDB(t)
	ks := storesql.NewKeyStore(db)
	transactor := storesql.NewTransactor(db)

	tests := []struct {
		name      string
		keyName   string
		cascading bool
		types     []string
		keys      [][]string
	}{
		{
			name:    "leaf",
			keyName: "D",
			types:   []string{orchestrator.RotateKey},
			keys:    [][]string{{"D"}},
		},
		{
			name:    "non-cascading",
			keyName: "A",
			types:   []string{orchestrator.RotateKey, orchestrator.ResealKey},
			keys:    [][]string{{"A"}, {"B", "C", "F"}},
		},
		{
			name:      "cascading",
			keyName:   "A",
			cascading: true,
			types: []string{
				orchestrator.RotateKey, orchestrator.ResealKey,
				orchestrator.RotateKey, orchestrator.ResealKey, orchestrator.RotateKey,
			},
			keys: [][]string{{"A"}, {"B", "C", "F"}, {"B", "C"}, {"D", "E"}, {"D", "E"}},
		},
	}
	resolvers := map[string]*orchestrator.TaskResolver{
		orchestrator.RotateKey: orchestrator.NewTaskResolver(orchestrator.RotateHandlerConfig()),
		orchestrator.ResealKey: orchestrator.NewTaskResolver(orchestrator.ResealHandlerConfig()),
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tenant := createTenant(t, db)
			a := seedKey(t, ks, tenant.ID, "A", "K0", nil, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
			b := seedKey(t, ks, tenant.ID, "B", "K1", &a.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
			c := seedKey(t, ks, tenant.ID, "C", "K1", &a.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
			d := seedKey(t, ks, tenant.ID, "D", "K2", &b.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
			e := seedKey(t, ks, tenant.ID, "E", "K2", &c.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
			f := seedKey(t, ks, tenant.ID, "F", "K1", &a.ID, model.KeyLifeCycleSuspended, model.KeyProcessingCompleted)
			g := seedKey(t, ks, tenant.ID, "G", "K2", &f.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
			keys := map[string]model.Key{"A": a, "B": b, "C": c, "D": d, "E": e, "F": f, "G": g}
			keyID := keys[tc.keyName].ID
			var queries []store.GetParentChildKeyLayersQuery
			preparer := &recordingPreparer{}
			var group orbital.JobGroup
			err := transactor.Transaction(t.Context(), func(ctx context.Context, stores store.Stores) error {
				keyStore := stores.Keys
				stores.Keys = &rotationTreeStore{Key: keyStore, fetch: func(ctx context.Context, query store.GetParentChildKeyLayersQuery) (store.GetParentChildKeyLayersResult, error) {
					queries = append(queries, query)
					return keyStore.GetParentChildKeyLayers(ctx, query)
				}}
				var err error
				group, err = orchestrator.ApplyRotation(ctx, stores, preparer, orchestrator.ApplyRotationRequest{
					TenantID: tenant.ID, KeyID: keyID, Cascading: tc.cascading,
				})
				return err
			})
			require.NoError(t, err)
			require.Len(t, queries, 1)
			assert.Equal(t, tenant.ID, queries[0].TenantID)
			assert.Equal(t, keyID, queries[0].KeyID)
			assert.Equal(t, []store.KeyFilter{
				{LifeCycleState: model.KeyLifeCycleActive},
				{LifeCycleState: model.KeyLifeCycleSuspended},
				{LifeCycleState: model.KeyLifeCycleDeactivated},
				{LifeCycleState: model.KeyLifeCycleCompromised},
			}, queries[0].ChildFilters)
			assert.Equal(t, []store.KeyFilter{{LifeCycleState: model.KeyLifeCycleActive, Status: []model.KeyProcessingStatus{model.KeyProcessingCompleted}}}, queries[0].ParentFilters)
			if tc.cascading {
				assert.Nil(t, queries[0].Depth)
			} else {
				require.NotNil(t, queries[0].Depth)
				assert.Equal(t, 1, *queries[0].Depth)
			}
			assert.Equal(t, 1, preparer.calls)
			assert.Equal(t, orchestrator.RotateKey, group.Type)
			require.Len(t, group.Jobs, len(tc.types))
			rotating := make(map[string]bool)
			for i, job := range group.Jobs {
				assert.Equal(t, tc.types[i], job.Type)
				ids := make([]string, 0, len(tc.keys[i]))
				for _, name := range tc.keys[i] {
					ids = append(ids, keys[name].ID)
					if job.Type == orchestrator.RotateKey {
						rotating[name] = true
					}
				}
				assertJobDataContainsKeys(t, job.Data, ids...)
				assertJobDataTenantID(t, job.Data, tenant.ID)

				// Scheduled jobs must fan out through the shared KeyLayer resolver.
				resolver := resolvers[job.Type]
				require.NotNil(t, resolver)
				assert.Equal(t, job.Type, resolver.JobType())
				result, err := resolver.ResolveTasks(t.Context(), job, orbital.TaskResolverCursor(""))
				require.NoError(t, err)
				var layer orchestrator.KeyLayer
				require.NoError(t, json.Unmarshal(job.Data, &layer))
				infos := make([]orbital.TaskInfo, 0, len(layer.Identifiers))
				for _, id := range layer.Identifiers {
					data, err := json.Marshal(id)
					require.NoError(t, err)
					infos = append(infos, orbital.TaskInfo{
						Data: data, Type: job.Type, Target: orchestrator.DefaultLocalTargetName,
					})
				}
				assert.Equal(t, orbital.CompleteTaskResolver().WithTaskInfo(infos), result)
			}
			for name, original := range keys {
				key, err := ks.GetKeyByID(t.Context(), original.ID, tenant.ID)
				require.NoError(t, err)
				want := original.KeyProcessingState
				if rotating[name] {
					want.Status = model.KeyProcessingRotating
				}
				assert.Equal(t, original.LifeCycleState, key.LifeCycleState, name)
				assert.Equal(t, want, key.KeyProcessingState, name)
			}
		})
	}
}

func TestApplyRotationChildEligibility(t *testing.T) {
	db := newRootDB(t)
	tenant := createTenant(t, db)
	ks := storesql.NewKeyStore(db)
	transactor := storesql.NewTransactor(db)
	for _, state := range []model.KeyLifeCycleState{
		model.KeyLifeCycleActive, model.KeyLifeCycleSuspended,
		model.KeyLifeCycleDeactivated, model.KeyLifeCycleCompromised,
		model.KeyLifeCyclePreActivation, model.KeyLifeCycleDestroyed,
	} {
		for _, status := range []model.KeyProcessingStatus{
			model.KeyProcessingCompleted, model.KeyProcessingPending,
			model.KeyProcessingFailed, model.KeyProcessingInProgress,
			model.KeyProcessingRotating,
		} {
			t.Run(string(state)+"/"+string(status), func(t *testing.T) {
				for _, cascading := range []bool{false, true} {
					name := fmt.Sprintf("%s/%t", t.Name(), cascading)
					a := seedKey(t, ks, tenant.ID, name+"-A", "K0", nil, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
					b := seedKey(t, ks, tenant.ID, name+"-B", "K1", &a.ID, state, status)
					d := seedKey(t, ks, tenant.ID, name+"-D", "K2", &b.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
					var group orbital.JobGroup
					err := transactor.Transaction(t.Context(), func(ctx context.Context, stores store.Stores) error {
						var err error
						group, err = orchestrator.ApplyRotation(ctx, stores, &stubPreparer{}, orchestrator.ApplyRotationRequest{
							TenantID: tenant.ID, KeyID: a.ID, Cascading: cascading,
						})
						return err
					})
					require.NoError(t, err)
					rotates := state == model.KeyLifeCycleActive && status == model.KeyProcessingCompleted
					reseals := state == model.KeyLifeCycleActive || state == model.KeyLifeCycleSuspended || state == model.KeyLifeCycleDeactivated || state == model.KeyLifeCycleCompromised
					wantJobs := 1
					if reseals {
						wantJobs = 2
					}
					if rotates && cascading {
						wantJobs = 5
					}
					require.Len(t, group.Jobs, wantJobs, "cascading=%v", cascading)
					assert.Equal(t, orchestrator.RotateKey, group.Jobs[0].Type)
					assertJobDataContainsKeys(t, group.Jobs[0].Data, a.ID)
					if reseals {
						assert.Equal(t, orchestrator.ResealKey, group.Jobs[1].Type)
						assertJobDataContainsKeys(t, group.Jobs[1].Data, b.ID)
						assertJobDataTenantID(t, group.Jobs[1].Data, tenant.ID)
					}
					if rotates && cascading {
						assert.Equal(t, orchestrator.RotateKey, group.Jobs[2].Type)
						assertJobDataContainsKeys(t, group.Jobs[2].Data, b.ID)
						assert.Equal(t, orchestrator.ResealKey, group.Jobs[3].Type)
						assert.Equal(t, orchestrator.RotateKey, group.Jobs[4].Type)
						assertJobDataContainsKeys(t, group.Jobs[4].Data, d.ID)
					}
					for _, original := range []model.Key{a, b, d} {
						key, err := ks.GetKeyByID(t.Context(), original.ID, tenant.ID)
						require.NoError(t, err)
						assert.Equal(t, original.LifeCycleState, key.LifeCycleState)
						want := original.KeyProcessingState
						if original.ID == a.ID || rotates && cascading {
							want.Status = model.KeyProcessingRotating
						}
						assert.Equal(t, want, key.KeyProcessingState)
					}
				}
			})
		}
	}
}

func TestApplyRotationFetchErrors(t *testing.T) {
	fetchErr := errors.New("fetch failed")
	tests := []struct {
		name   string
		layers []store.ParentChildKeyLayer
		err    error
		want   error
	}{
		{name: "not found", err: store.ErrKeyNotFound, want: orchestrator.ErrNoKeysFound},
		{name: "store error", err: fetchErr, want: fetchErr},
		{name: "nil layers", want: orchestrator.ErrNoKeysFound},
		{name: "empty layers", layers: []store.ParentChildKeyLayer{}, want: orchestrator.ErrNoKeysFound},
		{name: "empty parents", layers: []store.ParentChildKeyLayer{{}}, want: orchestrator.ErrNoKeysFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			keyStore := &rotationTreeStore{fetch: func(_ context.Context, _ store.GetParentChildKeyLayersQuery) (store.GetParentChildKeyLayersResult, error) {
				return store.GetParentChildKeyLayersResult{Layers: tc.layers}, tc.err
			}}
			preparer := &recordingPreparer{}
			group, err := orchestrator.ApplyRotation(t.Context(), store.Stores{Keys: keyStore}, preparer, orchestrator.ApplyRotationRequest{
				TenantID: uuid.New().String(), KeyID: uuid.New().String(),
			})
			assert.ErrorIs(t, err, tc.want)
			assert.Empty(t, group)
			assert.Zero(t, preparer.calls)
		})
	}
}

func TestApplyRotationRollback(t *testing.T) {
	db := newRootDB(t)
	ks := storesql.NewKeyStore(db)
	transactor := storesql.NewTransactor(db)
	failure := errors.New("injected failure")
	for _, stage := range []string{"parent claim", "job preparation"} {
		t.Run(stage, func(t *testing.T) {
			tenant := createTenant(t, db)
			a := seedKey(t, ks, tenant.ID, "A", "K0", nil, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
			b := seedKey(t, ks, tenant.ID, "B", "K1", &a.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
			preparer := &recordingPreparer{}
			err := transactor.Transaction(t.Context(), func(ctx context.Context, stores store.Stores) error {
				var p orchestrator.JobGroupPreparer = preparer
				if stage == "parent claim" {
					stores.Keys = &rotationStateStore{Key: stores.Keys, failID: b.ID, err: failure}
				} else {
					p = &failPreparer{err: failure}
				}
				_, err := orchestrator.ApplyRotation(ctx, stores, p, orchestrator.ApplyRotationRequest{
					TenantID: tenant.ID, KeyID: a.ID, Cascading: true,
				})
				return err
			})
			require.ErrorIs(t, err, failure)
			assert.Zero(t, preparer.calls)
			for _, original := range []model.Key{a, b} {
				key, err := ks.GetKeyByID(t.Context(), original.ID, tenant.ID)
				require.NoError(t, err)
				assert.Equal(t, original.KeyProcessingState, key.KeyProcessingState)
			}
			// Rolled-back claims allow a later request to succeed.
			require.NoError(t, transactor.Transaction(t.Context(), func(ctx context.Context, stores store.Stores) error {
				_, err := orchestrator.ApplyRotation(ctx, stores, preparer, orchestrator.ApplyRotationRequest{
					TenantID: tenant.ID, KeyID: a.ID, Cascading: true,
				})
				return err
			}))
			assert.Equal(t, 1, preparer.calls)
		})
	}
}

func TestApplyRotationConcurrentRequests(t *testing.T) {
	db := newRootDB(t)
	ks := storesql.NewKeyStore(db)
	transactor := storesql.NewTransactor(db)
	for _, overlap := range []bool{false, true} {
		t.Run(fmt.Sprintf("overlapping subtree=%t", overlap), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			tenant := createTenant(t, db)
			a := seedKey(t, ks, tenant.ID, "A", "K0", nil, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
			b := seedKey(t, ks, tenant.ID, "B", "K1", &a.ID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
			keyIDs := []string{a.ID, a.ID}
			if overlap {
				keyIDs[1] = b.ID
			}
			// Both requests must read the same completed state before either claims.
			fetched := make(chan struct{}, 2)
			proceed := make(chan struct{})
			type result struct {
				keyID string
				group orbital.JobGroup
				calls int
				err   error
			}
			results := make(chan result, 2)
			for _, keyID := range keyIDs {
				go func() {
					preparer := &recordingPreparer{}
					r := result{keyID: keyID}
					r.err = transactor.Transaction(ctx, func(ctx context.Context, stores store.Stores) error {
						keyStore := stores.Keys
						stores.Keys = &rotationTreeStore{Key: keyStore, fetch: func(ctx context.Context, query store.GetParentChildKeyLayersQuery) (store.GetParentChildKeyLayersResult, error) {
							layers, err := keyStore.GetParentChildKeyLayers(ctx, query)
							fetched <- struct{}{}
							if err != nil {
								return layers, err
							}
							select {
							case <-proceed:
								return layers, nil
							case <-ctx.Done():
								return layers, ctx.Err()
							}
						}}
						var err error
						r.group, err = orchestrator.ApplyRotation(ctx, stores, preparer, orchestrator.ApplyRotationRequest{
							TenantID: tenant.ID, KeyID: keyID, Cascading: true,
						})
						return err
					})
					r.calls = preparer.calls
					results <- r
				}()
			}
			for range 2 {
				select {
				case <-fetched:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			close(proceed)
			var winner string
			calls := 0
			for range 2 {
				select {
				case r := <-results:
					calls += r.calls
					if r.err == nil {
						assert.Empty(t, winner, "only one request may claim the overlapping keys")
						winner = r.keyID
						assert.NotEmpty(t, r.group.Jobs)
					} else {
						assert.ErrorIs(t, r.err, keyoperator.ErrKeyTransitionRejected)
						assert.Empty(t, r.group)
					}
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			require.NotEmpty(t, winner)
			assert.Equal(t, 1, calls)
			for _, original := range []model.Key{a, b} {
				key, err := ks.GetKeyByID(ctx, original.ID, tenant.ID)
				require.NoError(t, err)
				want := model.KeyProcessingRotating
				if winner == b.ID && original.ID == a.ID {
					want = model.KeyProcessingCompleted
				}
				assert.Equal(t, want, key.KeyProcessingState.Status)
			}
		})
	}
}

// This counterexample documents stale discovery: activation can legitimately
// finish before the parent is claimed, yet be absent from the prepared jobs.
func TestApplyRotationMissesChildActivatedAfterDiscovery(t *testing.T) {
	env := newTaskTestEnv(t)
	transactor := storesql.NewTransactor(env.rootDB)
	parent, parentVersion := createActiveRoot(t, env)
	child := createKey(t, env.rootKs, model.Key{
		TenantID:           env.tenant.ID,
		Kind:               "K1",
		ParentID:           &parent.ID,
		ManagedBy:          rootName,
		LifeCycleState:     model.KeyLifeCyclePreActivation,
		KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
	})

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	discovered := make(chan store.GetParentChildKeyLayersResult, 1)
	resumeRotation := make(chan struct{})
	finished := make(chan struct{})
	type rotationResult struct {
		group orbital.JobGroup
		err   error
	}
	rotationDone := make(chan rotationResult, 1)

	// T1: Run the real discovery query, then pause before any parent claims.
	go func() {
		defer close(finished)
		var group orbital.JobGroup
		err := transactor.Transaction(ctx, func(ctx context.Context, stores store.Stores) error {
			realKeys := stores.Keys
			stores.Keys = &rotationTreeStore{Key: realKeys, fetch: func(ctx context.Context, query store.GetParentChildKeyLayersQuery) (store.GetParentChildKeyLayersResult, error) {
				snapshot, err := realKeys.GetParentChildKeyLayers(ctx, query)
				if err != nil {
					return snapshot, err
				}
				discovered <- snapshot
				select {
				case <-resumeRotation:
					return snapshot, nil
				case <-ctx.Done():
					return store.GetParentChildKeyLayersResult{}, ctx.Err()
				}
			}}
			var err error
			group, err = orchestrator.ApplyRotation(ctx, stores, &stubPreparer{}, orchestrator.ApplyRotationRequest{
				TenantID: parent.TenantID, KeyID: parent.ID, Cascading: true,
			})
			return err
		})
		rotationDone <- rotationResult{group: group, err: err}
	}()
	t.Cleanup(func() {
		cancel()
		<-finished
	})

	select {
	case snapshot := <-discovered:
		require.Len(t, snapshot.Layers, 1)
		require.Len(t, snapshot.Layers[0].Parents, 1)
		assert.Equal(t, parent.ID, snapshot.Layers[0].Parents[0].ID)
		// The existing SQL filters exclude the pre-activation child.
		require.Empty(t, snapshot.Layers[0].Children)
	case result := <-rotationDone:
		t.Fatalf("rotation finished before the discovery barrier: %v", result.err)
	case <-ctx.Done():
		t.Fatal("rotation did not reach discovery:", ctx.Err())
	}
	assertKeyState(t, env.rootKs, parent, model.KeyProcessingCompleted, model.KeyLifeCycleActive)

	// T2: Parent validation succeeds while T1 is paused. Run the actual API
	// and worker so the child gets real sealed material and commits completed.
	service := keypb.NewKeyService(*env.rootCfg, transactor, env.rootKs, &stubPreparer{}, env.mgr)
	_, err := service.ActivateKey(ctx, &keypb.ActivateKeyRequest{
		TenantId: child.TenantID, Id: child.ID,
	})
	require.NoError(t, err)
	response := runTask(t, env.handler(t, orchestrator.ActivateHandlerConfig()), taskDataForKey(t, child))
	assertTaskDone(t, response)
	assertKeyState(t, env.rootKs, child, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
	assertKeyState(t, env.rootKs, parent, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
	version := assertKeyVersionCreated(t, env.rootKvs, child.TenantID, child.ID)
	require.NotNil(t, version.ParentKeyID)
	require.NotNil(t, version.ParentKeyVersion)
	assert.Equal(t, parent.ID, *version.ParentKeyID)
	assert.Equal(t, parentVersion.Version, *version.ParentKeyVersion)

	// T1: Resume using the snapshot captured before activation committed.
	close(resumeRotation)
	var result rotationResult
	select {
	case result = <-rotationDone:
		require.NoError(t, result.err)
	case <-ctx.Done():
		t.Fatal("rotation did not finish:", ctx.Err())
	}
	assertKeyState(t, env.rootKs, parent, model.KeyProcessingRotating, model.KeyLifeCycleActive)

	// The child is now active/completed, but its resealing job is missing.
	require.Len(t, result.group.Jobs, 1)
	assert.Equal(t, orchestrator.RotateKey, result.group.Jobs[0].Type)
	assertJobDataContainsKeys(t, result.group.Jobs[0].Data, parent.ID)
	assertKeyState(t, env.rootKs, child, model.KeyProcessingCompleted, model.KeyLifeCycleActive)
}

func createActiveRoot(t *testing.T, env *taskTestEnv) (model.Key, model.KeyVersion) {
	t.Helper()
	parent := createKey(t, env.rootKs, model.Key{
		TenantID:           env.tenant.ID,
		Kind:               "K0",
		ManagedBy:          rootName,
		LifeCycleState:     model.KeyLifeCyclePreActivation,
		KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
	})
	require.NoError(t, env.rootMgr.CreateProvider(t.Context(), keyprocessor.CreateProviderInput{
		TenantID:      parent.TenantID,
		KeyID:         parent.ID,
		Spec:          newInlineStaticSecretSpec(t),
		ProviderKeyID: "pk-1",
	}))
	require.NoError(t, env.rootKs.UpdateKeyLifeCycleState(t.Context(), store.UpdateKeyLifeCycleStateQuery{
		ID: parent.ID, TenantID: parent.TenantID, NewState: model.KeyLifeCycleActive,
	}))
	parent.LifeCycleState = model.KeyLifeCycleActive
	return parent, assertKeyVersionCreated(t, env.rootKvs, parent.TenantID, parent.ID)
}

type rotationTreeStore struct {
	store.Key

	fetch func(context.Context, store.GetParentChildKeyLayersQuery) (store.GetParentChildKeyLayersResult, error)
}

func (s *rotationTreeStore) GetParentChildKeyLayers(ctx context.Context, query store.GetParentChildKeyLayersQuery) (store.GetParentChildKeyLayersResult, error) {
	return s.fetch(ctx, query)
}

type rotationStateStore struct {
	store.Key
	failID string
	err    error
}

func (s *rotationStateStore) UpdateKeyStates(ctx context.Context, query store.UpdateKeyStatesQuery) error {
	if query.ID == s.failID {
		return s.err
	}
	return s.Key.UpdateKeyStates(ctx, query)
}

type recordingPreparer struct {
	calls int
}

func (p *recordingPreparer) PrepareJobGroup(_ context.Context, group orbital.JobGroup) (orbital.JobGroup, error) {
	p.calls++
	return group, nil
}
