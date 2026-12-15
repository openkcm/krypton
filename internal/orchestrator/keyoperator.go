package orchestrator

import (
	"context"
	"errors"
	"fmt"

	"google.golang.org/grpc"

	"github.com/openkcm/krypton/internal/clock"
	"github.com/openkcm/krypton/internal/config"
	"github.com/openkcm/krypton/internal/grpcconn"
	"github.com/openkcm/krypton/internal/keyprocessor"
	"github.com/openkcm/krypton/internal/spec"
	"github.com/openkcm/krypton/pkg/api/v1/proto"
	"github.com/openkcm/krypton/pkg/api/v1/proto/agents/keys"
	"github.com/openkcm/krypton/pkg/api/v1/proto/agents/keyversions"
	"github.com/openkcm/krypton/pkg/model"
	"github.com/openkcm/krypton/pkg/store"
)

// KeyOperator executes pipeline steps within one transaction.
type KeyOperator struct {
	Key        *model.Key
	KeyVersion *model.KeyVersion
	cfg        KeyOperatorConfig
}

type KeyOperatorConfig struct {
	Manager    *keyprocessor.Manager
	RootConfig *config.RootConfig
	Registry   *grpcconn.Registry
	Stores     store.Stores
	KID        *KeyIdentifier
}

type (
	operatorStepFunc     func(context.Context) *OrbitalOperatorError
	operatorPipelineFunc func(op *KeyOperator) []operatorStepFunc
)

var (
	ErrNoParentKeyVersionFound = errors.New("no parent key version found")
	ErrNoKeyMaterial           = errors.New("key has no material to rotate")
	ErrInternal                = errors.New("internal error")
)

// batchSize is an initial cap on transaction duration and retry work.
const batchSize = 32

func NewKeyOperator(
	cfg KeyOperatorConfig,
) *KeyOperator {
	return &KeyOperator{
		cfg: cfg,
	}
}

// Execute returns a disposition for the handler to apply after the transaction.
func (m *KeyOperator) Execute(ctx context.Context, pipelineFunc operatorPipelineFunc) *OrbitalOperatorError {
	if pipelineFunc == nil {
		return OrbitalFail(fmt.Errorf("%w: pipeline function is nil", ErrInternal))
	}
	steps := pipelineFunc(m)
	for _, step := range steps {
		oe := step(ctx)
		if oe != nil {
			return oe
		}
	}
	return nil
}

// LoadKey loads the key identified by the operator configuration.
func (m *KeyOperator) LoadKey(ctx context.Context) *OrbitalOperatorError {
	kid := m.cfg.KID
	if kid == nil {
		return OrbitalFail(fmt.Errorf("%w: key identifier is nil", ErrInternal))
	}
	key, err := m.cfg.Stores.Keys.GetKeyByID(ctx, kid.ID, kid.TenantID)
	if err == nil {
		m.Key = key
		return nil
	}

	if errors.Is(err, store.ErrKeyNotFound) {
		return OrbitalFail(fmt.Errorf("key not found: %w", err))
	}

	return OrbitalContinue(err)
}

// CreateVersion selects the activation target, creating version 1 when none exists.
func (m *KeyOperator) CreateVersion(ctx context.Context) *OrbitalOperatorError {
	if _, or := m.isRootKey(ctx); or != nil {
		return or
	}
	activating, or := m.latestKeyVersionInProcState(ctx, model.KeyVersionActivating)
	if or != nil {
		return or
	}
	if activating != nil {
		m.KeyVersion = activating
		return nil
	}
	latest, or := m.latestKeyVersionInProcState(ctx, "")
	if or != nil {
		return or
	}
	if latest == nil {
		return m.createNewVersion(ctx, 1)
	}
	// TODO: Revisit once reactivation uses resume
	if latest.ProcessingState == model.KeyVersionUsable {
		m.KeyVersion = latest
		return nil
	}
	return m.MarkKeyFailed(ctx, fmt.Errorf("%w: cannot activate key in processing state %q", ErrInternal, latest.ProcessingState))
}

// BumpVersion selects the next material version, reusing unfinished rotation.
func (m *KeyOperator) BumpVersion(ctx context.Context) *OrbitalOperatorError {
	root, or := m.isRootKey(ctx)
	if or != nil {
		return or
	}
	if root {
		return m.MarkKeyFailed(ctx, errors.New("root material must be rotated through its provider"))
	}
	_, err := currentKeyVersion(ctx, m.cfg.Stores.KeyVersions, m.Key.TenantID, m.Key.ID)
	if errors.Is(err, keyprocessor.ErrNoUsableKeyVersion) {
		return m.MarkKeyFailed(ctx, ErrNoKeyMaterial)
	}
	if err != nil {
		return OrbitalContinue(err)
	}
	activating, or := m.latestKeyVersionInProcState(ctx, model.KeyVersionActivating)
	if or != nil {
		return or
	}
	if activating != nil {
		m.KeyVersion = activating
		return nil
	}
	latest, or := m.latestKeyVersionInProcState(ctx, "")
	if or != nil {
		return or
	}
	version := 1
	if latest != nil {
		version = latest.Version + 1
	}
	return m.createNewVersion(ctx, version)
}

// GenerateAndSealLocalSecret generates and seals local key material when needed.
func (m *KeyOperator) GenerateAndSealLocalSecret(ctx context.Context) *OrbitalOperatorError {
	if m.Key == nil {
		return OrbitalFail(fmt.Errorf("%w: key is nil", ErrInternal))
	}
	if m.KeyVersion == nil {
		return m.MarkKeyFailed(ctx, fmt.Errorf("%w: key version is nil", ErrInternal))
	}
	if m.cfg.Manager == nil {
		return m.MarkKeyFailed(ctx, fmt.Errorf("%w: key processor manager is nil", ErrInternal))
	}
	if m.cfg.RootConfig == nil {
		return m.MarkKeyFailed(ctx, fmt.Errorf("%w: config is nil", ErrInternal))
	}

	key := m.Key
	isManagedByRoot := key.ManagedBy == m.cfg.RootConfig.Name

	isRootKey, or := m.isRootKey(ctx)
	if or != nil {
		return or
	}

	needsGeneration := m.KeyVersion.ProcessingState == model.KeyVersionActivating

	if !isManagedByRoot || isRootKey || !needsGeneration {
		return nil
	}

	kv := m.KeyVersion
	aad := kv.AAD()
	if aad == nil {
		return m.MarkKeyFailed(ctx, fmt.Errorf("%w: failed to generate AAD for key version", ErrInternal))
	}

	_, err := m.cfg.Manager.GenerateAndSealSecret(ctx, keyprocessor.GenerateAndSealSecretRequest{
		KeyVersion: *kv,
		AAD:        aad,
		KeyKind:    key.Kind,
	})
	if err != nil {
		return OrbitalContinue(err)
	}
	return nil
}

// UpsertRemoteKey creates or updates the key on its managing agent.
func (m *KeyOperator) UpsertRemoteKey(ctx context.Context) *OrbitalOperatorError {
	if m.Key == nil {
		return OrbitalFail(fmt.Errorf("%w: key is nil", ErrInternal))
	}

	isLocal, or := m.isKeyLocal(ctx)
	if or != nil {
		return or
	}
	if isLocal {
		return nil
	}

	conn, or := m.resolveRemoteConn(ctx)
	if or != nil {
		return or
	}

	k := m.Key
	var parentID string
	if k.ParentID != nil {
		parentID = *k.ParentID
	}

	_, err := keys.NewKeyServiceClient(conn).
		UpsertKey(ctx, &keys.UpsertKeyRequest{
			TenantId:       k.TenantID,
			KeyId:          k.ID,
			Kind:           string(k.Kind),
			Name:           k.Name,
			ParentId:       parentID,
			LifecycleState: string(k.LifeCycleState),
			ManagedBy:      k.ManagedBy,
			Labels:         map[string]string(k.Labels),
		})
	if err == nil {
		return nil
	}

	if proto.Retryable(err) {
		return OrbitalContinue(err)
	}
	return m.MarkKeyFailed(ctx, fmt.Errorf("failed to upsert key to remote agent %s: %w", k.ManagedBy, err))
}

// UpsertRemoteKeyVersion creates or updates the key version on its managing agent.
func (m *KeyOperator) UpsertRemoteKeyVersion(ctx context.Context) *OrbitalOperatorError {
	if err := m.isComplete(); err != nil {
		return m.MarkKeyFailed(ctx, err)
	}

	isLocal, or := m.isKeyLocal(ctx)
	if or != nil {
		return or
	}
	if isLocal {
		return nil
	}

	conn, or := m.resolveRemoteConn(ctx)
	if or != nil {
		return or
	}

	k := m.Key

	req := keyVersionRequest(*m.KeyVersion)
	req.ProcessingState = string(model.KeyVersionUsable)
	req.LifecycleState = string(k.LifeCycleState)
	_, err := keyversions.NewKeyVersionServiceClient(conn).UpsertKeyVersion(ctx, req)
	if err == nil {
		return nil
	}

	if proto.Retryable(err) {
		return OrbitalContinue(err)
	}

	return m.MarkKeyFailed(ctx, fmt.Errorf("failed to upsert key version to remote agent %s: %w", k.ManagedBy, err))
}

// MarkKeyVersionUsable marks the target version usable.
func (m *KeyOperator) MarkKeyVersionUsable(ctx context.Context) *OrbitalOperatorError {
	if err := m.isComplete(); err != nil {
		return m.MarkKeyFailed(ctx, err)
	}
	if err := markKeyVersionUsable(ctx, m.cfg.Stores.KeyVersions, *m.KeyVersion, m.Key.LifeCycleState); err != nil {
		return OrbitalContinue(err)
	}
	return nil
}

// ReconcileKeySealing advances a batch of stale key versions through resealing.
func (m *KeyOperator) ReconcileKeySealing(ctx context.Context) *OrbitalOperatorError {
	return m.reconcileSealing(ctx, store.ListStaleKeyVersionsQuery{
		TenantID: m.Key.TenantID, KeyID: m.Key.ID, Limit: batchSize,
	})
}

// ReconcileChildSealing advances a batch of stale child key versions through resealing.
func (m *KeyOperator) ReconcileChildSealing(ctx context.Context) *OrbitalOperatorError {
	return m.reconcileSealing(ctx, store.ListStaleKeyVersionsQuery{
		TenantID: m.Key.TenantID, ParentKeyID: m.Key.ID, Limit: batchSize,
	})
}

// MarkKeyCompleted marks key processing completed.
func (m *KeyOperator) MarkKeyCompleted(ctx context.Context) *OrbitalOperatorError {
	return m.setKeyToProcState(ctx, model.KeyProcessingCompleted)
}

// MarkKeyFailed marks key processing failed and returns the failure.
func (m *KeyOperator) MarkKeyFailed(ctx context.Context, failedErr error) *OrbitalOperatorError {
	if or := m.setKeyToProcState(ctx, model.KeyProcessingFailed); or != nil {
		return or
	}
	return OrbitalFail(failedErr)
}

func (m *KeyOperator) setKeyToProcState(ctx context.Context, status model.KeyProcessingStatus) *OrbitalOperatorError {
	if m.Key == nil {
		return OrbitalFail(fmt.Errorf("%w: key is nil", ErrInternal))
	}
	key := m.Key

	err := m.cfg.Stores.Keys.UpdateKeyStates(ctx, store.UpdateKeyStatesQuery{
		ID:         key.ID,
		TenantID:   key.TenantID,
		FromState:  []model.KeyLifeCycleState{key.LifeCycleState},
		ToState:    key.LifeCycleState,
		FromStatus: []model.KeyProcessingStatus{key.KeyProcessingState.Status},
		ToStatus:   status,
	})
	if err != nil {
		return OrbitalContinue(err)
	}
	return nil
}

func (m *KeyOperator) createNewVersion(ctx context.Context, version int) *OrbitalOperatorError {
	key := m.Key
	var parentVersion *int
	if key.ParentID != nil {
		parent, err := m.cfg.Stores.Keys.GetKeyByID(ctx, *key.ParentID, key.TenantID)
		if err != nil {
			return OrbitalContinue(err)
		}
		if parent.KeyProcessingState.Status == model.KeyProcessingRotating {
			return OrbitalContinue(nil)
		}
		kv, err := currentKeyVersion(ctx, m.cfg.Stores.KeyVersions, key.TenantID, *key.ParentID)
		if errors.Is(err, keyprocessor.ErrNoUsableKeyVersion) {
			return m.MarkKeyFailed(ctx, ErrNoParentKeyVersionFound)
		}
		if err != nil {
			return OrbitalContinue(err)
		}
		if kv.LifeCycleState != model.KeyLifeCycleActive {
			return m.MarkKeyFailed(ctx, ErrNoParentKeyVersionFound)
		}
		parentVersion = new(kv.Version)
	}
	kv := model.NewKeyVersion(key.TenantID, key.ID, version, key.ParentID, parentVersion)
	kv.LifeCycleState = key.LifeCycleState
	kv.ProcessingState = model.KeyVersionActivating
	if _, err := m.cfg.Stores.KeyVersions.CreateKeyVersion(ctx, store.CreateKeyVersionQuery{KeyVersion: kv}); err != nil {
		return OrbitalContinue(err)
	}
	m.KeyVersion = &kv
	return nil
}

// latestKeyVersionInProcState returns nil when no version matches; an empty state matches all.
func (m *KeyOperator) latestKeyVersionInProcState(ctx context.Context, state model.KeyVersionProcessingState) (*model.KeyVersion, *OrbitalOperatorError) {
	result, err := m.cfg.Stores.KeyVersions.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
		TenantID:        m.Key.TenantID,
		KeyID:           m.Key.ID,
		ProcessingState: state,
		OrderBy: []store.KeyVersionOrder{
			store.KeyVersionOrderVersionDesc,
			store.KeyVersionOrderRevisionDesc,
		},
		Limit: 1,
	})
	if err != nil {
		return nil, OrbitalContinue(err)
	}
	if len(result.KeyVersions) == 0 {
		return nil, nil
	}
	return &result.KeyVersions[0], nil
}

func (m *KeyOperator) isComplete() error {
	if m.Key == nil {
		return fmt.Errorf("%w: key is nil", ErrInternal)
	}
	if m.KeyVersion == nil {
		return fmt.Errorf("%w: key version is nil", ErrInternal)
	}
	return nil
}

func keyVersionRequest(kv model.KeyVersion) *keyversions.UpsertKeyVersionRequest {
	req := &keyversions.UpsertKeyVersionRequest{
		TenantId: kv.TenantID, KeyId: kv.KeyID, Version: int32(kv.Version), Revision: int32(kv.Revision),
		LifecycleState: string(kv.LifeCycleState), ProcessingState: string(kv.ProcessingState),
	}
	if kv.ParentKeyID != nil {
		req.ParentId = *kv.ParentKeyID
	}
	if kv.ParentKeyVersion != nil {
		req.ParentVersion = int32(*kv.ParentKeyVersion)
	}
	return req
}

func markKeyVersionUsable(ctx context.Context, versions store.KeyVersion, kv model.KeyVersion, lifecycle model.KeyLifeCycleState) error {
	return versions.UpdateKeyVersionStates(ctx, store.UpdateKeyVersionStatesQuery{
		TenantID: kv.TenantID, KeyID: kv.KeyID, Version: kv.Version, Revision: kv.Revision,
		FromProcessingState: []model.KeyVersionProcessingState{kv.ProcessingState, model.KeyVersionUsable},
		ToProcessingState:   model.KeyVersionUsable,
		FromLifeCycleState:  []model.KeyLifeCycleState{kv.LifeCycleState}, ToLifeCycleState: lifecycle,
	})
}

func (m *KeyOperator) reconcileSealing(ctx context.Context, query store.ListStaleKeyVersionsQuery) *OrbitalOperatorError {
	needsRecheck, err := m.resealBatch(ctx, query)
	if err != nil {
		return OrbitalContinue(err)
	}
	if needsRecheck {
		return OrbitalCommitAndRetryStage() // commit this pass, then rediscover stale versions.
	}
	return nil
}

// resealBatch advances stale revisions and reports whether discovery must run again.
func (m *KeyOperator) resealBatch(ctx context.Context, query store.ListStaleKeyVersionsQuery) (bool, error) {
	result, err := m.cfg.Stores.KeyVersions.ListStaleKeyVersions(ctx, query)
	if err != nil {
		return false, fmt.Errorf("list stale key versions: %w", err)
	}

	for _, stale := range result.KeyVersions {
		if err := m.reconcileKeyVersionSealing(ctx, stale); err != nil {
			return false, fmt.Errorf(
				"reconcile sealing for tenant %s key %s version %d revision %d: %w",
				stale.TenantID, stale.KeyID, stale.Version, stale.Revision, err,
			)
		}
	}
	return len(result.KeyVersions) > 0, nil
}

// reconcileKeyVersionSealing plans a successor or publishes a previously committed plan.
func (m *KeyOperator) reconcileKeyVersionSealing(ctx context.Context, stale model.KeyVersion) error {
	stores := m.cfg.Stores
	key, err := stores.Keys.GetKeyByID(ctx, stale.KeyID, stale.TenantID)
	if err != nil {
		return fmt.Errorf("load key: %w", err)
	}

	result, err := stores.KeyVersions.GetKeyVersion(ctx, store.GetKeyVersionQuery{
		TenantID: stale.TenantID,
		KeyID:    stale.KeyID,
		Version:  stale.Version,
		Revision: stale.Revision + 1,
	})
	if errors.Is(err, store.ErrKeyVersionNotFound) {
		if stale.ParentKeyID == nil {
			return fmt.Errorf("%w: missing parent key ID", keyprocessor.ErrInvalidResealRequest)
		}
		parent, err := currentKeyVersion(ctx, stores.KeyVersions, stale.TenantID, *stale.ParentKeyID)
		if err != nil {
			return fmt.Errorf("resolve resealing parent: %w", err)
		}

		// Preserve material identity and metadata while advancing the sealing revision.
		planned := stale
		planned.Revision++
		planned.ParentKeyVersion = new(parent.Version)
		planned.ProcessingState = model.KeyVersionResealing
		planned.LifeCycleState = key.LifeCycleState
		now := clock.Now()
		planned.CreatedAt = now
		planned.UpdatedAt = now

		if _, err := stores.KeyVersions.CreateKeyVersion(ctx, store.CreateKeyVersionQuery{KeyVersion: planned}); err != nil {
			return fmt.Errorf("create resealing plan: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("load successor revision: %w", err)
	}

	next := result.KeyVersion
	switch next.ProcessingState {
	case model.KeyVersionUsable:
		return nil // Another publisher finished this revision.
	case model.KeyVersionResealing:
		if err := m.resealKeyVersion(ctx, *key, stale, next); err != nil {
			return fmt.Errorf("reseal material: %w", err)
		}
		if err := markKeyVersionUsable(ctx, stores.KeyVersions, next, key.LifeCycleState); err != nil {
			return fmt.Errorf("mark resealed revision usable: %w", err)
		}
		return nil
	default:
		return fmt.Errorf(
			"%w: successor revision %d has processing state %q",
			keyprocessor.ErrInvalidResealRequest, next.Revision, next.ProcessingState,
		)
	}
}

func (m *KeyOperator) resealKeyVersion(ctx context.Context, key model.Key, old, next model.KeyVersion) error {
	if m.cfg.RootConfig == nil {
		return fmt.Errorf("%w: missing root configuration", ErrInternal)
	}
	if key.ManagedBy == m.cfg.RootConfig.Name {
		return m.resealLocalKeyVersion(ctx, key, old, next)
	}
	return m.resealRemoteKeyVersion(ctx, key, old, next)
}

func (m *KeyOperator) resealLocalKeyVersion(ctx context.Context, key model.Key, old, next model.KeyVersion) error {
	if m.cfg.Manager == nil {
		return keyprocessor.ErrProcessorNotFound
	}
	_, err := m.cfg.Manager.ResealSecret(ctx, keyprocessor.ResealSecretRequest{
		OldKeyVersion: old, NewKeyVersion: next, NewAAD: next.AAD(), KeyKind: key.Kind,
	})
	return err
}

func (m *KeyOperator) resealRemoteKeyVersion(ctx context.Context, key model.Key, old, next model.KeyVersion) error {
	if next.ParentKeyID == nil || next.ParentKeyVersion == nil {
		return fmt.Errorf("%w: missing parent key", keyprocessor.ErrInvalidResealRequest)
	}
	if m.cfg.Registry == nil {
		return fmt.Errorf("%w: registry is nil", ErrInternal)
	}
	conn, ok := m.cfg.Registry.Get(key.ManagedBy)
	if !ok {
		return fmt.Errorf("%w: no connection found for agent %s", ErrInternal, key.ManagedBy)
	}
	_, err := keyversions.NewKeyVersionServiceClient(conn).ResealKeyVersion(ctx, &keyversions.ResealKeyVersionRequest{
		TenantId:       old.TenantID,
		KeyId:          old.KeyID,
		Version:        int32(old.Version),
		FromRevision:   int32(old.Revision),
		ToRevision:     int32(next.Revision),
		ParentId:       *next.ParentKeyID,
		ParentVersion:  int32(*next.ParentKeyVersion),
		LifecycleState: string(key.LifeCycleState),
	})
	if err != nil {
		return fmt.Errorf("reseal on agent %s: %w", key.ManagedBy, err)
	}
	return nil
}

func currentKeyVersion(ctx context.Context, versions store.KeyVersion, tenantID, keyID string) (model.KeyVersion, error) {
	result, err := versions.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
		TenantID: tenantID, KeyID: keyID, ProcessingState: model.KeyVersionUsable,
		OrderBy: []store.KeyVersionOrder{store.KeyVersionOrderVersionDesc, store.KeyVersionOrderRevisionDesc}, Limit: 1,
	})
	if err != nil {
		return model.KeyVersion{}, err
	}
	if len(result.KeyVersions) == 0 {
		return model.KeyVersion{}, keyprocessor.ErrNoUsableKeyVersion
	}
	return result.KeyVersions[0], nil
}

func (m *KeyOperator) isKeyLocal(ctx context.Context) (bool, *OrbitalOperatorError) {
	if m.Key == nil {
		return false, OrbitalFail(fmt.Errorf("%w: key is nil", ErrInternal))
	}
	if m.cfg.RootConfig == nil {
		return false, m.MarkKeyFailed(ctx, fmt.Errorf("%w: config is nil", ErrInternal))
	}

	managedBy := m.Key.ManagedBy
	if managedBy == m.cfg.RootConfig.Name {
		return true, nil
	}

	return false, nil
}

func (m *KeyOperator) resolveRemoteConn(ctx context.Context) (*grpc.ClientConn, *OrbitalOperatorError) {
	if m.Key == nil {
		return nil, OrbitalFail(fmt.Errorf("%w: key is nil", ErrInternal))
	}
	if m.cfg.Registry == nil {
		return nil, m.MarkKeyFailed(ctx, fmt.Errorf("%w: registry is nil", ErrInternal))
	}

	managedBy := m.Key.ManagedBy

	c, ok := m.cfg.Registry.Get(managedBy)
	if !ok {
		return nil, m.MarkKeyFailed(ctx, fmt.Errorf("%w: no connection found for agent %s", ErrInternal, managedBy))
	}
	return c, nil
}

func (m *KeyOperator) isRootKey(ctx context.Context) (bool, *OrbitalOperatorError) {
	if m.Key == nil {
		return false, OrbitalFail(fmt.Errorf("%w: key is nil", ErrInternal))
	}
	if m.cfg.RootConfig == nil {
		return false, m.MarkKeyFailed(ctx, fmt.Errorf("%w: config is nil", ErrInternal))
	}

	key := m.Key
	kspec, ok := m.cfg.RootConfig.Hierarchy.FindKeySpec(key.Kind)
	if !ok {
		return false, m.MarkKeyFailed(ctx, fmt.Errorf("%w: key kind %s not found in hierarchy", ErrInternal, key.Kind))
	}
	return kspec.Role == spec.KeyRoleRoot, nil
}

func (m *KeyOperator) MarkKeyVersionsDestroying(ctx context.Context) *OrbitalOperatorError {
	if m.Key == nil {
		return OrbitalFail(fmt.Errorf("%w: key is nil", ErrInternal))
	}
	kvs := m.cfg.Stores.KeyVersions

	result, err := kvs.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
		TenantID: m.Key.TenantID,
		KeyID:    m.Key.ID,
		NotInProcessingStates: []model.KeyVersionProcessingState{
			model.KeyVersionDestroyed,
			model.KeyVersionDestroying,
		},
		Limit: batchSize,
	})
	if err != nil {
		return OrbitalContinue(err)
	}

	if len(result.KeyVersions) == 0 {
		return nil
	}

	for _, kv := range result.KeyVersions {
		err = m.updateKeyVersionStates(ctx, kv, model.KeyLifeCycleDestroyed, model.KeyVersionDestroying)
		if err != nil {
			return OrbitalContinue(err)
		}
	}

	return OrbitalCommitAndRetryStage() // commit this pass, then rediscover remaining versions to mark.
}

func (m *KeyOperator) MarkKeyVersionsDestroyed(ctx context.Context) *OrbitalOperatorError {
	if m.Key == nil {
		return OrbitalFail(fmt.Errorf("%w: key is nil", ErrInternal))
	}
	kvs := m.cfg.Stores.KeyVersions

	result, err := kvs.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
		TenantID:        m.Key.TenantID,
		KeyID:           m.Key.ID,
		ProcessingState: model.KeyVersionDestroying,
		Limit:           batchSize,
	})
	if err != nil {
		return OrbitalContinue(err)
	}

	if len(result.KeyVersions) == 0 {
		return nil
	}

	isLocal, or := m.isKeyLocal(ctx)
	if or != nil {
		return or
	}

	isRootKey, or := m.isRootKey(ctx)
	if or != nil {
		return or
	}

	var cli keyversions.KeyVersionServiceClient
	if !isLocal {
		conn, or := m.resolveRemoteConn(ctx)
		if or != nil {
			return or
		}
		cli = keyversions.NewKeyVersionServiceClient(conn)
	}

	for _, kv := range result.KeyVersions {
		toLifeCycleState := model.KeyLifeCycleDestroyed
		toProcessingState := model.KeyVersionDestroyed

		// if key is not local, we need to upsert the keyversion to the remote agent first
		if !isLocal {
			err := upsertRemoteKeyVersion(ctx, cli, kv, toLifeCycleState, toProcessingState)
			if proto.Retryable(err) {
				return OrbitalContinue(err)
			}
			if err != nil {
				toProcessingState = model.KeyVersionDestroyFailed
			}
		}
		// if key is local and not root, we need to delete the vault secret for the keyversion
		if isLocal && !isRootKey {
			or = m.deleteKeyVersionVault(ctx, kv)
			if or != nil {
				return or
			}
		}
		// update the keyversion states in the store
		err = m.updateKeyVersionStates(ctx, kv, toLifeCycleState, toProcessingState)
		if err != nil {
			return OrbitalContinue(err)
		}
	}

	return OrbitalCommitAndRetryStage() // commit this pass, then rediscover remaining versions to mark.
}

func (m *KeyOperator) MarkKeyDestroyed(ctx context.Context) *OrbitalOperatorError {
	if m.Key == nil {
		return OrbitalFail(fmt.Errorf("%w: key is nil", ErrInternal))
	}
	kvs := m.cfg.Stores.KeyVersions

	result, err := kvs.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
		TenantID:        m.Key.TenantID,
		KeyID:           m.Key.ID,
		ProcessingState: model.KeyVersionDestroyFailed,
		Limit:           1,
	})
	if err != nil {
		return OrbitalContinue(err)
	}

	if len(result.KeyVersions) > 0 {
		return m.MarkKeyFailed(ctx, fmt.Errorf("%w: key has versions that failed to destroy", ErrInternal))
	}

	return m.MarkKeyCompleted(ctx)
}

func (m *KeyOperator) deleteKeyVersionVault(ctx context.Context, kv model.KeyVersion) *OrbitalOperatorError {
	if m.Key == nil {
		return OrbitalFail(fmt.Errorf("%w: key is nil", ErrInternal))
	}

	if m.cfg.Manager == nil {
		return m.MarkKeyFailed(ctx, fmt.Errorf("%w: key processor manager is nil", ErrInternal))
	}

	_, err := m.cfg.Manager.DeleteVaultSecret(ctx, keyprocessor.DeleteVaultSecretRequest{
		KeyVersion: kv,
		KeyKind:    m.Key.Kind,
	})
	if err != nil {
		return OrbitalContinue(err)
	}

	return nil
}

func (m *KeyOperator) updateKeyVersionStates(
	ctx context.Context,
	kv model.KeyVersion,
	toLifeCycleState model.KeyLifeCycleState,
	toProcessingState model.KeyVersionProcessingState,
) error {
	err := m.cfg.Stores.KeyVersions.UpdateKeyVersionStates(ctx, store.UpdateKeyVersionStatesQuery{
		TenantID:            kv.TenantID,
		KeyID:               kv.KeyID,
		Version:             kv.Version,
		Revision:            kv.Revision,
		FromProcessingState: []model.KeyVersionProcessingState{kv.ProcessingState},
		ToProcessingState:   toProcessingState,
		FromLifeCycleState:  []model.KeyLifeCycleState{kv.LifeCycleState},
		ToLifeCycleState:    toLifeCycleState,
	})
	return err
}

func upsertRemoteKeyVersion(
	ctx context.Context,
	cli keyversions.KeyVersionServiceClient,
	kv model.KeyVersion,
	toLifeCycleState model.KeyLifeCycleState,
	toProcessingState model.KeyVersionProcessingState,
) error {
	var parentKeyID string
	if kv.ParentKeyID != nil {
		parentKeyID = *kv.ParentKeyID
	}
	var parentKeyVersion int32
	if kv.ParentKeyVersion != nil {
		parentKeyVersion = int32(*kv.ParentKeyVersion)
	}

	_, err := cli.UpsertKeyVersion(ctx, &keyversions.UpsertKeyVersionRequest{
		TenantId:        kv.TenantID,
		KeyId:           kv.KeyID,
		Version:         int32(kv.Version),
		Revision:        int32(kv.Revision),
		ParentId:        parentKeyID,
		ParentVersion:   parentKeyVersion,
		LifecycleState:  string(toLifeCycleState),
		ProcessingState: string(toProcessingState),
		Labels:          kv.Labels,
	})
	return err
}
