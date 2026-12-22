package validator

import (
	"context"
	"errors"

	"github.com/openkcm/krypton/internal/config"
	"github.com/openkcm/krypton/internal/keylifecycle"
	"github.com/openkcm/krypton/internal/spec"
	"github.com/openkcm/krypton/pkg/model"
	"github.com/openkcm/krypton/pkg/store"
)

var (
	ErrEmptyKeyKind               = errors.New("key kind cannot be empty")
	ErrInvalidKeyID               = errors.New("keyId is invalid")
	ErrEmptyName                  = errors.New("name cannot be empty")
	ErrInvalidTenantID            = errors.New("tenantId is invalid")
	ErrInvalidKey                 = errors.New("key is invalid")
	ErrInvalidKeyKind             = errors.New("key kind is invalid")
	ErrInvalidParentKey           = errors.New("parent key is invalid")
	ErrTargetNotInTopology        = errors.New("target not present in topology")
	ErrTargetDoesNotManageKeyKind = errors.New("target does not manage the given key kind")
	ErrNonRootKey                 = errors.New("non root key must have a parent")
	ErrRootKeyParent              = errors.New("root key cannot have a parent")
	ErrParentInvalidState         = errors.New("parent key is not in a valid state")
	ErrParentKeyAdjacency         = errors.New("key is not adjacent to parent key")
	ErrRootKeyRotation            = errors.New("root key material must be rotated through its provider")
	ErrNoKeyMaterial              = errors.New("key has no material to rotate, activate it first")

	ErrFailedToGetTenant       = errors.New("failed to get tenant")
	ErrFailedToGetParentKeys   = errors.New("failed to get parent keys")
	ErrNoParentKeysToActivate  = errors.New("no parent keys to activate, key must have at least one parent key")
	ErrParentKeyNotInOrder     = errors.New("parent key is not in the correct order")
	ErrParentKeyTransientState = errors.New("parent key is in a transient state, please wait for the parent key to be completed")
	ErrKeyTransientState       = errors.New("key is in a transient state, please wait for the key to be completed")
	ErrNoParentKeyRelation     = errors.New("key has no parent key relation")

	ErrEmptyManagedBy        = errors.New("managed_by cannot be empty")
	ErrEmptyLifecycleState   = errors.New("lifecycle_state cannot be empty")
	ErrInvalidParentID       = errors.New("parent_id is invalid")
	ErrUnknownLifecycleState = errors.New("lifecycle_state is not a known state")
)

type AnnounceInput struct {
	TenantID   string
	KeyKind    string
	Name       string
	ParentID   string
	TargetName string
	Labels     model.Labels
}

type UpsertKeyInput struct {
	TenantID       string
	KeyID          string
	Kind           string
	Name           string
	ManagedBy      string
	ParentID       string
	LifecycleState string
}

// ValidateKeyUpsert verifies the shape of an agent-side UpsertKey
// request. All fields are required.
func ValidateKeyUpsert(input UpsertKeyInput) error {
	switch {
	case !isValidUUID(input.TenantID):
		return ErrInvalidTenantID
	case !isValidUUID(input.KeyID):
		return ErrInvalidKeyID
	case input.Kind == "":
		return ErrEmptyKeyKind
	case input.Name == "":
		return ErrEmptyName
	case input.ManagedBy == "":
		return ErrEmptyManagedBy
	case !isValidUUID(input.ParentID):
		return ErrInvalidParentID
	case input.LifecycleState == "":
		return ErrEmptyLifecycleState
	}
	if !keylifecycle.IsKnown(model.KeyLifeCycleState(input.LifecycleState)) {
		return ErrUnknownLifecycleState
	}
	return nil
}

// ValidateKeyAnnounceRequest verifies an announce request has valid IDs, that the resolved
// segment manages the requested key kind and that the labels match its labels spec.
func ValidateKeyAnnounceRequest(input AnnounceInput, cfg config.RootConfig) error {
	switch {
	case !isValidUUID(input.TenantID):
		return ErrInvalidTenantID
	case input.Name == "":
		return ErrEmptyName
	case input.KeyKind == "":
		return ErrEmptyKeyKind
	}

	segment := cfg.Segment
	bindings := cfg.KeyBindings
	if input.TargetName != "" {
		topologySegment := cfg.Topology.GetSegmentByName(input.TargetName)
		if topologySegment == nil {
			return ErrTargetNotInTopology
		}

		segment = topologySegment.Segment
		bindings = topologySegment.KeyBindings
	}

	kind := model.KeyKind(input.KeyKind)
	if !cfg.Hierarchy.SegmentContains(segment, kind) {
		return ErrTargetDoesNotManageKeyKind
	}

	keySpec, ok := cfg.Hierarchy.FindKeySpec(kind)
	if !ok {
		return ErrInvalidKeyKind
	}
	labelsSpec := keySpec.LabelsSpec.Overlay(bindings[input.KeyKind].LabelsSpec)
	return labelsSpec.Validate(input.Labels)
}

// ValidateKeyRequest verifies that the tenant and key IDs of a
// request are valid UUIDs.
func ValidateKeyRequest(input KeyIdentifierInput) error {
	if !isValidUUID(input.TenantID) {
		return ErrInvalidTenantID
	}
	if input.Name == "" && input.ID == "" {
		return errors.Join(ErrInvalidKeyID, ErrEmptyName)
	}
	if input.ID != "" && !isValidUUID(input.ID) {
		return ErrInvalidKeyID
	}
	return nil
}

// ValidateTenant returns a transaction step that verifies the tenant
// exists.
func ValidateTenant(tenantID string) store.TransactionFunc {
	return func(ctx context.Context, stores store.Stores) error {
		_, err := stores.Tenants.GetTenant(ctx, store.GetTenantQuery{ID: tenantID})
		return err
	}
}

// ValidateTransition returns a transaction step that verifies the target
// key exists and can transition to the requested life cycle state.
// If the key is already in the requested state, it returns no error.
func ValidateTransition(tenantID, keyID string, to model.KeyLifeCycleState) store.TransactionFunc {
	return func(ctx context.Context, stores store.Stores) error {
		krs, err := stores.Keys.GetKey(ctx, store.GetKeyQuery{
			KeyID:    keyID,
			TenantID: tenantID,
		})
		if err != nil {
			return err
		}
		key := krs.Key
		if key.LifeCycleState != to {
			return keylifecycle.ValidateTransition(key.LifeCycleState, to)
		}
		return nil
	}
}

// ValidateKeyUsage returns a transaction step that checks whether the target
// key permits the requested usage in its current lifecycle state.
func ValidateKeyUsage(tenantID, keyID string, usage spec.KeyUsage) store.TransactionFunc {
	return func(ctx context.Context, stores store.Stores) error {
		krs, err := stores.Keys.GetKey(ctx, store.GetKeyQuery{
			KeyID:    keyID,
			TenantID: tenantID,
		})
		if err != nil {
			return err
		}
		key := krs.Key
		if key.KeyProcessingState.Status != model.KeyProcessingCompleted {
			return ErrKeyTransientState
		}
		return keylifecycle.ValidateKeyUsage(key.LifeCycleState, usage)
	}
}

// ValidateKeyParents returns a transaction step that verifies every strict
// ancestor of the target key is active and has completed processing.
func ValidateKeyParents(tenantID, keyID, keyName string) store.TransactionFunc {
	return func(ctx context.Context, stores store.Stores) error {
		parents, err := stores.Keys.GetParentKeys(ctx, store.GetParentKeysQuery{
			TenantID: tenantID,
			KeyID:    keyID,
			KeyName:  keyName,
		})
		if err != nil {
			return err
		}
		for _, parent := range parents.Keys {
			if parent.ID == keyID || parent.Name == keyName {
				continue
			}
			if parent.LifeCycleState != model.KeyLifeCycleActive ||
				parent.KeyProcessingState.Status != model.KeyProcessingCompleted {
				return ErrParentKeyTransientState
			}
		}
		return nil
	}
}

// ValidateKeyRotatable returns a transaction step that rejects keys whose
// material cannot be rotated by krypton, such as root keys.
func ValidateKeyRotatable(tenantID, keyID, keyName string, h spec.KeyHierarchy) store.TransactionFunc {
	return func(ctx context.Context, stores store.Stores) error {
		krs, err := stores.Keys.GetKey(ctx, store.GetKeyQuery{
			TenantID: tenantID,
			KeyID:    keyID,
			KeyName:  keyName,
		})
		if err != nil {
			return err
		}
		keySpec, ok := h.FindKeySpec(krs.Key.Kind)
		if !ok {
			return ErrInvalidKeyKind
		}
		if keySpec.Role == spec.KeyRoleRoot {
			return ErrRootKeyRotation
		}
		return nil
	}
}

// ValidateKeyHasMaterial returns a transaction step that verifies the key has
// at least one usable key version, so that rotation replaces existing material.
func ValidateKeyHasMaterial(tenantID, keyID, keyName string) store.TransactionFunc {
	return func(ctx context.Context, stores store.Stores) error {
		kid := keyID
		if keyID == "" {
			krs, err := stores.Keys.GetKey(ctx, store.GetKeyQuery{
				TenantID: tenantID,
				KeyID:    keyID,
				KeyName:  keyName,
			})
			if err != nil {
				return err
			}
			kid = krs.Key.ID
		}
		result, err := stores.KeyVersions.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID:        tenantID,
			KeyID:           kid,
			ProcessingState: model.KeyVersionUsable,
			Limit:           1,
		})
		if err != nil {
			return err
		}
		if len(result.KeyVersions) == 0 {
			return ErrNoKeyMaterial
		}
		return nil
	}
}

// ValidateKeyHierarchy returns a transaction step that verifies the key's role
// and parent are consistent with the key hierarchy.
func ValidateKeyHierarchy(k model.Key, h spec.KeyHierarchy) store.TransactionFunc {
	return func(ctx context.Context, stores store.Stores) error {
		keySpec, ok := h.FindKeySpec(k.Kind)
		if !ok {
			return ErrInvalidKeyKind
		}

		isRoot := keySpec.Role == spec.KeyRoleRoot
		hasParent := k.ParentID != nil

		switch {
		case isRoot && !hasParent:
			return nil
		case isRoot && hasParent:
			return ErrRootKeyParent
		case !isRoot && !hasParent:
			return ErrNonRootKey
		}

		krs, err := stores.Keys.GetKey(ctx, store.GetKeyQuery{
			KeyID:    *k.ParentID,
			TenantID: k.TenantID,
		})
		if errors.Is(err, store.ErrKeyNotFound) {
			return ErrInvalidParentKey
		}
		if err != nil {
			return err
		}
		parent := krs.Key

		childIdx := h.IndexOf(k.Kind)
		parentIdx := h.IndexOf(parent.Kind)
		if parentIdx < 0 || childIdx != parentIdx+1 {
			return ErrParentKeyAdjacency
		}

		return nil
	}
}
