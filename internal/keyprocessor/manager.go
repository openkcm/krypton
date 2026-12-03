package keyprocessor

import (
	"context"
	"errors"
	"fmt"

	"github.com/openkcm/krypton/internal/cryptor"
	"github.com/openkcm/krypton/internal/grpcconn"
	"github.com/openkcm/krypton/internal/sealer"
	"github.com/openkcm/krypton/internal/spec"
	"github.com/openkcm/krypton/pkg/model"
	"github.com/openkcm/krypton/pkg/store"
)

var (
	// ErrProcessorNotFound is returned when no processor is registered for a key's kind.
	ErrProcessorNotFound = errors.New("key processor could not be found")
	// ErrNoUsableKeyVersion is returned when no usable key version can be resolved.
	ErrNoUsableKeyVersion = errors.New("no usable key version found")
	// ErrKeyNotActivated is returned when the key is not in an active lifecycle state.
	ErrKeyNotActivated = errors.New("key is not in activated state")
	// ErrKeyVersionRequired is returned when the key version is not specified.
	ErrKeyVersionRequired = errors.New("key version is required")
	// ErrKeyStoreMissing is returned when the key store is nil.
	ErrKeyStoreMissing = errors.New("key store is required")
	// ErrKeyVersionStoreMissing is returned when the key version store is nil.
	ErrKeyVersionStoreMissing = errors.New("key version store is required")
	// ErrRootManagerMissing is returned when the root manager is nil.
	ErrRootManagerMissing = errors.New("root manager is required")
	// ErrRegistryRequired is returned when a remote parent key provider is configured but no registry is set.
	ErrRegistryRequired = errors.New("no registry provided for parent key provider")
	// ErrParentNotRegistered is returned when the registry has no connection for the requested parent agent.
	ErrParentNotRegistered = errors.New("no connection registered for parent key provider")
	// ErrInvalidResealRequest is returned when the old and new key versions do not describe a valid reseal operation.
	ErrInvalidResealRequest = errors.New("invalid reseal request")
)

// ManagerConfig holds the dependencies needed to construct a Manager.
type ManagerConfig struct {
	KeyStore        store.Key
	KeyVersionStore store.KeyVersion
	Bindings        map[model.KeyKind]spec.KeyBinding
	Hierarchy       spec.KeyHierarchy
	Registry        *grpcconn.Registry
	RootManager     sealer.Sealer
}

// Manager validates the key lifecycle, resolves key versions, and delegates to processors.
type Manager struct {
	store        store.Key
	versionStore store.KeyVersion
	processors   map[model.KeyKind]processor
	algorithms   map[model.KeyKind]cryptor.KeyAlgorithm
}

var _ sealer.Sealer = &Manager{}

type GenerateAndSealSecretRequest struct {
	KeyVersion model.KeyVersion
	AAD        []byte
	KeyKind    model.KeyKind
}

type GenerateAndSealSecretResponse struct{}

// ResealSecretRequest identifies the old and new key versions for resealing key material.
type ResealSecretRequest struct {
	OldKeyVersion model.KeyVersion
	NewKeyVersion model.KeyVersion
	NewAAD        []byte
	KeyKind       model.KeyKind
}

// ResealSecretResponse is returned after key material is successfully resealed.
type ResealSecretResponse struct{}

// DeleteVaultSecretRequest identifies the key version to delete from the vault.
type DeleteVaultSecretRequest struct {
	KeyVersion model.KeyVersion
	KeyKind    model.KeyKind
}

// DeleteVaultSecretResponse is returned after key material is successfully deleted from the vault.
type DeleteVaultSecretResponse struct{}

// NewManager constructs a Manager by resolving the root sealer and building
// a processor for each non-root key kind defined in the hierarchy.
func NewManager(ctx context.Context, cfg ManagerConfig) (*Manager, error) {
	if cfg.KeyStore == nil {
		return nil, ErrKeyStoreMissing
	}
	if cfg.KeyVersionStore == nil {
		return nil, ErrKeyVersionStoreMissing
	}

	mgr := &Manager{
		store:        cfg.KeyStore,
		versionStore: cfg.KeyVersionStore,
		processors:   make(map[model.KeyKind]processor, len(cfg.Bindings)),
		algorithms:   make(map[model.KeyKind]cryptor.KeyAlgorithm, len(cfg.Bindings)),
	}

	for kind, binding := range cfg.Bindings {
		sp, ok := cfg.Hierarchy.FindKeySpec(kind)
		if !ok {
			return nil, fmt.Errorf("no key spec found for key kind %s", kind)
		}
		if sp.Role == spec.KeyRoleRoot {
			continue
		}

		parent, err := resolveParent(ctx, cfg, mgr, kind, binding)
		if err != nil {
			return nil, err
		}

		proc, err := newProcessor(ctx, binding, parent)
		if err != nil {
			return nil, fmt.Errorf("building processor for key kind %s: %w", kind, err)
		}
		mgr.processors[kind] = *proc
		mgr.algorithms[kind] = sp.Algorithm
	}

	return mgr, nil
}

func (m *Manager) GenerateAndSealSecret(ctx context.Context, req GenerateAndSealSecretRequest) (GenerateAndSealSecretResponse, error) {
	proc, ok := m.processors[req.KeyKind]
	if !ok {
		return GenerateAndSealSecretResponse{}, fmt.Errorf("%w: key kind %s", ErrProcessorNotFound, req.KeyKind)
	}

	_, err := proc.createSecret(ctx, createSecretRequest{
		KeyVersion: req.KeyVersion,
		AAD:        req.AAD,
	})
	return GenerateAndSealSecretResponse{}, err
}

// DeleteVaultSecret deletes the secret for the given key version from the vault.
func (m *Manager) DeleteVaultSecret(ctx context.Context, req DeleteVaultSecretRequest) (DeleteVaultSecretResponse, error) {
	proc, ok := m.processors[req.KeyKind]
	if !ok {
		return DeleteVaultSecretResponse{}, fmt.Errorf("%w: key kind %s", ErrProcessorNotFound, req.KeyKind)
	}

	_, err := proc.deleteSecret(ctx, deleteSecretRequest{
		KeyVersion: req.KeyVersion,
	})
	if err != nil {
		return DeleteVaultSecretResponse{}, fmt.Errorf("deleting vault secret for key %s version %d: %w",
			req.KeyVersion.KeyID, req.KeyVersion.Version, err)
	}
	return DeleteVaultSecretResponse{}, nil
}

// ResealSecret stores existing key material as a new revision sealed by a newer parent key version.
func (m *Manager) ResealSecret(ctx context.Context, req ResealSecretRequest) (ResealSecretResponse, error) {
	if err := validateResealRequest(req); err != nil {
		return ResealSecretResponse{}, err
	}

	proc, ok := m.processors[req.KeyKind]
	if !ok {
		return ResealSecretResponse{}, fmt.Errorf("%w: key kind %s", ErrProcessorNotFound, req.KeyKind)
	}

	sec, err := proc.resolveSecret(ctx, req.OldKeyVersion)
	if err != nil {
		return ResealSecretResponse{}, err
	}
	defer sec.Data.Destroy()

	_, err = proc.storeSecret(ctx, storeSecretRequest{
		KeyVersion: req.NewKeyVersion,
		AAD:        req.NewAAD,
		Secret:     sec.Data,
	})

	return ResealSecretResponse{}, err
}

// ExportSecretRequest identifies the key whose plaintext material to export.
type ExportSecretRequest struct {
	TenantID   string
	KeyID      string
	KeyVersion int
}

// ExportSecret returns the plaintext key material for an active key's usable
// version. The returned Secret.Data is caller-owned and must be destroyed.
func (m *Manager) ExportSecret(ctx context.Context, req ExportSecretRequest) (cryptor.Secret, error) {
	_, sec, err := m.resolveProcessorAndSecret(ctx, req.TenantID, req.KeyID, req.KeyVersion)
	return sec, err
}

// DescribeKeyRequest identifies the key whose metadata to return.
type DescribeKeyRequest struct {
	TenantID   string
	KeyID      string
	KeyVersion int
}

// DescribeKeyResponse carries key metadata; it never contains key material.
type DescribeKeyResponse struct {
	Key        model.Key
	KeyVersion model.KeyVersion
	Algorithm  cryptor.KeyAlgorithm
}

// DescribeKey returns metadata for an active key's usable version without
// unsealing any material. KeyVersion 0 resolves the latest usable version.
func (m *Manager) DescribeKey(ctx context.Context, req DescribeKeyRequest) (DescribeKeyResponse, error) {
	key, kv, err := m.resolveActiveKey(ctx, req.TenantID, req.KeyID, req.KeyVersion)
	if err != nil {
		return DescribeKeyResponse{}, err
	}
	alg, ok := m.algorithms[key.Kind]
	if !ok {
		return DescribeKeyResponse{}, fmt.Errorf("%w: key kind %s", ErrProcessorNotFound, key.Kind)
	}
	return DescribeKeyResponse{Key: *key, KeyVersion: kv, Algorithm: alg}, nil
}

// resolveActiveKey resolves a usable key version and its key record, requiring
// the key to be in the active lifecycle state.
func (m *Manager) resolveActiveKey(ctx context.Context, tenantID, keyID string, version int) (*model.Key, model.KeyVersion, error) {
	kv, err := m.resolveUsableKeyVersion(ctx, tenantID, keyID, version)
	if err != nil {
		return nil, model.KeyVersion{}, err
	}

	key, err := m.store.GetKeyByID(ctx, keyID, tenantID)
	if err != nil {
		return nil, model.KeyVersion{}, err
	}
	if key.LifeCycleState != model.KeyLifeCycleActive {
		return nil, model.KeyVersion{}, fmt.Errorf("%w: key %s is in state %s", ErrKeyNotActivated, key.ID, key.LifeCycleState)
	}
	return key, kv, nil
}

// resolveProcessorAndSecret resolves a usable key version, checks the key
// lifecycle, and unseals its secret via the processor for the key's kind.
func (m *Manager) resolveProcessorAndSecret(ctx context.Context, tenantID, keyID string, version int) (processor, cryptor.Secret, error) {
	key, kv, err := m.resolveActiveKey(ctx, tenantID, keyID, version)
	if err != nil {
		return processor{}, cryptor.Secret{}, err
	}
	proc, ok := m.processors[key.Kind]
	if !ok {
		return processor{}, cryptor.Secret{}, fmt.Errorf("%w: key kind %s", ErrProcessorNotFound, key.Kind)
	}

	sec, err := proc.resolveSecret(ctx, kv)
	if err != nil {
		return processor{}, cryptor.Secret{}, err
	}
	return proc, sec, nil
}

// Seal validates the key lifecycle, resolves the key version and its secret to encrypt the plaintext.
func (m *Manager) Seal(ctx context.Context, req sealer.SealRequest) (sealer.SealResponse, error) {
	if req.KeyVersion == 0 {
		return sealer.SealResponse{}, ErrKeyVersionRequired
	}
	proc, sec, err := m.resolveProcessorAndSecret(ctx, req.TenantID, req.KeyID, req.KeyVersion)
	if err != nil {
		return sealer.SealResponse{}, err
	}
	defer sec.Data.Destroy()

	resp, err := proc.encrypt(ctx, cryptor.EncryptRequest{
		Secret:    sec,
		Plaintext: req.Plaintext,
		AAD:       req.AAD,
	})
	if err != nil {
		return sealer.SealResponse{}, err
	}

	return sealer.SealResponse{
		Ciphertext: resp.Ciphertext,
	}, nil
}

// Unseal validates the key lifecycle, resolves the key version and its secret to decrypt the ciphertext.
func (m *Manager) Unseal(ctx context.Context, req sealer.UnsealRequest) (sealer.UnsealResponse, error) {
	if req.KeyVersion == 0 {
		return sealer.UnsealResponse{}, ErrKeyVersionRequired
	}
	proc, sec, err := m.resolveProcessorAndSecret(ctx, req.TenantID, req.KeyID, req.KeyVersion)
	if err != nil {
		return sealer.UnsealResponse{}, err
	}
	defer sec.Data.Destroy()

	resp, err := proc.decrypt(ctx, cryptor.DecryptRequest{
		Secret:     sec,
		Ciphertext: req.Ciphertext,
		AAD:        req.AAD,
	})
	if err != nil {
		return sealer.UnsealResponse{}, err
	}

	return sealer.UnsealResponse{
		Plaintext: resp.Plaintext,
	}, nil
}

func resolveParent(ctx context.Context, cfg ManagerConfig, mgr *Manager, kind model.KeyKind, binding spec.KeyBinding) (sealer.Sealer, error) {
	if binding.HasRemoteParent() {
		return resolveRemoteParent(cfg, binding)
	}
	return resolveLocalParent(ctx, cfg, mgr, kind)
}

func resolveRemoteParent(cfg ManagerConfig, binding spec.KeyBinding) (sealer.Sealer, error) {
	name := binding.ParentKeyProvider.AgentName
	if cfg.Registry == nil {
		return nil, fmt.Errorf("%w: %q", ErrRegistryRequired, name)
	}

	conn, ok := cfg.Registry.Get(name)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrParentNotRegistered, name)
	}

	mgr, err := NewRPCManager(conn)
	if err != nil {
		return nil, fmt.Errorf("creating RPC manager for parent key provider %q: %w", name, err)
	}
	return mgr, nil
}

func resolveLocalParent(ctx context.Context, cfg ManagerConfig, mgr *Manager, kind model.KeyKind) (sealer.Sealer, error) {
	parentSpec, ok := cfg.Hierarchy.FindParentKeySpec(kind)
	if !ok {
		return nil, fmt.Errorf("no parent key spec found for key kind %s", kind)
	}

	if parentSpec.Role != spec.KeyRoleRoot {
		return mgr, nil
	}

	if cfg.RootManager == nil {
		return nil, ErrRootManagerMissing
	}

	return cfg.RootManager, nil
}

// resolveUsableKeyVersion returns the highest usable revision of version, or
// the most recently created usable version when version is empty. Rotation
// work must replace the latter with an explicit current-version marker.
func (m *Manager) resolveUsableKeyVersion(ctx context.Context, tenantID, keyID string, version int) (model.KeyVersion, error) {
	orderBy := []store.KeyVersionOrder{store.KeyVersionOrderRevisionDesc}
	if version == 0 {
		orderBy = []store.KeyVersionOrder{
			store.KeyVersionOrderCreatedAtDesc,
			store.KeyVersionOrderRevisionDesc,
		}
	}
	result, err := m.versionStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
		TenantID:        tenantID,
		KeyID:           keyID,
		Version:         version,
		ProcessingState: model.KeyVersionUsable,
		OrderBy:         orderBy,
		Limit:           1,
	})
	if err != nil {
		return model.KeyVersion{}, err
	}
	if len(result.KeyVersions) == 0 {
		return model.KeyVersion{}, fmt.Errorf("%w: key %s version %d", ErrNoUsableKeyVersion, keyID, version)
	}
	return result.KeyVersions[0], nil
}

func validateResealRequest(req ResealSecretRequest) error {
	o, n := req.OldKeyVersion, req.NewKeyVersion
	if o.TenantID != n.TenantID || o.KeyID != n.KeyID || o.Version != n.Version {
		return fmt.Errorf("%w: old and new key versions do not identify the same key material", ErrInvalidResealRequest)
	}
	if n.Revision != o.Revision+1 {
		return fmt.Errorf("%w: new revision must follow old revision", ErrInvalidResealRequest)
	}
	if o.ParentKeyID == nil || n.ParentKeyID == nil || *o.ParentKeyID != *n.ParentKeyID {
		return fmt.Errorf("%w: old and new parent keys do not match", ErrInvalidResealRequest)
	}
	if o.ParentKeyVersion == nil || n.ParentKeyVersion == nil || *n.ParentKeyVersion <= *o.ParentKeyVersion {
		return fmt.Errorf("%w: new parent key version must be newer than old parent key version", ErrInvalidResealRequest)
	}
	if o.ProcessingState != model.KeyVersionUsable || n.ProcessingState != model.KeyVersionReWrapping {
		return fmt.Errorf("%w: old must be usable and new must be re-wrapping", ErrInvalidResealRequest)
	}
	return nil
}
