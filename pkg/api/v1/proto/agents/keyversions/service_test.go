package keyversions_test

import (
	"context"
	"database/sql"
	"testing"
	"uuid"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/openkcm/krypton/internal/keyprocessor"
	"github.com/openkcm/krypton/internal/spec"
	"github.com/openkcm/krypton/internal/vault"
	"github.com/openkcm/krypton/pkg/api/v1/proto"
	"github.com/openkcm/krypton/pkg/api/v1/proto/agents/keyversions"
	"github.com/openkcm/krypton/pkg/model"
	"github.com/openkcm/krypton/pkg/store"
	storesql "github.com/openkcm/krypton/pkg/store/sql"
)

func TestUpsertKeyVersion(t *testing.T) {
	ctx := t.Context()
	// given
	setup := setupServerAndClient(t)

	t.Run("should return InvalidArgument when request is empty", func(t *testing.T) {
		// when
		_, err := setup.cli.UpsertKeyVersion(ctx, &keyversions.UpsertKeyVersionRequest{})

		// then
		require.Error(t, err)
		assert.Equal(t, codes.InvalidArgument, status.Code(err), err.Error())
		assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
	})

	t.Run("should return InvalidArgument when labels are reserved", func(t *testing.T) {
		setup := setupServerAndClient(t)

		req := validUpsertKeyVersionRequest(uuid.New().String(), uuid.New().String())
		req.Labels = map[string]string{
			model.ReservedLabelPrefix + "origin": "user",
		}

		_, err := setup.cli.UpsertKeyVersion(ctx, req)

		require.Error(t, err)
		assert.Equal(t, codes.InvalidArgument, status.Code(err), err.Error())
		assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
	})

	t.Run("should return FailedPrecondition when tenant does not exist", func(t *testing.T) {
		// given
		req := validUpsertKeyVersionRequest(uuid.New().String(), uuid.New().String())

		// when
		_, err := setup.cli.UpsertKeyVersion(ctx, req)

		// then
		require.Error(t, err)
		assert.Equal(t, codes.FailedPrecondition, status.Code(err), err.Error())
		assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
	})

	t.Run("should return Internal when fetching tenant causes a DB error", func(t *testing.T) {
		// given
		setup := setupServerAndClient(t)
		renameTenantTable(t, setup.db)
		req := validUpsertKeyVersionRequest(uuid.New().String(), uuid.New().String())

		// when
		_, err := setup.cli.UpsertKeyVersion(ctx, req)

		// then
		require.Error(t, err)
		assert.Equal(t, codes.Internal, status.Code(err), err.Error())
		assertErrorDetails(t, proto.Code_ERROR_CODE_RETRY, err)
	})

	t.Run("should return Internal when fetching key causes a DB error", func(t *testing.T) {
		// given
		setup := setupServerAndClient(t)
		tenant := createTenant(t, setup.tenantStore)
		renameKeysTable(t, setup.db)
		req := validUpsertKeyVersionRequest(tenant.ID, uuid.New().String())

		// when
		_, err := setup.cli.UpsertKeyVersion(ctx, req)

		// then
		require.Error(t, err)
		assert.Equal(t, codes.Internal, status.Code(err), err.Error())
		assertErrorDetails(t, proto.Code_ERROR_CODE_RETRY, err)
	})

	t.Run("should return FailedPrecondition when key is not present", func(t *testing.T) {
		// given
		tenant := createTenant(t, setup.tenantStore)
		req := validUpsertKeyVersionRequest(tenant.ID, uuid.New().String())

		// when
		_, err := setup.cli.UpsertKeyVersion(ctx, req)

		// then
		require.Error(t, err)
		assert.Equal(t, codes.FailedPrecondition, status.Code(err), err.Error())
		assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
	})

	t.Run("should return FailedPrecondition when key is not in the right state", func(t *testing.T) {
		// given
		tenant := createTenant(t, setup.tenantStore)
		key := createKey(t, setup.keyStore, tenant.ID, model.KeyLifeCyclePreActivation)
		req := validUpsertKeyVersionRequest(tenant.ID, key.ID)

		// when
		_, err := setup.cli.UpsertKeyVersion(ctx, req)

		// then
		require.Error(t, err)
		assert.Equal(t, codes.FailedPrecondition, status.Code(err), err.Error())
		assertErrorDetails(t, proto.Code_ERROR_CODE_ABORT, err)
	})

	t.Run("should return Internal when fetching key version fails", func(t *testing.T) {
		// given
		setup := setupServerAndClient(t)
		tenant := createTenant(t, setup.tenantStore)
		key := createKey(t, setup.keyStore, tenant.ID, model.KeyLifeCycleActive)
		renameKeyVersionsTable(t, setup.db)
		req := validUpsertKeyVersionRequest(tenant.ID, key.ID)

		// when
		_, err := setup.cli.UpsertKeyVersion(ctx, req)

		// then
		require.Error(t, err)
		assert.Equal(t, codes.Internal, status.Code(err), err.Error())
		assertErrorDetails(t, proto.Code_ERROR_CODE_RETRY, err)
	})

	t.Run("should return Internal when updating existing key version fails", func(t *testing.T) {
		// given
		setup := setupServerAndClient(t)
		tenant := createTenant(t, setup.tenantStore)
		key := createKey(t, setup.keyStore, tenant.ID, model.KeyLifeCycleActive)
		createKeyVersion(t, setup.kvStore, tenant.ID, key.ID)
		blockKeyVersionUpdates(t, setup.db)
		req := validUpsertKeyVersionRequest(tenant.ID, key.ID)

		// when
		_, err := setup.cli.UpsertKeyVersion(ctx, req)

		// then
		require.Error(t, err)
		assert.Equal(t, codes.Internal, status.Code(err), err.Error())
		assertErrorDetails(t, proto.Code_ERROR_CODE_RETRY, err)
	})

	t.Run("should update existing key version successfully", func(t *testing.T) {
		// given
		tenant := createTenant(t, setup.tenantStore)
		key := createKey(t, setup.keyStore, tenant.ID, model.KeyLifeCycleActive)
		seeded := createKeyVersion(t, setup.kvStore, tenant.ID, key.ID)
		req := validUpsertKeyVersionRequest(tenant.ID, key.ID)
		req.ProcessingState = string(model.KeyVersionResealing)

		// when
		resp, err := setup.cli.UpsertKeyVersion(ctx, req)

		// then
		require.NoError(t, err)
		assert.NotNil(t, resp)

		result, err := setup.kvStore.GetKeyVersion(ctx, store.GetKeyVersionQuery{
			TenantID: tenant.ID,
			KeyID:    key.ID,
			Version:  int(req.GetVersion()),
			Revision: int(req.GetRevision()),
		})
		require.NoError(t, err)

		kv := result.KeyVersion
		assert.Equal(t, tenant.ID, kv.TenantID)
		assert.Equal(t, key.ID, kv.KeyID)
		assert.Equal(t, int(req.GetVersion()), kv.Version)
		assert.Equal(t, int(req.GetRevision()), kv.Revision)
		assert.Equal(t, seeded.ParentKeyID, kv.ParentKeyID)
		assert.Equal(t, seeded.ParentKeyVersion, kv.ParentKeyVersion)
		assert.Equal(t, seeded.CreatedAt, kv.CreatedAt)
		assert.Equal(t, model.KeyVersionResealing, kv.ProcessingState)
		assert.Equal(t, model.KeyLifeCycleActive, kv.LifeCycleState)
		assert.GreaterOrEqual(t, kv.UpdatedAt, seeded.UpdatedAt)
	})

	t.Run("should be idempotent when upserting with same state", func(t *testing.T) {
		// given
		tenant := createTenant(t, setup.tenantStore)
		key := createKey(t, setup.keyStore, tenant.ID, model.KeyLifeCycleActive)
		createKeyVersion(t, setup.kvStore, tenant.ID, key.ID)
		req := validUpsertKeyVersionRequest(tenant.ID, key.ID)

		// when — send same request twice
		resp, err := setup.cli.UpsertKeyVersion(ctx, req)
		require.NoError(t, err)
		assert.NotNil(t, resp)

		_, err = setup.cli.UpsertKeyVersion(ctx, req)

		// then — second call succeeds with no change
		require.NoError(t, err)
		result, err := setup.kvStore.GetKeyVersion(ctx, store.GetKeyVersionQuery{
			TenantID: tenant.ID,
			KeyID:    key.ID,
			Version:  int(req.GetVersion()),
			Revision: int(req.GetRevision()),
		})
		require.NoError(t, err)
		assert.Equal(t, model.KeyVersionUsable, result.KeyVersion.ProcessingState)
		assert.Equal(t, model.KeyLifeCycleActive, result.KeyVersion.LifeCycleState)
	})

	t.Run("should return Internal when creating a new key version fails", func(t *testing.T) {
		// given
		setup := setupServerAndClient(t)
		tenant := createTenant(t, setup.tenantStore)
		key := createKey(t, setup.keyStore, tenant.ID, model.KeyLifeCycleActive)
		blockKeyVersionInserts(t, setup.db)
		req := validUpsertKeyVersionRequest(tenant.ID, key.ID)

		// when
		_, err := setup.cli.UpsertKeyVersion(ctx, req)

		// then
		require.Error(t, err)
		assert.Equal(t, codes.Internal, status.Code(err), err.Error())
		assertErrorDetails(t, proto.Code_ERROR_CODE_RETRY, err)
	})

	t.Run("should return Internal when generateAndSealSecret fails", func(t *testing.T) {
		// given
		mgr, err := keyprocessor.NewManager(ctx, keyprocessor.ManagerConfig{
			KeyStore:        storesql.NewKeyStore(nil),
			KeyVersionStore: storesql.NewKeyVersionStore(nil),
		})
		require.NoError(t, err)

		setup := setupServerAndClientWithManager(t, mgr)
		tenant := createTenant(t, setup.tenantStore)
		key := createKey(t, setup.keyStore, tenant.ID, model.KeyLifeCycleActive)
		req := validUpsertKeyVersionRequest(tenant.ID, key.ID)

		// when
		_, err = setup.cli.UpsertKeyVersion(ctx, req)

		// then
		require.Error(t, err)
		assert.Equal(t, codes.Internal, status.Code(err), err.Error())
		assertErrorDetails(t, proto.Code_ERROR_CODE_RETRY, err)
	})

	t.Run("should create key version and seal secret successfully", func(t *testing.T) {
		// given
		hierarchy := testHierarchy()
		var rootMgr *keyprocessor.RootManager
		setup := setupWithManagerFactory(t, func(ctx context.Context, db *sql.DB, ks store.Key, kvs store.KeyVersion) (*keyprocessor.Manager, error) {
			rootMgr = newTestRootManager(t, db)
			return keyprocessor.NewManager(ctx, keyprocessor.ManagerConfig{
				KeyStore:        ks,
				KeyVersionStore: kvs,
				Bindings: map[model.KeyKind]spec.KeyBinding{
					"K1": {CryptorSpec: newTestCryptorSpec(), VaultSpec: newTestVaultSpec()},
				},
				Hierarchy:   hierarchy,
				RootManager: rootMgr,
			})
		})

		tenant := createTenant(t, setup.tenantStore)
		key0 := createActiveRootProvider(t, setup.keyStore, rootMgr, tenant.ID)
		key1 := createKeyWithKind(t, setup.keyStore, tenant.ID, "K1", &key0.ID, model.KeyLifeCycleActive)
		req := validUpsertKeyVersionRequest(tenant.ID, key1.ID)
		req.ParentId = key0.ID
		req.ParentVersion = 1

		// checking that the key version does not exist before the upsert
		_, err := setup.kvStore.GetKeyVersion(ctx, store.GetKeyVersionQuery{
			TenantID: tenant.ID,
			KeyID:    key1.ID,
			Version:  int(req.GetVersion()),
			Revision: int(req.GetRevision()),
		})
		require.ErrorIs(t, err, store.ErrKeyVersionNotFound)

		// when
		resp, err := setup.cli.UpsertKeyVersion(ctx, req)

		// then
		require.NoError(t, err)
		assert.NotNil(t, resp)

		result, err := setup.kvStore.GetKeyVersion(ctx, store.GetKeyVersionQuery{
			TenantID: tenant.ID,
			KeyID:    key1.ID,
			Version:  int(req.GetVersion()),
			Revision: int(req.GetRevision()),
		})
		require.NoError(t, err)
		assert.Equal(t, tenant.ID, result.KeyVersion.TenantID)
		assert.Equal(t, key1.ID, result.KeyVersion.KeyID)
		assert.Equal(t, int(req.GetVersion()), result.KeyVersion.Version)
		assert.Equal(t, int(req.GetRevision()), result.KeyVersion.Revision)
		assert.Equal(t, model.KeyLifeCycleState(req.GetLifecycleState()), result.KeyVersion.LifeCycleState)
		assert.Equal(t, model.KeyVersionProcessingState(req.GetProcessingState()), result.KeyVersion.ProcessingState)

		secret, err := setup.manager.ExportSecret(ctx, keyprocessor.ExportSecretRequest{
			TenantID:   tenant.ID,
			KeyID:      key1.ID,
			KeyVersion: int(req.GetVersion()),
		})
		require.NoError(t, err)
		assert.NotNil(t, secret.Data)
		assert.NotEmpty(t, secret.Data.SecureBytes())
		secret.Data.Destroy()
	})

	t.Run("should update key version state without changing the secret", func(t *testing.T) {
		// given
		hierarchy := testHierarchy()
		var rootMgr *keyprocessor.RootManager
		setup := setupWithManagerFactory(t, func(ctx context.Context, db *sql.DB, ks store.Key, kvs store.KeyVersion) (*keyprocessor.Manager, error) {
			rootMgr = newTestRootManager(t, db)
			return keyprocessor.NewManager(ctx, keyprocessor.ManagerConfig{
				KeyStore:        ks,
				KeyVersionStore: kvs,
				Bindings: map[model.KeyKind]spec.KeyBinding{
					"K1": {CryptorSpec: newTestCryptorSpec(), VaultSpec: newTestVaultSpec()},
				},
				Hierarchy:   hierarchy,
				RootManager: rootMgr,
			})
		})

		tenant := createTenant(t, setup.tenantStore)
		key0 := createActiveRootProvider(t, setup.keyStore, rootMgr, tenant.ID)
		key1 := createKeyWithKind(t, setup.keyStore, tenant.ID, "K1", &key0.ID, model.KeyLifeCycleActive)

		createReq := validUpsertKeyVersionRequest(tenant.ID, key1.ID)
		createReq.ParentId = key0.ID
		createReq.ParentVersion = 1

		_, err := setup.cli.UpsertKeyVersion(ctx, createReq)
		require.NoError(t, err)

		originalSecret, err := setup.manager.ExportSecret(ctx, keyprocessor.ExportSecretRequest{
			TenantID:   tenant.ID,
			KeyID:      key1.ID,
			KeyVersion: int(createReq.GetVersion()),
		})
		require.NoError(t, err)
		originalBytes := make([]byte, len(originalSecret.Data.SecureBytes()))
		copy(originalBytes, originalSecret.Data.SecureBytes())
		originalSecret.Data.Destroy()

		updateReq := validUpsertKeyVersionRequest(tenant.ID, key1.ID)
		updateReq.ParentId = key0.ID
		updateReq.ParentVersion = 1
		updateReq.ProcessingState = string(model.KeyVersionResealing)

		// when
		_, err = setup.cli.UpsertKeyVersion(ctx, updateReq)

		// then
		require.NoError(t, err)

		result, err := setup.kvStore.GetKeyVersion(ctx, store.GetKeyVersionQuery{
			TenantID: tenant.ID,
			KeyID:    key1.ID,
			Version:  int(updateReq.GetVersion()),
			Revision: int(updateReq.GetRevision()),
		})
		require.NoError(t, err)
		assert.Equal(t, model.KeyVersionResealing, result.KeyVersion.ProcessingState)
		assert.Equal(t, model.KeyLifeCycleActive, result.KeyVersion.LifeCycleState)

		// revert processing state to usable so ExportSecret can resolve the key version
		err = setup.kvStore.UpdateKeyVersionStates(ctx, store.UpdateKeyVersionStatesQuery{
			TenantID:            tenant.ID,
			KeyID:               key1.ID,
			Version:             int(updateReq.GetVersion()),
			Revision:            int(updateReq.GetRevision()),
			FromProcessingState: []model.KeyVersionProcessingState{model.KeyVersionResealing},
			ToProcessingState:   model.KeyVersionUsable,
			FromLifeCycleState:  []model.KeyLifeCycleState{model.KeyLifeCycleActive},
			ToLifeCycleState:    model.KeyLifeCycleActive,
		})
		require.NoError(t, err)

		updatedSecret, err := setup.manager.ExportSecret(ctx, keyprocessor.ExportSecretRequest{
			TenantID:   tenant.ID,
			KeyID:      key1.ID,
			KeyVersion: int(updateReq.GetVersion()),
		})
		require.NoError(t, err)
		updatedBytes := make([]byte, len(updatedSecret.Data.SecureBytes()))
		copy(updatedBytes, updatedSecret.Data.SecureBytes())
		updatedSecret.Data.Destroy()

		assert.Equal(t, originalBytes, updatedBytes)
	})

	t.Run("should not delete vault secret when updating existing key version with non-destroyed state", func(t *testing.T) {
		// given
		hierarchy := testHierarchy()
		var rootMgr *keyprocessor.RootManager
		setup := setupWithManagerFactory(t, func(ctx context.Context, db *sql.DB, ks store.Key, kvs store.KeyVersion) (*keyprocessor.Manager, error) {
			rootMgr = newTestRootManager(t, db)
			return keyprocessor.NewManager(ctx, keyprocessor.ManagerConfig{
				KeyStore:        ks,
				KeyVersionStore: kvs,
				Bindings: map[model.KeyKind]spec.KeyBinding{
					"K1": {CryptorSpec: newTestCryptorSpec(), VaultSpec: newTestVaultSpec()},
				},
				Hierarchy:   hierarchy,
				RootManager: rootMgr,
			})
		})

		tenant := createTenant(t, setup.tenantStore)
		key0 := createActiveRootProvider(t, setup.keyStore, rootMgr, tenant.ID)
		key1 := createKeyWithKind(t, setup.keyStore, tenant.ID, "K1", &key0.ID, model.KeyLifeCycleActive)

		createReq := validUpsertKeyVersionRequest(tenant.ID, key1.ID)
		createReq.ParentId = key0.ID
		createReq.ParentVersion = 1

		_, err := setup.cli.UpsertKeyVersion(ctx, createReq)
		require.NoError(t, err)

		originalSecret, err := setup.manager.ExportSecret(ctx, keyprocessor.ExportSecretRequest{
			TenantID:   tenant.ID,
			KeyID:      key1.ID,
			KeyVersion: int(createReq.GetVersion()),
		})
		require.NoError(t, err)
		originalBytes := make([]byte, len(originalSecret.Data.SecureBytes()))
		copy(originalBytes, originalSecret.Data.SecureBytes())
		originalSecret.Data.Destroy()

		// when — update key version while keeping active state
		updateReq := validUpsertKeyVersionRequest(tenant.ID, key1.ID)
		updateReq.ParentId = key0.ID
		updateReq.ParentVersion = 1

		_, err = setup.cli.UpsertKeyVersion(ctx, updateReq)
		require.NoError(t, err)

		// then — vault secret is still intact
		secret, err := setup.manager.ExportSecret(ctx, keyprocessor.ExportSecretRequest{
			TenantID:   tenant.ID,
			KeyID:      key1.ID,
			KeyVersion: int(updateReq.GetVersion()),
		})
		require.NoError(t, err)
		updatedBytes := make([]byte, len(secret.Data.SecureBytes()))
		copy(updatedBytes, secret.Data.SecureBytes())
		secret.Data.Destroy()

		assert.Equal(t, originalBytes, updatedBytes)
	})

	t.Run("should create key version without generating secret when lifecycle state is destroyed", func(t *testing.T) {
		// given
		tenant := createTenant(t, setup.tenantStore)
		key := createKey(t, setup.keyStore, tenant.ID, model.KeyLifeCycleDestroyed)
		req := validUpsertKeyVersionRequest(tenant.ID, key.ID)
		req.LifecycleState = string(model.KeyLifeCycleDestroyed)

		// when
		resp, err := setup.cli.UpsertKeyVersion(ctx, req)

		// then
		require.NoError(t, err)
		assert.NotNil(t, resp)

		result, err := setup.kvStore.GetKeyVersion(ctx, store.GetKeyVersionQuery{
			TenantID: tenant.ID,
			KeyID:    key.ID,
			Version:  int(req.GetVersion()),
			Revision: int(req.GetRevision()),
		})
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, result.KeyVersion.LifeCycleState)
		assert.Equal(t, model.KeyVersionProcessingState(req.GetProcessingState()), result.KeyVersion.ProcessingState)
	})

	t.Run("should delete vault secret when updating existing key version to destroyed state", func(t *testing.T) {
		// given
		hierarchy := testHierarchy()
		var rootMgr *keyprocessor.RootManager
		setup := setupWithManagerFactory(t, func(ctx context.Context, db *sql.DB, ks store.Key, kvs store.KeyVersion) (*keyprocessor.Manager, error) {
			rootMgr = newTestRootManager(t, db)
			return keyprocessor.NewManager(ctx, keyprocessor.ManagerConfig{
				KeyStore:        ks,
				KeyVersionStore: kvs,
				Bindings: map[model.KeyKind]spec.KeyBinding{
					"K1": {CryptorSpec: newTestCryptorSpec(), VaultSpec: newTestVaultSpec()},
				},
				Hierarchy:   hierarchy,
				RootManager: rootMgr,
			})
		})

		tenant := createTenant(t, setup.tenantStore)
		key0 := createActiveRootProvider(t, setup.keyStore, rootMgr, tenant.ID)
		key1 := createKeyWithKind(t, setup.keyStore, tenant.ID, "K1", &key0.ID, model.KeyLifeCycleActive)

		createReq := validUpsertKeyVersionRequest(tenant.ID, key1.ID)
		createReq.ParentId = key0.ID
		createReq.ParentVersion = 1

		_, err := setup.cli.UpsertKeyVersion(ctx, createReq)
		require.NoError(t, err)

		secret, err := setup.manager.ExportSecret(ctx, keyprocessor.ExportSecretRequest{
			TenantID:   tenant.ID,
			KeyID:      key1.ID,
			KeyVersion: int(createReq.GetVersion()),
		})
		require.NoError(t, err)
		assert.NotEmpty(t, secret.Data.SecureBytes())
		secret.Data.Destroy()

		// transition key to destroyed
		require.NoError(t, setup.keyStore.UpdateKeyLifeCycleState(ctx, store.UpdateKeyLifeCycleStateQuery{
			ID:       key1.ID,
			TenantID: tenant.ID,
			NewState: model.KeyLifeCycleDestroyed,
		}))

		// when — upsert key version with destroyed lifecycle state
		destroyReq := validUpsertKeyVersionRequest(tenant.ID, key1.ID)
		destroyReq.ParentId = key0.ID
		destroyReq.ParentVersion = 1
		destroyReq.LifecycleState = string(model.KeyLifeCycleDestroyed)

		resp, err := setup.cli.UpsertKeyVersion(ctx, destroyReq)

		// then
		require.NoError(t, err)
		assert.NotNil(t, resp)

		result, err := setup.kvStore.GetKeyVersion(ctx, store.GetKeyVersionQuery{
			TenantID: tenant.ID,
			KeyID:    key1.ID,
			Version:  int(destroyReq.GetVersion()),
			Revision: int(destroyReq.GetRevision()),
		})
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, result.KeyVersion.LifeCycleState)

		// revert key and key version to active/usable so ExportSecret can attempt resolution
		require.NoError(t, setup.keyStore.UpdateKeyLifeCycleState(ctx, store.UpdateKeyLifeCycleStateQuery{
			ID:       key1.ID,
			TenantID: tenant.ID,
			NewState: model.KeyLifeCycleActive,
		}))
		err = setup.kvStore.UpdateKeyVersionStates(ctx, store.UpdateKeyVersionStatesQuery{
			TenantID:            tenant.ID,
			KeyID:               key1.ID,
			Version:             int(destroyReq.GetVersion()),
			Revision:            int(destroyReq.GetRevision()),
			FromProcessingState: []model.KeyVersionProcessingState{model.KeyVersionUsable},
			ToProcessingState:   model.KeyVersionUsable,
			FromLifeCycleState:  []model.KeyLifeCycleState{model.KeyLifeCycleDestroyed},
			ToLifeCycleState:    model.KeyLifeCycleActive,
		})
		require.NoError(t, err)

		// ExportSecret should fail because the vault secret was deleted
		_, err = setup.manager.ExportSecret(ctx, keyprocessor.ExportSecretRequest{
			TenantID:   tenant.ID,
			KeyID:      key1.ID,
			KeyVersion: int(destroyReq.GetVersion()),
		})
		require.Error(t, err)
		assert.ErrorIs(t, err, vault.ErrSecretNotFound)
	})

	t.Run("should return error when deleteVaultSecret fails for destroyed key version", func(t *testing.T) {
		// given — manager without any registered processor so DeleteVaultSecret fails
		mgr, err := keyprocessor.NewManager(ctx, keyprocessor.ManagerConfig{
			KeyStore:        storesql.NewKeyStore(nil),
			KeyVersionStore: storesql.NewKeyVersionStore(nil),
		})
		require.NoError(t, err)

		setup := setupServerAndClientWithManager(t, mgr)
		tenant := createTenant(t, setup.tenantStore)
		key := createKey(t, setup.keyStore, tenant.ID, model.KeyLifeCycleDestroyed)
		createKeyVersion(t, setup.kvStore, tenant.ID, key.ID)
		req := validUpsertKeyVersionRequest(tenant.ID, key.ID)
		req.LifecycleState = string(model.KeyLifeCycleDestroyed)

		// when
		_, err = setup.cli.UpsertKeyVersion(ctx, req)

		// then
		require.Error(t, err)
		assert.Equal(t, codes.Internal, status.Code(err), err.Error())
		assertErrorDetails(t, proto.Code_ERROR_CODE_RETRY, err)
		assert.Contains(t, status.Convert(err).Message(), keyprocessor.ErrProcessorNotFound.Error())
	})

	t.Run("should be idempotent when creating key version with destroyed state", func(t *testing.T) {
		// given
		hierarchy := testHierarchy()
		var rootMgr *keyprocessor.RootManager
		setup := setupWithManagerFactory(t, func(ctx context.Context, db *sql.DB, ks store.Key, kvs store.KeyVersion) (*keyprocessor.Manager, error) {
			rootMgr = newTestRootManager(t, db)
			return keyprocessor.NewManager(ctx, keyprocessor.ManagerConfig{
				KeyStore:        ks,
				KeyVersionStore: kvs,
				Bindings: map[model.KeyKind]spec.KeyBinding{
					"K1": {CryptorSpec: newTestCryptorSpec(), VaultSpec: newTestVaultSpec()},
				},
				Hierarchy:   hierarchy,
				RootManager: rootMgr,
			})
		})

		tenant := createTenant(t, setup.tenantStore)
		_ = createActiveRootProvider(t, setup.keyStore, rootMgr, tenant.ID)
		key := createKeyWithKind(t, setup.keyStore, tenant.ID, "K1", nil, model.KeyLifeCycleDestroyed)
		req := validUpsertKeyVersionRequest(tenant.ID, key.ID)
		req.LifecycleState = string(model.KeyLifeCycleDestroyed)

		// when — first call creates the key version (no secret generated)
		_, err := setup.cli.UpsertKeyVersion(ctx, req)
		require.NoError(t, err)

		// second call takes the update path; the guard short-circuits because okv is
		// already destroyed, so Manager.DeleteVaultSecret is never called
		_, err = setup.cli.UpsertKeyVersion(ctx, req)

		// then — both calls succeed, key version remains in destroyed state
		require.NoError(t, err)

		result, err := setup.kvStore.GetKeyVersion(ctx, store.GetKeyVersionQuery{
			TenantID: tenant.ID,
			KeyID:    key.ID,
			Version:  int(req.GetVersion()),
			Revision: int(req.GetRevision()),
		})
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, result.KeyVersion.LifeCycleState)
		assert.Equal(t, model.KeyVersionProcessingState(req.GetProcessingState()), result.KeyVersion.ProcessingState)
	})

	t.Run("should be idempotent when upserting destroyed state after secret deletion", func(t *testing.T) {
		// given
		hierarchy := testHierarchy()
		var rootMgr *keyprocessor.RootManager
		setup := setupWithManagerFactory(t, func(ctx context.Context, db *sql.DB, ks store.Key, kvs store.KeyVersion) (*keyprocessor.Manager, error) {
			rootMgr = newTestRootManager(t, db)
			return keyprocessor.NewManager(ctx, keyprocessor.ManagerConfig{
				KeyStore:        ks,
				KeyVersionStore: kvs,
				Bindings: map[model.KeyKind]spec.KeyBinding{
					"K1": {CryptorSpec: newTestCryptorSpec(), VaultSpec: newTestVaultSpec()},
				},
				Hierarchy:   hierarchy,
				RootManager: rootMgr,
			})
		})

		tenant := createTenant(t, setup.tenantStore)
		key0 := createActiveRootProvider(t, setup.keyStore, rootMgr, tenant.ID)
		key1 := createKeyWithKind(t, setup.keyStore, tenant.ID, "K1", &key0.ID, model.KeyLifeCycleActive)

		createReq := validUpsertKeyVersionRequest(tenant.ID, key1.ID)
		createReq.ParentId = key0.ID
		createReq.ParentVersion = 1

		_, err := setup.cli.UpsertKeyVersion(ctx, createReq)
		require.NoError(t, err)

		// transition key to destroyed
		require.NoError(t, setup.keyStore.UpdateKeyLifeCycleState(ctx, store.UpdateKeyLifeCycleStateQuery{
			ID:       key1.ID,
			TenantID: tenant.ID,
			NewState: model.KeyLifeCycleDestroyed,
		}))

		destroyReq := validUpsertKeyVersionRequest(tenant.ID, key1.ID)
		destroyReq.ParentId = key0.ID
		destroyReq.ParentVersion = 1
		destroyReq.LifecycleState = string(model.KeyLifeCycleDestroyed)

		// when — first destroy deletes the vault secret
		_, err = setup.cli.UpsertKeyVersion(ctx, destroyReq)
		require.NoError(t, err)

		// second destroy is a no-op on the already-deleted secret
		_, err = setup.cli.UpsertKeyVersion(ctx, destroyReq)

		// then — both calls succeed, key version remains in destroyed state
		require.NoError(t, err)

		result, err := setup.kvStore.GetKeyVersion(ctx, store.GetKeyVersionQuery{
			TenantID: tenant.ID,
			KeyID:    key1.ID,
			Version:  int(destroyReq.GetVersion()),
			Revision: int(destroyReq.GetRevision()),
		})
		require.NoError(t, err)
		assert.Equal(t, model.KeyLifeCycleDestroyed, result.KeyVersion.LifeCycleState)
		assert.Equal(t, model.KeyVersionProcessingState(destroyReq.GetProcessingState()), result.KeyVersion.ProcessingState)
	})
}

func TestResealKeyVersion(t *testing.T) {
	for _, lifecycle := range []model.KeyLifeCycleState{
		model.KeyLifeCycleActive, model.KeyLifeCycleSuspended,
		model.KeyLifeCycleDeactivated, model.KeyLifeCycleCompromised,
	} {
		t.Run("should reseal "+string(lifecycle)+" key without changing its material", func(t *testing.T) {
			// given
			env := newResealEnv(t, lifecycle)
			want := env.material(t)
			old, err := env.revision(t, 1)
			require.NoError(t, err)

			// when
			_, err = env.setup.cli.ResealKeyVersion(t.Context(), env.request())

			// then
			require.NoError(t, err)
			next, err := env.revision(t, 2)
			require.NoError(t, err)
			assert.Equal(t, model.KeyVersionUsable, next.ProcessingState)
			assert.Equal(t, lifecycle, next.LifeCycleState)
			assert.Equal(t, &env.parent.ID, next.ParentKeyID)
			assert.Equal(t, new(2), next.ParentKeyVersion)
			assert.Equal(t, old.Labels, next.Labels)
			assert.Equal(t, want, env.material(t))

			old, err = env.revision(t, 1)
			require.NoError(t, err)
			assert.Equal(t, model.KeyVersionUsable, old.ProcessingState)
			assert.Equal(t, new(1), old.ParentKeyVersion)
		})
	}

	t.Run("should be idempotent when called twice", func(t *testing.T) {
		// given
		env := newResealEnv(t, model.KeyLifeCycleActive)
		want := env.material(t)
		_, err := env.setup.cli.ResealKeyVersion(t.Context(), env.request())
		require.NoError(t, err)

		// when
		_, err = env.setup.cli.ResealKeyVersion(t.Context(), env.request())

		// then
		require.NoError(t, err)
		next, err := env.revision(t, 2)
		require.NoError(t, err)
		assert.Equal(t, model.KeyVersionUsable, next.ProcessingState)
		assert.Equal(t, want, env.material(t))
		_, err = env.revision(t, 3)
		require.ErrorIs(t, err, store.ErrKeyVersionNotFound)
	})

	t.Run("should abort when the target revision is in an unexpected state", func(t *testing.T) {
		// given
		env := newResealEnv(t, model.KeyLifeCycleActive)
		env.seedRevision(t, 2, model.KeyVersionResealing)

		// when
		_, err := env.setup.cli.ResealKeyVersion(t.Context(), env.request())

		// then
		assertAborted(t, err, codes.FailedPrecondition)
		next, err := env.revision(t, 2)
		require.NoError(t, err)
		assert.Equal(t, model.KeyVersionResealing, next.ProcessingState)
	})

	t.Run("should abort when the source revision is missing", func(t *testing.T) {
		// given
		env := newResealEnv(t, model.KeyLifeCycleActive)
		req := env.request()
		req.FromRevision, req.ToRevision = 2, 3

		// when
		_, err := env.setup.cli.ResealKeyVersion(t.Context(), req)

		// then
		assertAborted(t, err, codes.FailedPrecondition)
		_, err = env.revision(t, 3)
		require.ErrorIs(t, err, store.ErrKeyVersionNotFound)
	})

	t.Run("should abort when the lifecycle does not match the key", func(t *testing.T) {
		// given
		env := newResealEnv(t, model.KeyLifeCycleActive)
		req := env.request()
		req.LifecycleState = string(model.KeyLifeCycleSuspended)

		// when
		_, err := env.setup.cli.ResealKeyVersion(t.Context(), req)

		// then
		assertAborted(t, err, codes.FailedPrecondition)
		_, err = env.revision(t, 2)
		require.ErrorIs(t, err, store.ErrKeyVersionNotFound)
	})

	t.Run("should abort when the parent version is not newer", func(t *testing.T) {
		// given
		env := newResealEnv(t, model.KeyLifeCycleActive)
		req := env.request()
		req.ParentVersion = 1

		// when
		_, err := env.setup.cli.ResealKeyVersion(t.Context(), req)

		// then
		assertAborted(t, err, codes.FailedPrecondition)
		_, err = env.revision(t, 2)
		require.ErrorIs(t, err, store.ErrKeyVersionNotFound)
	})

	t.Run("should retry when the parent version cannot seal", func(t *testing.T) {
		// given
		env := newResealEnv(t, model.KeyLifeCycleActive)
		req := env.request()
		req.ParentVersion = 3

		// when
		_, err := env.setup.cli.ResealKeyVersion(t.Context(), req)

		// then
		require.Error(t, err)
		assert.Equal(t, codes.Internal, status.Code(err))
		assertErrorDetails(t, proto.Code_ERROR_CODE_RETRY, err)
		_, err = env.revision(t, 2)
		require.ErrorIs(t, err, store.ErrKeyVersionNotFound)
	})

	t.Run("should abort when the key is missing", func(t *testing.T) {
		// given
		env := newResealEnv(t, model.KeyLifeCycleActive)
		req := env.request()
		req.KeyId = uuid.New().String()

		// when
		_, err := env.setup.cli.ResealKeyVersion(t.Context(), req)

		// then
		assertAborted(t, err, codes.FailedPrecondition)
	})

	t.Run("should abort when the tenant is missing", func(t *testing.T) {
		// given
		env := newResealEnv(t, model.KeyLifeCycleActive)
		req := env.request()
		req.TenantId = uuid.New().String()

		// when
		_, err := env.setup.cli.ResealKeyVersion(t.Context(), req)

		// then
		assertAborted(t, err, codes.FailedPrecondition)
	})

	t.Run("should return InvalidArgument for an invalid request", func(t *testing.T) {
		env := newResealEnv(t, model.KeyLifeCycleActive)
		for _, tc := range []struct {
			name   string
			mutate func(*keyversions.ResealKeyVersionRequest)
		}{
			{"empty request", func(r *keyversions.ResealKeyVersionRequest) { *r = keyversions.ResealKeyVersionRequest{} }},
			{"revision gap", func(r *keyversions.ResealKeyVersionRequest) { r.ToRevision = 3 }},
			{"missing parent", func(r *keyversions.ResealKeyVersionRequest) { r.ParentId = "" }},
			{"zero parent version", func(r *keyversions.ResealKeyVersionRequest) { r.ParentVersion = 0 }},
			{"destroyed lifecycle", func(r *keyversions.ResealKeyVersionRequest) { r.LifecycleState = string(model.KeyLifeCycleDestroyed) }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				// given
				req := env.request()
				tc.mutate(req)

				// when
				_, err := env.setup.cli.ResealKeyVersion(t.Context(), req)

				// then
				assertAborted(t, err, codes.InvalidArgument)
			})
		}
	})
}
