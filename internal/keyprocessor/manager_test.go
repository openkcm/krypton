package keyprocessor_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
	"uuid"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/openkcm/krypton/internal/config"
	"github.com/openkcm/krypton/internal/cryptor"
	"github.com/openkcm/krypton/internal/cryptor/aes256gcm"
	"github.com/openkcm/krypton/internal/cryptor/cryptorprovider"
	"github.com/openkcm/krypton/internal/grpcconn"
	"github.com/openkcm/krypton/internal/keyprocessor"
	"github.com/openkcm/krypton/internal/sealer"
	"github.com/openkcm/krypton/internal/sealer/sealerprovider"
	"github.com/openkcm/krypton/internal/sealer/staticsecret"
	"github.com/openkcm/krypton/internal/secret/envvar"
	"github.com/openkcm/krypton/internal/secret/secretprovider"
	"github.com/openkcm/krypton/internal/securemem"
	"github.com/openkcm/krypton/internal/spec"
	"github.com/openkcm/krypton/internal/vault"
	"github.com/openkcm/krypton/internal/vault/sqlitevault"
	"github.com/openkcm/krypton/internal/vault/vaultprovider"
	"github.com/openkcm/krypton/pkg/model"
	"github.com/openkcm/krypton/pkg/store"
	storesql "github.com/openkcm/krypton/pkg/store/sql"
)

func TestManagerSeal(t *testing.T) {
	t.Run("should return error if key version is empty", func(t *testing.T) {
		// given
		c := keyprocessor.NewTestManager(nil, nil, nil)

		// when
		resp, err := c.Seal(t.Context(), sealer.SealRequest{
			TenantID:  uuid.New().String(),
			KeyID:     uuid.New().String(),
			Plaintext: newTestData(t, []byte("data")),
		})

		// then
		assert.ErrorIs(t, err, keyprocessor.ErrKeyVersionRequired)
		assert.Equal(t, sealer.SealResponse{}, resp)
	})

	t.Run("should return error if key version resolution fails", func(t *testing.T) {
		// given
		kvStoreErr := errors.New("database unavailable")
		tenantID := uuid.New().String()
		keyID := uuid.New().String()

		kvs := &keyVersionStoreWrapper{}
		kvs.listKeyVersionsFn = func(_ context.Context, q store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
			assert.Equal(t, keyID, q.KeyID)
			assert.Equal(t, tenantID, q.TenantID)
			return store.ListKeyVersionsResult{}, kvStoreErr
		}
		c := keyprocessor.NewTestManager(nil, kvs, nil)

		// when
		resp, err := c.Seal(t.Context(), sealer.SealRequest{
			TenantID:   tenantID,
			KeyID:      keyID,
			KeyVersion: 1,
			Plaintext:  newTestData(t, []byte("data")),
		})

		// then
		assert.ErrorIs(t, err, kvStoreErr)
		assert.Equal(t, sealer.SealResponse{}, resp)
	})

	t.Run("should return error if no usable key version found", func(t *testing.T) {
		// given
		tenantID := uuid.New().String()
		keyID := uuid.New().String()

		kvs := &keyVersionStoreWrapper{}
		kvs.listKeyVersionsFn = func(_ context.Context, _ store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
			return store.ListKeyVersionsResult{KeyVersions: []model.KeyVersion{}}, nil
		}
		c := keyprocessor.NewTestManager(nil, kvs, nil)

		// when
		resp, err := c.Seal(t.Context(), sealer.SealRequest{
			TenantID:   tenantID,
			KeyID:      keyID,
			KeyVersion: 1,
			Plaintext:  newTestData(t, []byte("data")),
		})

		// then
		assert.ErrorIs(t, err, keyprocessor.ErrNoUsableKeyVersion)
		assert.Equal(t, sealer.SealResponse{}, resp)
	})

	t.Run("should return error if store lookup fails", func(t *testing.T) {
		// given
		storeErr := errors.New("database unavailable")
		tenantID := uuid.New().String()
		keyID := uuid.New().String()

		kvs := &keyVersionStoreWrapper{}
		kvs.listKeyVersionsFn = func(_ context.Context, _ store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
			return store.ListKeyVersionsResult{
				KeyVersions: []model.KeyVersion{{TenantID: tenantID, KeyID: keyID, Version: 1, ProcessingState: model.KeyVersionUsable}},
			}, nil
		}
		ks := &keyStoreWrapper{}
		ks.getKeyFn = func(ctx context.Context, q store.GetKeyQuery) (store.GetKeyResult, error) {
			assert.Equal(t, keyID, q.KeyID)
			assert.Equal(t, tenantID, q.TenantID)
			return store.GetKeyResult{}, storeErr
		}
		c := keyprocessor.NewTestManager(ks, kvs, nil)

		// when
		resp, err := c.Seal(t.Context(), sealer.SealRequest{
			TenantID:   tenantID,
			KeyID:      keyID,
			KeyVersion: 1,
			Plaintext:  newTestData(t, []byte("data")),
		})

		// then
		assert.ErrorIs(t, err, storeErr)
		assert.Equal(t, sealer.SealResponse{}, resp)
	})

	t.Run("should return error if key is not active", func(t *testing.T) {
		// given
		key := model.Key{
			ID:             uuid.New().String(),
			TenantID:       uuid.New().String(),
			Kind:           "K1",
			LifeCycleState: model.KeyLifeCycleDeactivated,
		}

		kvs := &keyVersionStoreWrapper{}
		kvs.listKeyVersionsFn = func(_ context.Context, _ store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
			return store.ListKeyVersionsResult{
				KeyVersions: []model.KeyVersion{{TenantID: key.TenantID, KeyID: key.ID, Version: 1, ProcessingState: model.KeyVersionUsable}},
			}, nil
		}
		ks := &keyStoreWrapper{}
		ks.getKeyFn = func(ctx context.Context, q store.GetKeyQuery) (store.GetKeyResult, error) {
			return store.GetKeyResult{Key: key}, nil
		}
		c := keyprocessor.NewTestManager(ks, kvs, nil)

		// when
		resp, err := c.Seal(t.Context(), sealer.SealRequest{
			TenantID:   key.TenantID,
			KeyID:      key.ID,
			KeyVersion: 1,
			Plaintext:  newTestData(t, []byte("data")),
		})

		// then
		assert.ErrorIs(t, err, keyprocessor.ErrKeyNotActivated)
		assert.Equal(t, sealer.SealResponse{}, resp)
	})

	t.Run("should return error if processor not found for key kind", func(t *testing.T) {
		// given
		key := model.Key{
			ID:             uuid.New().String(),
			TenantID:       uuid.New().String(),
			Kind:           "UNKNOWN_KIND",
			LifeCycleState: model.KeyLifeCycleActive,
		}

		kvs := &keyVersionStoreWrapper{}
		kvs.listKeyVersionsFn = func(_ context.Context, _ store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
			return store.ListKeyVersionsResult{
				KeyVersions: []model.KeyVersion{{TenantID: key.TenantID, KeyID: key.ID, Version: 1, ProcessingState: model.KeyVersionUsable}},
			}, nil
		}
		ks := &keyStoreWrapper{}
		ks.getKeyFn = func(ctx context.Context, q store.GetKeyQuery) (store.GetKeyResult, error) {
			return store.GetKeyResult{Key: key}, nil
		}
		c := keyprocessor.NewTestManager(ks, kvs, map[model.KeyKind]keyprocessor.Processor{})

		// when
		resp, err := c.Seal(t.Context(), sealer.SealRequest{
			TenantID:   key.TenantID,
			KeyID:      key.ID,
			KeyVersion: 1,
			Plaintext:  newTestData(t, []byte("data")),
		})

		// then
		assert.ErrorIs(t, err, keyprocessor.ErrProcessorNotFound)
		assert.Equal(t, sealer.SealResponse{}, resp)
	})

	t.Run("should succeed", func(t *testing.T) {
		// given
		db := createDatabase(t)
		tenantID := createTenant(t, db)
		keyStore := storesql.NewKeyStore(db)
		kvStore := storesql.NewKeyVersionStore(db)

		rootMgr := newTestRootManager(t, db)
		rootKey, _ := createRootProvider(t, db, rootMgr, tenantID)
		activateKey(t, db, rootKey)

		key := model.NewKey(tenantID, "enc-key-"+uuid.New().String(), "K1", &rootKey.ID, "test", nil)
		require.NoError(t, keyStore.CreateKey(t.Context(), key))
		activateKey(t, db, key)

		rootVersion := 1
		kv := model.NewKeyVersion(tenantID, key.ID, 1, &rootKey.ID, &rootVersion)
		_, err := kvStore.CreateKeyVersion(t.Context(), store.CreateKeyVersionQuery{KeyVersion: kv})
		require.NoError(t, err)

		proc := keyprocessor.NewProcessor(newTestSecretGen(), newTestCryptor(), nil, rootMgr, newTestVault(t))
		_, err = proc.CreateSecret(t.Context(), keyprocessor.CreateSecretRequest{KeyVersion: kv})
		assert.NoError(t, err)

		c := keyprocessor.NewTestManager(keyStore, kvStore, map[model.KeyKind]keyprocessor.Processor{key.Kind: *proc})

		// when
		resp, err := c.Seal(t.Context(), sealer.SealRequest{
			TenantID:   tenantID,
			KeyID:      key.ID,
			KeyVersion: 1,
			Plaintext:  newTestData(t, []byte("secret payload")),
			AAD:        []byte("aad"),
		})

		// then
		assert.NoError(t, err)
		assert.NotNil(t, resp.Ciphertext)
		assert.NotEmpty(t, resp.Ciphertext.SecureBytes())
	})
}

func TestManagerUnseal(t *testing.T) {
	t.Run("should return error if key version is empty", func(t *testing.T) {
		// given
		c := keyprocessor.NewTestManager(nil, nil, nil)

		// when
		resp, err := c.Unseal(t.Context(), sealer.UnsealRequest{
			TenantID:   uuid.New().String(),
			KeyID:      uuid.New().String(),
			Ciphertext: newTestData(t, []byte("data")),
		})

		// then
		assert.ErrorIs(t, err, keyprocessor.ErrKeyVersionRequired)
		assert.Equal(t, sealer.UnsealResponse{}, resp)
	})

	t.Run("should return error if key version resolution fails", func(t *testing.T) {
		// given
		kvStoreErr := errors.New("database unavailable")
		tenantID := uuid.New().String()
		keyID := uuid.New().String()

		kvs := &keyVersionStoreWrapper{}
		kvs.listKeyVersionsFn = func(_ context.Context, q store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
			assert.Equal(t, keyID, q.KeyID)
			assert.Equal(t, tenantID, q.TenantID)
			return store.ListKeyVersionsResult{}, kvStoreErr
		}
		c := keyprocessor.NewTestManager(nil, kvs, nil)

		// when
		resp, err := c.Unseal(t.Context(), sealer.UnsealRequest{
			TenantID:   tenantID,
			KeyID:      keyID,
			KeyVersion: 1,
			Ciphertext: newTestData(t, []byte("data")),
		})

		// then
		assert.ErrorIs(t, err, kvStoreErr)
		assert.Equal(t, sealer.UnsealResponse{}, resp)
	})

	t.Run("should return error if store lookup fails", func(t *testing.T) {
		// given
		storeErr := errors.New("database unavailable")
		tenantID := uuid.New().String()
		keyID := uuid.New().String()

		kvs := &keyVersionStoreWrapper{}
		kvs.listKeyVersionsFn = func(_ context.Context, _ store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
			return store.ListKeyVersionsResult{
				KeyVersions: []model.KeyVersion{{TenantID: tenantID, KeyID: keyID, Version: 1, ProcessingState: model.KeyVersionUsable}},
			}, nil
		}
		ks := &keyStoreWrapper{}
		ks.getKeyFn = func(ctx context.Context, q store.GetKeyQuery) (store.GetKeyResult, error) {
			return store.GetKeyResult{}, storeErr
		}
		c := keyprocessor.NewTestManager(ks, kvs, nil)

		// when
		resp, err := c.Unseal(t.Context(), sealer.UnsealRequest{
			TenantID:   tenantID,
			KeyID:      keyID,
			KeyVersion: 1,
			Ciphertext: newTestData(t, []byte("data")),
		})

		// then
		assert.ErrorIs(t, err, storeErr)
		assert.Equal(t, sealer.UnsealResponse{}, resp)
	})

	t.Run("should return error if processor not found for key kind", func(t *testing.T) {
		// given
		key := model.Key{
			ID:             uuid.New().String(),
			TenantID:       uuid.New().String(),
			Kind:           "UNKNOWN_KIND",
			LifeCycleState: model.KeyLifeCycleActive,
		}

		kvs := &keyVersionStoreWrapper{}
		kvs.listKeyVersionsFn = func(_ context.Context, _ store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
			return store.ListKeyVersionsResult{
				KeyVersions: []model.KeyVersion{{TenantID: key.TenantID, KeyID: key.ID, Version: 1, ProcessingState: model.KeyVersionUsable}},
			}, nil
		}
		ks := &keyStoreWrapper{}
		ks.getKeyFn = func(ctx context.Context, q store.GetKeyQuery) (store.GetKeyResult, error) {
			return store.GetKeyResult{Key: key}, nil
		}
		c := keyprocessor.NewTestManager(ks, kvs, map[model.KeyKind]keyprocessor.Processor{})

		// when
		resp, err := c.Unseal(t.Context(), sealer.UnsealRequest{
			TenantID:   key.TenantID,
			KeyID:      key.ID,
			KeyVersion: 1,
			Ciphertext: newTestData(t, []byte("data")),
		})

		// then
		assert.ErrorIs(t, err, keyprocessor.ErrProcessorNotFound)
		assert.Equal(t, sealer.UnsealResponse{}, resp)
	})

	t.Run("should succeed with round trip", func(t *testing.T) {
		// given
		db := createDatabase(t)
		tenantID := createTenant(t, db)
		keyStore := storesql.NewKeyStore(db)
		kvStore := storesql.NewKeyVersionStore(db)

		rootMgr := newTestRootManager(t, db)
		rootKey, _ := createRootProvider(t, db, rootMgr, tenantID)
		activateKey(t, db, rootKey)

		key := model.NewKey(tenantID, "dec-key-"+uuid.New().String(), "K1", &rootKey.ID, "test", nil)
		require.NoError(t, keyStore.CreateKey(t.Context(), key))
		activateKey(t, db, key)

		rootVersion := 1
		kv := model.NewKeyVersion(tenantID, key.ID, 1, &rootKey.ID, &rootVersion)
		_, err := kvStore.CreateKeyVersion(t.Context(), store.CreateKeyVersionQuery{KeyVersion: kv})
		require.NoError(t, err)

		proc := keyprocessor.NewProcessor(newTestSecretGen(), newTestCryptor(), nil, rootMgr, newTestVault(t))
		_, err = proc.CreateSecret(t.Context(), keyprocessor.CreateSecretRequest{KeyVersion: kv})
		assert.NoError(t, err)

		c := keyprocessor.NewTestManager(keyStore, kvStore, map[model.KeyKind]keyprocessor.Processor{key.Kind: *proc})

		sealResp, err := c.Seal(t.Context(), sealer.SealRequest{
			TenantID:   tenantID,
			KeyID:      key.ID,
			KeyVersion: 1,
			Plaintext:  newTestData(t, []byte("round trip data")),
			AAD:        []byte("aad"),
		})
		assert.NoError(t, err)

		// when
		unsealResp, err := c.Unseal(t.Context(), sealer.UnsealRequest{
			TenantID:   tenantID,
			KeyID:      key.ID,
			KeyVersion: 1,
			Ciphertext: sealResp.Ciphertext,
			AAD:        []byte("aad"),
		})

		// then
		assert.NoError(t, err)
		assert.Equal(t, []byte("round trip data"), []byte(unsealResp.Plaintext.SecureBytes()))
	})
}

func TestManagerHierarchy(t *testing.T) {
	t.Run("should succeed for three-level chain round trip", func(t *testing.T) {
		// given
		db := createDatabase(t)
		tenantID := createTenant(t, db)
		keyStore := storesql.NewKeyStore(db)
		kvStore := storesql.NewKeyVersionStore(db)

		// root level
		rootMgr := newTestRootManager(t, db)
		rootKey, _ := createRootProvider(t, db, rootMgr, tenantID)
		activateKey(t, db, rootKey)

		// mid level
		midKey := model.NewKey(tenantID, "mid-"+uuid.New().String(), "K1", &rootKey.ID, "test", nil)
		require.NoError(t, keyStore.CreateKey(t.Context(), midKey))
		activateKey(t, db, midKey)
		rootVersion := 1
		midKV := model.NewKeyVersion(tenantID, midKey.ID, 1, &rootKey.ID, &rootVersion)
		_, err := kvStore.CreateKeyVersion(t.Context(), store.CreateKeyVersionQuery{KeyVersion: midKV})
		require.NoError(t, err)

		midProc := keyprocessor.NewProcessor(newTestSecretGen(), newTestCryptor(), newTestSealer(t), rootMgr, newTestVault(t))
		_, err = midProc.CreateSecret(t.Context(), keyprocessor.CreateSecretRequest{KeyVersion: midKV})
		assert.NoError(t, err)
		midMgr := keyprocessor.NewTestManager(keyStore, kvStore, map[model.KeyKind]keyprocessor.Processor{"K1": *midProc})

		// leaf level
		leafKey := model.NewKey(tenantID, "leaf-"+uuid.New().String(), "K2", &midKey.ID, "test", nil)
		require.NoError(t, keyStore.CreateKey(t.Context(), leafKey))
		activateKey(t, db, leafKey)
		leafKV := model.NewKeyVersion(tenantID, leafKey.ID, 1, &midKey.ID, &midKV.Version)
		_, err = kvStore.CreateKeyVersion(t.Context(), store.CreateKeyVersionQuery{KeyVersion: leafKV})
		require.NoError(t, err)

		leafProc := keyprocessor.NewProcessor(newTestSecretGen(), newTestCryptor(), nil, midMgr, newTestVault(t))
		_, err = leafProc.CreateSecret(t.Context(), keyprocessor.CreateSecretRequest{KeyVersion: leafKV})
		assert.NoError(t, err)
		leafMgr := keyprocessor.NewTestManager(keyStore, kvStore, map[model.KeyKind]keyprocessor.Processor{"K2": *leafProc})

		// when
		sealResp, err := leafMgr.Seal(t.Context(), sealer.SealRequest{
			TenantID:   tenantID,
			KeyID:      leafKey.ID,
			KeyVersion: 1,
			Plaintext:  newTestData(t, []byte("top secret")),
		})
		assert.NoError(t, err)

		unsealResp, err := leafMgr.Unseal(t.Context(), sealer.UnsealRequest{
			TenantID:   tenantID,
			KeyID:      leafKey.ID,
			KeyVersion: 1,
			Ciphertext: sealResp.Ciphertext,
		})

		// then
		assert.NoError(t, err)
		assert.Equal(t, []byte("top secret"), []byte(unsealResp.Plaintext.SecureBytes()))
	})
}

func TestNewManager(t *testing.T) {
	rootManager := &sealerWrapper{}

	t.Run("should return error when non-root cryptor provider fails", func(t *testing.T) {
		// given
		cfg := keyprocessor.ManagerConfig{
			KeyStore:        &keyStoreWrapper{},
			KeyVersionStore: &keyVersionStoreWrapper{},
			RootManager:     rootManager,
			Hierarchy: spec.KeyHierarchy{
				Name: "test",
				KeySpecs: []spec.KeySpec{
					{Kind: "K0", Role: spec.KeyRoleRoot},
					{Kind: "K1", Role: spec.KeyRoleDek},
				},
			},
			Bindings: map[model.KeyKind]spec.KeyBinding{
				"K0": {SealerSpec: newTestSealerSpec(t)},
				"K1": {CryptorSpec: &cryptorprovider.Spec{Name: "bad", Config: nil}},
			},
		}

		// when
		mgr, err := keyprocessor.NewManager(t.Context(), cfg)

		// then
		assert.Nil(t, mgr)
		assert.ErrorContains(t, err, "building processor for key kind K1")
		assert.ErrorIs(t, err, cryptor.ErrUnknownType)
	})

	t.Run("should return error when non-root vault provider fails", func(t *testing.T) {
		// given
		cfg := keyprocessor.ManagerConfig{
			KeyStore:        &keyStoreWrapper{},
			KeyVersionStore: &keyVersionStoreWrapper{},
			RootManager:     rootManager,
			Hierarchy: spec.KeyHierarchy{
				Name: "test",
				KeySpecs: []spec.KeySpec{
					{Kind: "K0", Role: spec.KeyRoleRoot},
					{Kind: "K1", Role: spec.KeyRoleDek},
				},
			},
			Bindings: map[model.KeyKind]spec.KeyBinding{
				"K0": {SealerSpec: newTestSealerSpec(t)},
				"K1": {
					CryptorSpec: newTestCryptorSpec(),
					VaultSpec:   &vaultprovider.Spec{Name: "bad", Type: "unknown-type"},
				},
			},
		}

		// when
		mgr, err := keyprocessor.NewManager(t.Context(), cfg)

		// then
		assert.Nil(t, mgr)
		assert.ErrorContains(t, err, "building processor for key kind K1")
	})

	t.Run("should return error when non-root transport sealer provider fails", func(t *testing.T) {
		// given
		cfg := keyprocessor.ManagerConfig{
			KeyStore:        &keyStoreWrapper{},
			KeyVersionStore: &keyVersionStoreWrapper{},
			RootManager:     rootManager,
			Hierarchy: spec.KeyHierarchy{
				Name: "test",
				KeySpecs: []spec.KeySpec{
					{Kind: "K0", Role: spec.KeyRoleRoot},
					{Kind: "K1", Role: spec.KeyRoleDek},
				},
			},
			Bindings: map[model.KeyKind]spec.KeyBinding{
				"K0": {SealerSpec: newTestSealerSpec(t)},
				"K1": {
					CryptorSpec: newTestCryptorSpec(),
					VaultSpec:   newTestVaultSpec(),
					SealerSpec:  &sealerprovider.Spec{Name: "bad", Config: nil},
				},
			},
		}

		// when
		mgr, err := keyprocessor.NewManager(t.Context(), cfg)

		// then
		assert.Nil(t, mgr)
		assert.ErrorContains(t, err, "building processor for key kind K1")
		assert.ErrorIs(t, err, sealer.ErrUnknownType)
	})

	t.Run("should return error when key store is nil", func(t *testing.T) {
		// given
		cfg := keyprocessor.ManagerConfig{
			KeyStore:        nil,
			KeyVersionStore: &keyVersionStoreWrapper{},
			RootManager:     rootManager,
			Hierarchy: spec.KeyHierarchy{
				Name: "test",
				KeySpecs: []spec.KeySpec{
					{Kind: "K0", Role: spec.KeyRoleRoot},
					{Kind: "K1", Role: spec.KeyRoleDek},
				},
			},
			Bindings: map[model.KeyKind]spec.KeyBinding{
				"K0": {SealerSpec: newTestSealerSpec(t)},
				"K1": {CryptorSpec: newTestCryptorSpec(), VaultSpec: newTestVaultSpec()},
			},
		}

		// when
		mgr, err := keyprocessor.NewManager(t.Context(), cfg)

		// then
		assert.Nil(t, mgr)
		assert.ErrorIs(t, err, keyprocessor.ErrKeyStoreMissing)
	})

	t.Run("should return error when key version store is nil", func(t *testing.T) {
		// given
		cfg := keyprocessor.ManagerConfig{
			KeyStore:        &keyStoreWrapper{},
			KeyVersionStore: nil,
			RootManager:     rootManager,
			Hierarchy: spec.KeyHierarchy{
				Name: "test",
				KeySpecs: []spec.KeySpec{
					{Kind: "K0", Role: spec.KeyRoleRoot},
					{Kind: "K1", Role: spec.KeyRoleDek},
				},
			},
			Bindings: map[model.KeyKind]spec.KeyBinding{
				"K0": {SealerSpec: newTestSealerSpec(t)},
				"K1": {CryptorSpec: newTestCryptorSpec(), VaultSpec: newTestVaultSpec()},
			},
		}

		// when
		mgr, err := keyprocessor.NewManager(t.Context(), cfg)

		// then
		assert.Nil(t, mgr)
		assert.ErrorIs(t, err, keyprocessor.ErrKeyVersionStoreMissing)
	})

	t.Run("should return error when root manager is nil", func(t *testing.T) {
		// given
		cfg := keyprocessor.ManagerConfig{
			KeyStore:        &keyStoreWrapper{},
			KeyVersionStore: &keyVersionStoreWrapper{},
			RootManager:     nil,
			Hierarchy: spec.KeyHierarchy{
				Name: "test",
				KeySpecs: []spec.KeySpec{
					{Kind: "K0", Role: spec.KeyRoleRoot},
					{Kind: "K1", Role: spec.KeyRoleDek},
				},
			},
			Bindings: map[model.KeyKind]spec.KeyBinding{
				"K0": {SealerSpec: newTestSealerSpec(t)},
				"K1": {CryptorSpec: newTestCryptorSpec(), VaultSpec: newTestVaultSpec()},
			},
		}

		// when
		mgr, err := keyprocessor.NewManager(t.Context(), cfg)

		// then
		assert.Nil(t, mgr)
		assert.ErrorIs(t, err, keyprocessor.ErrRootManagerMissing)
	})

	t.Run("should construct manager for two-level hierarchy", func(t *testing.T) {
		// given
		cfg := keyprocessor.ManagerConfig{
			KeyStore:        &keyStoreWrapper{},
			KeyVersionStore: &keyVersionStoreWrapper{},
			RootManager:     rootManager,
			Hierarchy: spec.KeyHierarchy{
				Name: "test",
				KeySpecs: []spec.KeySpec{
					{Kind: "K0", Role: spec.KeyRoleRoot},
					{Kind: "K1", Role: spec.KeyRoleDek},
				},
			},
			Bindings: map[model.KeyKind]spec.KeyBinding{
				"K0": {SealerSpec: newTestSealerSpec(t)},
				"K1": {
					CryptorSpec: newTestCryptorSpec(),
					VaultSpec:   newTestVaultSpec(),
				},
			},
		}

		// when
		mgr, err := keyprocessor.NewManager(t.Context(), cfg)

		// then
		assert.NoError(t, err)
		assert.NotNil(t, mgr)
	})

	t.Run("should construct manager for three-level hierarchy", func(t *testing.T) {
		// given
		cfg := keyprocessor.ManagerConfig{
			KeyStore:        &keyStoreWrapper{},
			KeyVersionStore: &keyVersionStoreWrapper{},
			RootManager:     rootManager,
			Hierarchy: spec.KeyHierarchy{
				Name: "test",
				KeySpecs: []spec.KeySpec{
					{Kind: "K0", Role: spec.KeyRoleRoot},
					{Kind: "K1", Role: spec.KeyRoleKek},
					{Kind: "K2", Role: spec.KeyRoleDek},
				},
			},
			Bindings: map[model.KeyKind]spec.KeyBinding{
				"K0": {SealerSpec: newTestSealerSpec(t)},
				"K1": {
					CryptorSpec: newTestCryptorSpec(),
					VaultSpec:   newTestVaultSpec(),
				},
				"K2": {
					CryptorSpec: newTestCryptorSpec(),
					VaultSpec:   newTestVaultSpec(),
				},
			},
		}

		// when
		mgr, err := keyprocessor.NewManager(t.Context(), cfg)

		// then
		assert.NoError(t, err)
		assert.NotNil(t, mgr)
	})

	t.Run("should construct manager with transport sealer", func(t *testing.T) {
		// given
		cfg := keyprocessor.ManagerConfig{
			KeyStore:        &keyStoreWrapper{},
			KeyVersionStore: &keyVersionStoreWrapper{},
			RootManager:     rootManager,
			Hierarchy: spec.KeyHierarchy{
				Name: "test",
				KeySpecs: []spec.KeySpec{
					{Kind: "K0", Role: spec.KeyRoleRoot},
					{Kind: "K1", Role: spec.KeyRoleDek},
				},
			},
			Bindings: map[model.KeyKind]spec.KeyBinding{
				"K0": {SealerSpec: newTestSealerSpec(t)},
				"K1": {
					CryptorSpec: newTestCryptorSpec(),
					VaultSpec:   newTestVaultSpec(),
					SealerSpec:  newTestSealerSpec(t),
				},
			},
		}

		// when
		mgr, err := keyprocessor.NewManager(t.Context(), cfg)

		// then
		assert.NoError(t, err)
		assert.NotNil(t, mgr)
	})

	t.Run("should construct manager for two nodes", func(t *testing.T) {
		t.Run("with root bindings", func(t *testing.T) {
			// given
			cfg := keyprocessor.ManagerConfig{
				KeyStore:        &keyStoreWrapper{},
				KeyVersionStore: &keyVersionStoreWrapper{},
				RootManager:     rootManager,
				Hierarchy: spec.KeyHierarchy{
					Name: "test",
					KeySpecs: []spec.KeySpec{
						{Kind: "K0", Role: spec.KeyRoleRoot},
						{Kind: "K1", Role: spec.KeyRoleDek},
						{Kind: "K2", Role: spec.KeyRoleTek},
						{Kind: "K3", Role: spec.KeyRoleDek},
					},
				},
				Bindings: map[model.KeyKind]spec.KeyBinding{
					"K0": {
						SealerSpec: newTestSealerSpec(t),
					},
					"K1": {
						CryptorSpec: newTestCryptorSpec(),
						VaultSpec:   newTestVaultSpec(),
					},
				},
			}

			// when
			mgr, err := keyprocessor.NewManager(t.Context(), cfg)

			// then
			assert.NoError(t, err)
			assert.NotNil(t, mgr)
		})

		t.Run("with agent bindings", func(t *testing.T) {
			// given
			cfg := keyprocessor.ManagerConfig{
				KeyStore:        &keyStoreWrapper{},
				KeyVersionStore: &keyVersionStoreWrapper{},
				RootManager:     rootManager,
				Hierarchy: spec.KeyHierarchy{
					Name: "test",
					KeySpecs: []spec.KeySpec{
						{Kind: "K0", Role: spec.KeyRoleRoot},
						{Kind: "K1", Role: spec.KeyRoleDek},
						{Kind: "K2", Role: spec.KeyRoleTek},
						{Kind: "K3", Role: spec.KeyRoleDek},
					},
				},
				Bindings: map[model.KeyKind]spec.KeyBinding{
					"K2": {
						CryptorSpec: newTestCryptorSpec(),
						VaultSpec:   newTestVaultSpec(),
						SealerSpec:  newTestSealerSpec(t),
					},
					"K3": {
						CryptorSpec: newTestCryptorSpec(),
						VaultSpec:   newTestVaultSpec(),
					},
				},
			}

			// when
			mgr, err := keyprocessor.NewManager(t.Context(), cfg)

			// then
			assert.NoError(t, err)
			assert.NotNil(t, mgr)
		})

		t.Run("with agent bindings and ParentKeyProvider", func(t *testing.T) {
			// given
			parentConfig := config.ConnectionConfig{
				Name: "root-agent",
				Address: config.Address{
					URL:  "localhost",
					Type: config.AddressTypeGRPC,
				},
			}

			registry, err := grpcconn.NewRegistry(
				config.ConnectionConfigs{parentConfig},
				grpc.WithTransportCredentials(insecure.NewCredentials()))
			require.NoError(t, err)
			t.Cleanup(func() { _ = registry.Close() })

			cfg := keyprocessor.ManagerConfig{
				KeyStore:        &keyStoreWrapper{},
				KeyVersionStore: &keyVersionStoreWrapper{},
				RootManager:     rootManager,
				Hierarchy: spec.KeyHierarchy{
					Name: "test",
					KeySpecs: []spec.KeySpec{
						{Kind: "K0", Role: spec.KeyRoleRoot},
						{Kind: "K1", Role: spec.KeyRoleDek},
						{Kind: "K2", Role: spec.KeyRoleTek},
						{Kind: "K3", Role: spec.KeyRoleDek},
					},
				},
				Bindings: map[model.KeyKind]spec.KeyBinding{
					"K2": {
						CryptorSpec: newTestCryptorSpec(),
						VaultSpec:   newTestVaultSpec(),
						SealerSpec:  newTestSealerSpec(t),
						ParentKeyProvider: &spec.ParentKeyProviderRef{
							AgentName: "root-agent",
						},
					},
					"K3": {
						CryptorSpec: newTestCryptorSpec(),
						VaultSpec:   newTestVaultSpec(),
					},
				},
				Registry: registry,
			}

			// when
			mgr, err := keyprocessor.NewManager(t.Context(), cfg)

			// then
			assert.NoError(t, err)
			assert.NotNil(t, mgr)
		})

		t.Run("should return error when ParentKeyProvider is specified but no matching agent", func(t *testing.T) {
			// given
			unknownParent := config.ConnectionConfig{
				Name: "unknown-agent",
				Address: config.Address{
					URL:  "localhost",
					Type: config.AddressTypeGRPC,
				},
			}

			registry, err := grpcconn.NewRegistry(
				config.ConnectionConfigs{unknownParent},
				grpc.WithTransportCredentials(insecure.NewCredentials()))
			require.NoError(t, err)
			t.Cleanup(func() { _ = registry.Close() })

			cfg := keyprocessor.ManagerConfig{
				KeyStore:        &keyStoreWrapper{},
				KeyVersionStore: &keyVersionStoreWrapper{},
				RootManager:     rootManager,
				Hierarchy: spec.KeyHierarchy{
					Name: "test",
					KeySpecs: []spec.KeySpec{
						{Kind: "K0", Role: spec.KeyRoleRoot},
						{Kind: "K1", Role: spec.KeyRoleDek},
						{Kind: "K2", Role: spec.KeyRoleTek},
						{Kind: "K3", Role: spec.KeyRoleDek},
					},
				},
				Bindings: map[model.KeyKind]spec.KeyBinding{
					"K2": {
						CryptorSpec: newTestCryptorSpec(),
						VaultSpec:   newTestVaultSpec(),
						SealerSpec:  newTestSealerSpec(t),
						ParentKeyProvider: &spec.ParentKeyProviderRef{
							AgentName: "root-agent",
						},
					},
					"K3": {
						CryptorSpec: newTestCryptorSpec(),
						VaultSpec:   newTestVaultSpec(),
					},
				},
				Registry: registry,
			}

			// when
			mgr, err := keyprocessor.NewManager(t.Context(), cfg)

			// then
			assert.ErrorIs(t, err, keyprocessor.ErrParentNotRegistered)
			assert.Nil(t, mgr)
		})

		t.Run("should return error when ParentKeyProvider is specified but nil registry", func(t *testing.T) {
			// given
			cfg := keyprocessor.ManagerConfig{
				KeyStore:        &keyStoreWrapper{},
				KeyVersionStore: &keyVersionStoreWrapper{},
				RootManager:     rootManager,
				Hierarchy: spec.KeyHierarchy{
					Name: "test",
					KeySpecs: []spec.KeySpec{
						{Kind: "K0", Role: spec.KeyRoleRoot},
						{Kind: "K1", Role: spec.KeyRoleDek},
						{Kind: "K2", Role: spec.KeyRoleTek},
						{Kind: "K3", Role: spec.KeyRoleDek},
					},
				},
				Bindings: map[model.KeyKind]spec.KeyBinding{
					"K2": {
						CryptorSpec: newTestCryptorSpec(),
						VaultSpec:   newTestVaultSpec(),
						SealerSpec:  newTestSealerSpec(t),
						ParentKeyProvider: &spec.ParentKeyProviderRef{
							AgentName: "root-agent",
						},
					},
					"K3": {
						CryptorSpec: newTestCryptorSpec(),
						VaultSpec:   newTestVaultSpec(),
					},
				},
				Registry: nil,
			}

			// when
			mgr, err := keyprocessor.NewManager(t.Context(), cfg)

			// then
			assert.ErrorIs(t, err, keyprocessor.ErrRegistryRequired)
			assert.Nil(t, mgr)
		})
	})
}

func TestManagerDescribeKey(t *testing.T) {
	t.Run("should return key metadata for an active key", func(t *testing.T) {
		// given
		key := model.Key{
			ID:             uuid.New().String(),
			TenantID:       uuid.New().String(),
			Kind:           "K1",
			LifeCycleState: model.KeyLifeCycleActive,
		}
		kv := model.KeyVersion{TenantID: key.TenantID, KeyID: key.ID, Version: 1, Revision: 2, ProcessingState: model.KeyVersionUsable}

		kvs := &keyVersionStoreWrapper{}
		kvs.listKeyVersionsFn = func(_ context.Context, q store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
			assert.Equal(t, key.TenantID, q.TenantID)
			assert.Equal(t, key.ID, q.KeyID)
			assert.Equal(t, 1, q.Version)
			return store.ListKeyVersionsResult{KeyVersions: []model.KeyVersion{kv}}, nil
		}
		ks := &keyStoreWrapper{}
		ks.getKeyFn = func(ctx context.Context, q store.GetKeyQuery) (store.GetKeyResult, error) {
			assert.Equal(t, key.ID, q.KeyID)
			assert.Equal(t, key.TenantID, q.TenantID)
			return store.GetKeyResult{Key: key}, nil
		}
		c := keyprocessor.NewTestManagerWithAlgorithms(ks, kvs, nil,
			map[model.KeyKind]cryptor.KeyAlgorithm{key.Kind: cryptor.KeyAlgorithmAES256})

		// when
		resp, err := c.DescribeKey(t.Context(), keyprocessor.DescribeKeyRequest{
			TenantID:   key.TenantID,
			KeyID:      key.ID,
			KeyVersion: 1,
		})

		// then
		assert.NoError(t, err)
		assert.Equal(t, key, resp.Key)
		assert.Equal(t, kv, resp.KeyVersion)
		assert.Equal(t, cryptor.KeyAlgorithmAES256, resp.Algorithm)
	})

	t.Run("should resolve the latest usable version when version is zero", func(t *testing.T) {
		// given
		key := model.Key{
			ID:             uuid.New().String(),
			TenantID:       uuid.New().String(),
			Kind:           "K1",
			LifeCycleState: model.KeyLifeCycleActive,
		}

		kvs := &keyVersionStoreWrapper{}
		kvs.listKeyVersionsFn = func(_ context.Context, q store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
			assert.Equal(t, 0, q.Version)
			return store.ListKeyVersionsResult{
				KeyVersions: []model.KeyVersion{{TenantID: key.TenantID, KeyID: key.ID, Version: 3, ProcessingState: model.KeyVersionUsable}},
			}, nil
		}
		ks := &keyStoreWrapper{}
		ks.getKeyFn = func(_ context.Context, _ store.GetKeyQuery) (store.GetKeyResult, error) {
			return store.GetKeyResult{Key: key}, nil
		}
		c := keyprocessor.NewTestManagerWithAlgorithms(ks, kvs, nil,
			map[model.KeyKind]cryptor.KeyAlgorithm{key.Kind: cryptor.KeyAlgorithmAES256})

		// when
		resp, err := c.DescribeKey(t.Context(), keyprocessor.DescribeKeyRequest{
			TenantID: key.TenantID,
			KeyID:    key.ID,
		})

		// then
		assert.NoError(t, err)
		assert.Equal(t, 3, resp.KeyVersion.Version)
	})

	t.Run("should return error if key version resolution fails", func(t *testing.T) {
		// given
		kvStoreErr := errors.New("database unavailable")

		kvs := &keyVersionStoreWrapper{}
		kvs.listKeyVersionsFn = func(_ context.Context, _ store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
			return store.ListKeyVersionsResult{}, kvStoreErr
		}
		c := keyprocessor.NewTestManagerWithAlgorithms(nil, kvs, nil, nil)

		// when
		resp, err := c.DescribeKey(t.Context(), keyprocessor.DescribeKeyRequest{
			TenantID:   uuid.New().String(),
			KeyID:      uuid.New().String(),
			KeyVersion: 1,
		})

		// then
		assert.ErrorIs(t, err, kvStoreErr)
		assert.Equal(t, keyprocessor.DescribeKeyResponse{}, resp)
	})

	t.Run("should return error if no usable key version found", func(t *testing.T) {
		// given
		kvs := &keyVersionStoreWrapper{}
		kvs.listKeyVersionsFn = func(_ context.Context, _ store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
			return store.ListKeyVersionsResult{KeyVersions: []model.KeyVersion{}}, nil
		}
		c := keyprocessor.NewTestManagerWithAlgorithms(nil, kvs, nil, nil)

		// when
		resp, err := c.DescribeKey(t.Context(), keyprocessor.DescribeKeyRequest{
			TenantID:   uuid.New().String(),
			KeyID:      uuid.New().String(),
			KeyVersion: 1,
		})

		// then
		assert.ErrorIs(t, err, keyprocessor.ErrNoUsableKeyVersion)
		assert.Equal(t, keyprocessor.DescribeKeyResponse{}, resp)
	})

	t.Run("should return error if store lookup fails", func(t *testing.T) {
		// given
		storeErr := errors.New("database unavailable")
		tenantID := uuid.New().String()
		keyID := uuid.New().String()

		kvs := &keyVersionStoreWrapper{}
		kvs.listKeyVersionsFn = func(_ context.Context, _ store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
			return store.ListKeyVersionsResult{
				KeyVersions: []model.KeyVersion{{TenantID: tenantID, KeyID: keyID, Version: 1, ProcessingState: model.KeyVersionUsable}},
			}, nil
		}
		ks := &keyStoreWrapper{}
		ks.getKeyFn = func(_ context.Context, _ store.GetKeyQuery) (store.GetKeyResult, error) {
			return store.GetKeyResult{}, storeErr
		}
		c := keyprocessor.NewTestManagerWithAlgorithms(ks, kvs, nil, nil)

		// when
		resp, err := c.DescribeKey(t.Context(), keyprocessor.DescribeKeyRequest{
			TenantID:   tenantID,
			KeyID:      keyID,
			KeyVersion: 1,
		})

		// then
		assert.ErrorIs(t, err, storeErr)
		assert.Equal(t, keyprocessor.DescribeKeyResponse{}, resp)
	})

	t.Run("should return error if key is not active", func(t *testing.T) {
		// given
		key := model.Key{
			ID:             uuid.New().String(),
			TenantID:       uuid.New().String(),
			Kind:           "K1",
			LifeCycleState: model.KeyLifeCycleDeactivated,
		}

		kvs := &keyVersionStoreWrapper{}
		kvs.listKeyVersionsFn = func(_ context.Context, _ store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
			return store.ListKeyVersionsResult{
				KeyVersions: []model.KeyVersion{{TenantID: key.TenantID, KeyID: key.ID, Version: 1, ProcessingState: model.KeyVersionUsable}},
			}, nil
		}
		ks := &keyStoreWrapper{}
		ks.getKeyFn = func(_ context.Context, _ store.GetKeyQuery) (store.GetKeyResult, error) {
			return store.GetKeyResult{Key: key}, nil
		}
		c := keyprocessor.NewTestManagerWithAlgorithms(ks, kvs, nil, nil)

		// when
		resp, err := c.DescribeKey(t.Context(), keyprocessor.DescribeKeyRequest{
			TenantID:   key.TenantID,
			KeyID:      key.ID,
			KeyVersion: 1,
		})

		// then
		assert.ErrorIs(t, err, keyprocessor.ErrKeyNotActivated)
		assert.Equal(t, keyprocessor.DescribeKeyResponse{}, resp)
	})

	t.Run("should return error if no algorithm registered for key kind", func(t *testing.T) {
		// given
		key := model.Key{
			ID:             uuid.New().String(),
			TenantID:       uuid.New().String(),
			Kind:           "UNKNOWN_KIND",
			LifeCycleState: model.KeyLifeCycleActive,
		}

		kvs := &keyVersionStoreWrapper{}
		kvs.listKeyVersionsFn = func(_ context.Context, _ store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
			return store.ListKeyVersionsResult{
				KeyVersions: []model.KeyVersion{{TenantID: key.TenantID, KeyID: key.ID, Version: 1, ProcessingState: model.KeyVersionUsable}},
			}, nil
		}
		ks := &keyStoreWrapper{}
		ks.getKeyFn = func(_ context.Context, _ store.GetKeyQuery) (store.GetKeyResult, error) {
			return store.GetKeyResult{Key: key}, nil
		}
		c := keyprocessor.NewTestManagerWithAlgorithms(ks, kvs, nil, map[model.KeyKind]cryptor.KeyAlgorithm{})

		// when
		resp, err := c.DescribeKey(t.Context(), keyprocessor.DescribeKeyRequest{
			TenantID:   key.TenantID,
			KeyID:      key.ID,
			KeyVersion: 1,
		})

		// then
		assert.ErrorIs(t, err, keyprocessor.ErrProcessorNotFound)
		assert.Equal(t, keyprocessor.DescribeKeyResponse{}, resp)
	})
}

type keyStoreWrapper struct {
	store.Key

	getKeyFn func(context.Context, store.GetKeyQuery) (store.GetKeyResult, error)
}

func (w *keyStoreWrapper) GetKey(ctx context.Context, q store.GetKeyQuery) (store.GetKeyResult, error) {
	if w.getKeyFn != nil {
		return w.getKeyFn(ctx, q)
	}
	return w.Key.GetKey(ctx, store.GetKeyQuery{
		KeyID: q.KeyID, TenantID: q.TenantID,
	})
}

type keyVersionStoreWrapper struct {
	store.KeyVersion

	listKeyVersionsFn func(context.Context, store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error)
}

func (w *keyVersionStoreWrapper) ListKeyVersions(ctx context.Context, q store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
	if w.listKeyVersionsFn != nil {
		return w.listKeyVersionsFn(ctx, q)
	}
	return w.KeyVersion.ListKeyVersions(ctx, q)
}

func newTestSealerSpec(t *testing.T) *sealerprovider.Spec {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)

	envName := "TEST_SEALER_KEY_" + uuid.New().String()[:8]
	t.Setenv(envName, base64.StdEncoding.EncodeToString(key))

	return &sealerprovider.Spec{
		Name: "test-sealer",
		Type: staticsecret.TypeStaticSecret,
		Config: &staticsecret.Config{
			Secret: secretprovider.Spec{
				Type:   envvar.Type,
				Config: &envvar.Config{Name: envName},
			},
		},
	}
}

func newTestCryptorSpec() *cryptorprovider.Spec {
	return &cryptorprovider.Spec{
		Name:   "test-cryptor",
		Type:   aes256gcm.TypeAES256GCM,
		Config: &aes256gcm.Config{},
	}
}

func newTestVaultSpec() *vaultprovider.Spec {
	return &vaultprovider.Spec{
		Name: "test-vault",
		Type: sqlitevault.TypeUnsafeMemory,
	}
}

func TestManagerExportSecret(t *testing.T) {
	t.Run("should return error if key version resolution fails", func(t *testing.T) {
		// given
		kvStoreErr := errors.New("database unavailable")
		tenantID := uuid.New().String()
		keyID := uuid.New().String()

		kvs := &keyVersionStoreWrapper{}
		kvs.listKeyVersionsFn = func(_ context.Context, q store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
			assert.Equal(t, keyID, q.KeyID)
			assert.Equal(t, tenantID, q.TenantID)
			return store.ListKeyVersionsResult{}, kvStoreErr
		}
		c := keyprocessor.NewTestManager(nil, kvs, nil)

		// when
		sec, err := c.ExportSecret(t.Context(), keyprocessor.ExportSecretRequest{
			TenantID:   tenantID,
			KeyID:      keyID,
			KeyVersion: 1,
		})

		// then
		assert.ErrorIs(t, err, kvStoreErr)
		assert.Equal(t, cryptor.Secret{}, sec)
	})

	t.Run("should return error if no usable key version found", func(t *testing.T) {
		tests := []struct {
			name       string
			keyVersion int
		}{
			{name: "explicit version", keyVersion: 1},
			{name: "empty version", keyVersion: 0},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				// given
				kvs := &keyVersionStoreWrapper{}
				kvs.listKeyVersionsFn = func(_ context.Context, _ store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
					return store.ListKeyVersionsResult{KeyVersions: []model.KeyVersion{}}, nil
				}
				c := keyprocessor.NewTestManager(nil, kvs, nil)

				// when
				sec, err := c.ExportSecret(t.Context(), keyprocessor.ExportSecretRequest{
					TenantID:   uuid.New().String(),
					KeyID:      uuid.New().String(),
					KeyVersion: tc.keyVersion,
				})

				// then
				assert.ErrorIs(t, err, keyprocessor.ErrNoUsableKeyVersion)
				assert.Equal(t, cryptor.Secret{}, sec)
			})
		}
	})

	t.Run("should resolve key version with expected query", func(t *testing.T) {
		tests := []struct {
			name                   string
			keyVersion             int
			wantOrderByVersionDesc bool
		}{
			{name: "empty version orders by version desc", keyVersion: 0, wantOrderByVersionDesc: true},
			{name: "explicit version orders by revision desc", keyVersion: 1, wantOrderByVersionDesc: false},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				// given
				var captured store.ListKeyVersionsQuery
				kvs := &keyVersionStoreWrapper{}
				kvs.listKeyVersionsFn = func(_ context.Context, q store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
					captured = q
					return store.ListKeyVersionsResult{}, nil
				}
				c := keyprocessor.NewTestManager(nil, kvs, nil)

				// when
				_, err := c.ExportSecret(t.Context(), keyprocessor.ExportSecretRequest{
					TenantID:   uuid.New().String(),
					KeyID:      uuid.New().String(),
					KeyVersion: tc.keyVersion,
				})

				// then
				assert.ErrorIs(t, err, keyprocessor.ErrNoUsableKeyVersion)
				assert.Equal(t, tc.keyVersion, captured.Version)
				assert.Equal(t, model.KeyVersionUsable, captured.ProcessingState)
				wantOrder := []store.KeyVersionOrder{store.KeyVersionOrderRevisionDesc}
				if tc.wantOrderByVersionDesc {
					wantOrder = []store.KeyVersionOrder{
						store.KeyVersionOrderVersionDesc,
						store.KeyVersionOrderRevisionDesc,
					}
				}
				assert.Equal(t, wantOrder, captured.OrderBy)
				assert.Equal(t, 1, captured.Limit)
			})
		}
	})

	t.Run("should return error if store lookup fails", func(t *testing.T) {
		// given
		storeErr := errors.New("database unavailable")
		tenantID := uuid.New().String()
		keyID := uuid.New().String()

		kvs := &keyVersionStoreWrapper{}
		kvs.listKeyVersionsFn = func(_ context.Context, _ store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
			return store.ListKeyVersionsResult{
				KeyVersions: []model.KeyVersion{{TenantID: tenantID, KeyID: keyID, Version: 1, ProcessingState: model.KeyVersionUsable}},
			}, nil
		}
		ks := &keyStoreWrapper{}
		ks.getKeyFn = func(ctx context.Context, q store.GetKeyQuery) (store.GetKeyResult, error) {
			assert.Equal(t, keyID, q.KeyID)
			assert.Equal(t, tenantID, q.TenantID)
			return store.GetKeyResult{}, storeErr
		}
		c := keyprocessor.NewTestManager(ks, kvs, nil)

		// when
		sec, err := c.ExportSecret(t.Context(), keyprocessor.ExportSecretRequest{
			TenantID:   tenantID,
			KeyID:      keyID,
			KeyVersion: 1,
		})

		// then
		assert.ErrorIs(t, err, storeErr)
		assert.Equal(t, cryptor.Secret{}, sec)
	})

	t.Run("should return error if key is not active", func(t *testing.T) {
		// given
		key := model.Key{
			ID:             uuid.New().String(),
			TenantID:       uuid.New().String(),
			Kind:           "K1",
			LifeCycleState: model.KeyLifeCycleDeactivated,
		}

		kvs := &keyVersionStoreWrapper{}
		kvs.listKeyVersionsFn = func(_ context.Context, _ store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
			return store.ListKeyVersionsResult{
				KeyVersions: []model.KeyVersion{{TenantID: key.TenantID, KeyID: key.ID, Version: 1, ProcessingState: model.KeyVersionUsable}},
			}, nil
		}
		ks := &keyStoreWrapper{}
		ks.getKeyFn = func(ctx context.Context, q store.GetKeyQuery) (store.GetKeyResult, error) {
			return store.GetKeyResult{Key: key}, nil
		}
		c := keyprocessor.NewTestManager(ks, kvs, nil)

		// when
		sec, err := c.ExportSecret(t.Context(), keyprocessor.ExportSecretRequest{
			TenantID:   key.TenantID,
			KeyID:      key.ID,
			KeyVersion: 1,
		})

		// then
		assert.ErrorIs(t, err, keyprocessor.ErrKeyNotActivated)
		assert.Equal(t, cryptor.Secret{}, sec)
	})

	t.Run("should return error if processor not found for key kind", func(t *testing.T) {
		// given
		key := model.Key{
			ID:             uuid.New().String(),
			TenantID:       uuid.New().String(),
			Kind:           "UNKNOWN_KIND",
			LifeCycleState: model.KeyLifeCycleActive,
		}

		kvs := &keyVersionStoreWrapper{}
		kvs.listKeyVersionsFn = func(_ context.Context, _ store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
			return store.ListKeyVersionsResult{
				KeyVersions: []model.KeyVersion{{TenantID: key.TenantID, KeyID: key.ID, Version: 1, ProcessingState: model.KeyVersionUsable}},
			}, nil
		}
		ks := &keyStoreWrapper{}
		ks.getKeyFn = func(ctx context.Context, q store.GetKeyQuery) (store.GetKeyResult, error) {
			return store.GetKeyResult{Key: key}, nil
		}
		c := keyprocessor.NewTestManager(ks, kvs, map[model.KeyKind]keyprocessor.Processor{})

		// when
		sec, err := c.ExportSecret(t.Context(), keyprocessor.ExportSecretRequest{
			TenantID:   key.TenantID,
			KeyID:      key.ID,
			KeyVersion: 1,
		})

		// then
		assert.ErrorIs(t, err, keyprocessor.ErrProcessorNotFound)
		assert.Equal(t, cryptor.Secret{}, sec)
	})

	t.Run("should succeed with explicit version", func(t *testing.T) {
		// given
		es := setupExportStack(t)
		rootVer := 1
		kv := model.NewKeyVersion(es.tenantID, es.key.ID, 1, &es.rootKey.ID, &rootVer)
		es.addKeyVersionWithSecret(t, kv)

		// when
		sec, err := es.mgr.ExportSecret(t.Context(), keyprocessor.ExportSecretRequest{
			TenantID:   es.tenantID,
			KeyID:      es.key.ID,
			KeyVersion: 1,
		})

		// then
		require.NoError(t, err)
		require.NotNil(t, sec.Data)
		assert.Equal(t, cryptor.KeyAlgorithmAES256, sec.Algorithm)
		assert.Len(t, []byte(sec.Data.SecureBytes()), 32)

		// exported material must decrypt data sealed through the manager
		sealResp, err := es.mgr.Seal(t.Context(), sealer.SealRequest{
			TenantID:   es.tenantID,
			KeyID:      es.key.ID,
			KeyVersion: 1,
			Plaintext:  newTestData(t, []byte("sealed with manager")),
			AAD:        []byte("aad"),
		})
		require.NoError(t, err)

		decResp, err := newTestCryptor().Decrypt(t.Context(), cryptor.DecryptRequest{
			Secret:     sec,
			Ciphertext: sealResp.Ciphertext,
			AAD:        []byte("aad"),
		})
		require.NoError(t, err)
		assert.Equal(t, []byte("sealed with manager"), []byte(decResp.Plaintext.SecureBytes()))

		// the returned secret is caller-owned and must be destroyed by the caller
		require.NoError(t, sec.Data.Destroy())
		assert.Nil(t, sec.Data.SecureBytes())
	})

	t.Run("should resolve latest version when key version is empty", func(t *testing.T) {
		// given
		es := setupExportStack(t)

		rootVer := 1
		kv1 := model.NewKeyVersion(es.tenantID, es.key.ID, 1, &es.rootKey.ID, &rootVer)
		es.addKeyVersionWithSecret(t, kv1)

		kv2 := model.NewKeyVersion(es.tenantID, es.key.ID, 2, &es.rootKey.ID, &rootVer)
		kv2.CreatedAt = kv1.CreatedAt + 1 // strictly later than version "1"
		kv2.UpdatedAt = kv2.CreatedAt
		es.addKeyVersionWithSecret(t, kv2)

		// when
		latest := es.exportSecretBytes(t, 0)

		// then
		assert.Equal(t, es.exportSecretBytes(t, 2), latest)
		assert.NotEqual(t, es.exportSecretBytes(t, 1), latest)
	})

	t.Run("should skip non-usable versions when resolving latest", func(t *testing.T) {
		// given
		es := setupExportStack(t)

		rootVer := 1
		kv1 := model.NewKeyVersion(es.tenantID, es.key.ID, 1, &es.rootKey.ID, &rootVer)
		es.addKeyVersionWithSecret(t, kv1)

		kv2 := model.NewKeyVersion(es.tenantID, es.key.ID, 2, &es.rootKey.ID, &rootVer)
		kv2.CreatedAt = kv1.CreatedAt + 1 // strictly later than version "1"
		kv2.UpdatedAt = kv2.CreatedAt
		es.addKeyVersionWithSecret(t, kv2)

		kv3 := model.KeyVersion{
			TenantID:         es.tenantID,
			KeyID:            es.key.ID,
			Version:          3,
			Revision:         1,
			ParentKeyID:      &es.rootKey.ID,
			ParentKeyVersion: &rootVer,
			LifeCycleState:   model.KeyLifeCycleActive,
			ProcessingState:  model.KeyVersionResealing,
			CreatedAt:        kv2.CreatedAt + 1,
			UpdatedAt:        kv2.CreatedAt + 1,
		}
		es.addKeyVersionWithSecret(t, kv3)

		// when
		latest := es.exportSecretBytes(t, 0)

		// then
		assert.Equal(t, es.exportSecretBytes(t, 2), latest)
	})
}

func TestManagerCurrentVersionOrder(t *testing.T) {
	es := setupExportStack(t)
	rootVer := 1
	kv2 := model.NewKeyVersion(es.tenantID, es.key.ID, 2, &es.rootKey.ID, &rootVer)
	es.addKeyVersionWithSecret(t, kv2)
	want := es.exportSecretBytes(t, 2)

	// A later sealing revision of older material must not become current.
	kv1 := kv2
	kv1.Version, kv1.Revision = 1, 2
	kv1.CreatedAt, kv1.UpdatedAt = kv2.CreatedAt+2, kv2.CreatedAt+2
	es.addKeyVersionWithSecret(t, kv1)
	assert.Equal(t, want, es.exportSecretBytes(t, 0))
	assert.NotEqual(t, want, es.exportSecretBytes(t, 1))

	// New material cannot become current before publication.
	kv3 := kv2
	kv3.Version = 3
	kv3.ProcessingState = model.KeyVersionActivating
	kv3.CreatedAt, kv3.UpdatedAt = kv2.CreatedAt+3, kv2.CreatedAt+3
	_, err := es.kvStore.CreateKeyVersion(t.Context(), store.CreateKeyVersionQuery{KeyVersion: kv3})
	require.NoError(t, err)
	assert.Equal(t, want, es.exportSecretBytes(t, 0))

	// Within the highest usable material version, select its highest usable revision.
	kv2.Revision++
	kv2.CreatedAt, kv2.UpdatedAt = kv2.CreatedAt+1, kv2.CreatedAt+1
	es.addKeyVersionWithSecret(t, kv2)
	latest := es.exportSecretBytes(t, 0)
	assert.Equal(t, es.exportSecretBytes(t, 2), latest)
	assert.NotEqual(t, want, latest)
}

func TestGenerateAndSealSecret(t *testing.T) {
	t.Run("should generate and seal secret with manager", func(t *testing.T) {
		// given
		ps := setupParent(t)
		processor := keyprocessor.NewProcessor(newTestSecretGen(), newTestCryptor(), newTestSealer(t), ps.sealer, newTestVault(t))
		mgr := keyprocessor.NewTestManager(nil, nil, map[model.KeyKind]keyprocessor.Processor{ps.parentKey.Kind: *processor})

		childKV := model.NewKeyVersion(ps.tenantID, uuid.New().String(), 1, &ps.parentKey.ID, &ps.parentVer)

		// when
		resp, err := mgr.GenerateAndSealSecret(t.Context(), keyprocessor.GenerateAndSealSecretRequest{
			KeyVersion: childKV,
			AAD:        []byte{},
			KeyKind:    ps.parentKey.Kind,
		})

		// then
		assert.NoError(t, err)
		assert.Equal(t, keyprocessor.GenerateAndSealSecretResponse{}, resp)
	})
}

func TestDeleteVaultSecret(t *testing.T) {
	t.Run("should delete already existing secret from the vault successfully", func(t *testing.T) {
		// given
		ps := setupParent(t)
		processor := keyprocessor.NewProcessor(newTestSecretGen(), newTestCryptor(), newTestSealer(t), ps.sealer, newTestVault(t))
		mgr := keyprocessor.NewTestManager(nil, nil, map[model.KeyKind]keyprocessor.Processor{ps.parentKey.Kind: *processor})

		childKV := model.NewKeyVersion(ps.tenantID, uuid.New().String(), 1, &ps.parentKey.ID, &ps.parentVer)

		// creating a secret in the vault for the child key version before deletion
		_, err := mgr.GenerateAndSealSecret(t.Context(), keyprocessor.GenerateAndSealSecretRequest{
			KeyVersion: childKV,
			AAD:        []byte{},
			KeyKind:    ps.parentKey.Kind,
		})
		require.NoError(t, err)

		// verifying if the secret is present in the vault before deletion
		secret, err := processor.ResolveSecret(t.Context(), childKV)
		require.NoError(t, err)
		assert.NotNil(t, secret.Data)
		require.NoError(t, secret.Data.Destroy())

		// when
		resp, err := mgr.DeleteVaultSecret(t.Context(), keyprocessor.DeleteVaultSecretRequest{
			KeyVersion: childKV,
			KeyKind:    ps.parentKey.Kind,
		})

		// then
		assert.NoError(t, err)
		assert.Equal(t, keyprocessor.DeleteVaultSecretResponse{}, resp)

		// verifying if the secret is deleted from the vault
		_, err = processor.ResolveSecret(t.Context(), childKV)
		assert.Error(t, err)
	})
	t.Run("should succeed when deleting an already deleted secret", func(t *testing.T) {
		// given
		ps := setupParent(t)
		processor := keyprocessor.NewProcessor(newTestSecretGen(), newTestCryptor(), newTestSealer(t), ps.sealer, newTestVault(t))
		mgr := keyprocessor.NewTestManager(nil, nil, map[model.KeyKind]keyprocessor.Processor{ps.parentKey.Kind: *processor})

		childKV := model.NewKeyVersion(ps.tenantID, uuid.New().String(), 1, &ps.parentKey.ID, &ps.parentVer)

		_, err := mgr.GenerateAndSealSecret(t.Context(), keyprocessor.GenerateAndSealSecretRequest{
			KeyVersion: childKV,
			AAD:        []byte{},
			KeyKind:    ps.parentKey.Kind,
		})
		require.NoError(t, err)

		// first deletion
		_, err = mgr.DeleteVaultSecret(t.Context(), keyprocessor.DeleteVaultSecretRequest{
			KeyVersion: childKV,
			KeyKind:    ps.parentKey.Kind,
		})
		require.NoError(t, err)

		// when — second deletion of the same secret
		resp, err := mgr.DeleteVaultSecret(t.Context(), keyprocessor.DeleteVaultSecretRequest{
			KeyVersion: childKV,
			KeyKind:    ps.parentKey.Kind,
		})

		// then
		assert.NoError(t, err)
		assert.Equal(t, keyprocessor.DeleteVaultSecretResponse{}, resp)
	})

	t.Run("should delete one version without affecting another", func(t *testing.T) {
		// given
		ps := setupParent(t)
		processor := keyprocessor.NewProcessor(newTestSecretGen(), newTestCryptor(), newTestSealer(t), ps.sealer, newTestVault(t))
		mgr := keyprocessor.NewTestManager(nil, nil, map[model.KeyKind]keyprocessor.Processor{ps.parentKey.Kind: *processor})

		keyID := uuid.New().String()
		kv1 := model.NewKeyVersion(ps.tenantID, keyID, 1, &ps.parentKey.ID, &ps.parentVer)
		kv2 := model.NewKeyVersion(ps.tenantID, keyID, 2, &ps.parentKey.ID, &ps.parentVer)

		for _, kv := range []model.KeyVersion{kv1, kv2} {
			_, err := mgr.GenerateAndSealSecret(t.Context(), keyprocessor.GenerateAndSealSecretRequest{
				KeyVersion: kv,
				AAD:        []byte{},
				KeyKind:    ps.parentKey.Kind,
			})
			require.NoError(t, err)
		}

		// when — delete only version 1
		resp, err := mgr.DeleteVaultSecret(t.Context(), keyprocessor.DeleteVaultSecretRequest{
			KeyVersion: kv1,
			KeyKind:    ps.parentKey.Kind,
		})

		// then
		assert.NoError(t, err)
		assert.Equal(t, keyprocessor.DeleteVaultSecretResponse{}, resp)

		_, err = processor.ResolveSecret(t.Context(), kv1)
		assert.Error(t, err)

		secret, err := processor.ResolveSecret(t.Context(), kv2)
		require.NoError(t, err)
		assert.NotNil(t, secret.Data)
		require.NoError(t, secret.Data.Destroy())
	})

	t.Run("should delete non existing secret from the vault successfully", func(t *testing.T) {
		// given
		ps := setupParent(t)
		processor := keyprocessor.NewProcessor(newTestSecretGen(), newTestCryptor(), newTestSealer(t), ps.sealer, newTestVault(t))
		mgr := keyprocessor.NewTestManager(nil, nil, map[model.KeyKind]keyprocessor.Processor{ps.parentKey.Kind: *processor})

		childKV := model.NewKeyVersion(ps.tenantID, uuid.New().String(), 1, &ps.parentKey.ID, &ps.parentVer)

		// when
		resp, err := mgr.DeleteVaultSecret(t.Context(), keyprocessor.DeleteVaultSecretRequest{
			KeyVersion: childKV,
			KeyKind:    ps.parentKey.Kind,
		})

		// then
		assert.NoError(t, err)
		assert.Equal(t, keyprocessor.DeleteVaultSecretResponse{}, resp)
	})
	t.Run("should return error if the processor is not found for the key kind", func(t *testing.T) {
		// given
		ps := setupParent(t)
		processor := keyprocessor.NewProcessor(newTestSecretGen(), newTestCryptor(), newTestSealer(t), ps.sealer, newTestVault(t))
		mgr := keyprocessor.NewTestManager(nil, nil, map[model.KeyKind]keyprocessor.Processor{ps.parentKey.Kind: *processor})

		childKV := model.NewKeyVersion(ps.tenantID, uuid.New().String(), 1, &ps.parentKey.ID, &ps.parentVer)

		// when
		resp, err := mgr.DeleteVaultSecret(t.Context(), keyprocessor.DeleteVaultSecretRequest{
			KeyVersion: childKV,
			KeyKind:    model.KeyKind("unknown"),
		})

		// then
		assert.ErrorIs(t, err, keyprocessor.ErrProcessorNotFound)
		assert.Equal(t, keyprocessor.DeleteVaultSecretResponse{}, resp)
	})
}

func TestManagerResealSecret(t *testing.T) {
	t.Run("should reject invalid requests", func(t *testing.T) {
		tests := []struct {
			name   string
			mutate func(*keyprocessor.ResealSecretRequest)
		}{
			{
				name: "different tenant",
				mutate: func(req *keyprocessor.ResealSecretRequest) {
					req.NewKeyVersion.TenantID = uuid.New().String()
				},
			},
			{
				name: "different key",
				mutate: func(req *keyprocessor.ResealSecretRequest) {
					req.NewKeyVersion.KeyID = uuid.New().String()
				},
			},
			{
				name: "different key version",
				mutate: func(req *keyprocessor.ResealSecretRequest) {
					req.NewKeyVersion.Version++
				},
			},
			{
				name: "non-consecutive revision",
				mutate: func(req *keyprocessor.ResealSecretRequest) {
					req.NewKeyVersion.Revision++
				},
			},
			{
				name: "old parent key missing",
				mutate: func(req *keyprocessor.ResealSecretRequest) {
					req.OldKeyVersion.ParentKeyID = nil
				},
			},
			{
				name: "new parent key missing",
				mutate: func(req *keyprocessor.ResealSecretRequest) {
					req.NewKeyVersion.ParentKeyID = nil
				},
			},
			{
				name: "different parent key",
				mutate: func(req *keyprocessor.ResealSecretRequest) {
					parentID := uuid.New().String()
					req.NewKeyVersion.ParentKeyID = &parentID
				},
			},
			{
				name: "old parent key version missing",
				mutate: func(req *keyprocessor.ResealSecretRequest) {
					req.OldKeyVersion.ParentKeyVersion = nil
				},
			},
			{
				name: "new parent key version missing",
				mutate: func(req *keyprocessor.ResealSecretRequest) {
					req.NewKeyVersion.ParentKeyVersion = nil
				},
			},
			{
				name: "parent key version not newer",
				mutate: func(req *keyprocessor.ResealSecretRequest) {
					version := *req.OldKeyVersion.ParentKeyVersion
					req.NewKeyVersion.ParentKeyVersion = &version
				},
			},
			{
				name: "old key version not usable",
				mutate: func(req *keyprocessor.ResealSecretRequest) {
					req.OldKeyVersion.ProcessingState = model.KeyVersionActivating
				},
			},
			{
				name: "new key version not resealing",
				mutate: func(req *keyprocessor.ResealSecretRequest) {
					req.NewKeyVersion.ProcessingState = model.KeyVersionUsable
				},
			},
		}

		mgr := keyprocessor.NewTestManager(nil, nil, nil)
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				req := newValidResealSecretRequest()
				tt.mutate(&req)

				resp, err := mgr.ResealSecret(t.Context(), req)

				assert.ErrorIs(t, err, keyprocessor.ErrInvalidResealRequest)
				assert.Equal(t, keyprocessor.ResealSecretResponse{}, resp)
			})
		}
	})

	t.Run("should return error if processor is not found", func(t *testing.T) {
		mgr := keyprocessor.NewTestManager(nil, nil, nil)

		resp, err := mgr.ResealSecret(t.Context(), newValidResealSecretRequest())

		assert.ErrorIs(t, err, keyprocessor.ErrProcessorNotFound)
		assert.Equal(t, keyprocessor.ResealSecretResponse{}, resp)
	})

	t.Run("should return error if old secret cannot be resolved", func(t *testing.T) {
		resolveErr := errors.New("secret unavailable")
		v := &vaultWrapper{
			exportSecretFn: func(context.Context, vault.ExportSecretRequest) (*vault.ExportSecretResponse, error) {
				return nil, resolveErr
			},
		}
		proc := keyprocessor.NewProcessor(newTestSecretGen(), newTestCryptor(), nil, newTestSealer(t), v)
		mgr := keyprocessor.NewTestManager(nil, nil, map[model.KeyKind]keyprocessor.Processor{"K1": *proc})

		resp, err := mgr.ResealSecret(t.Context(), newValidResealSecretRequest())

		assert.ErrorIs(t, err, resolveErr)
		assert.Equal(t, keyprocessor.ResealSecretResponse{}, resp)
	})

	t.Run("should return error if resealed secret cannot be stored", func(t *testing.T) {
		storeErr := errors.New("vault unavailable")
		req := newValidResealSecretRequest()
		v := &vaultWrapper{Vault: newTestVault(t)}
		parent := &sealerWrapper{Sealer: newTestSealer(t)}
		proc := keyprocessor.NewProcessor(newTestSecretGen(), newTestCryptor(), nil, parent, v)
		_, err := proc.CreateSecret(t.Context(), keyprocessor.CreateSecretRequest{
			KeyVersion: req.OldKeyVersion,
			AAD:        req.OldKeyVersion.AAD(),
		})
		require.NoError(t, err)

		var resealedMaterial *securemem.Data
		parent.sealFn = func(ctx context.Context, sealReq sealer.SealRequest) (sealer.SealResponse, error) {
			resealedMaterial = sealReq.Plaintext
			return parent.Sealer.Seal(ctx, sealReq)
		}
		v.importSecretFn = func(context.Context, vault.ImportSecretRequest) (*vault.ImportSecretResponse, error) {
			return nil, storeErr
		}
		mgr := keyprocessor.NewTestManager(nil, nil, map[model.KeyKind]keyprocessor.Processor{"K1": *proc})

		resp, err := mgr.ResealSecret(t.Context(), req)

		assert.ErrorIs(t, err, storeErr)
		assert.Equal(t, keyprocessor.ResealSecretResponse{}, resp)
		require.NotNil(t, resealedMaterial)
		assert.Nil(t, resealedMaterial.SecureBytes())
	})

	t.Run("should preserve key material under the newer parent key version", func(t *testing.T) {
		req := newValidResealSecretRequest()
		parent := &sealerWrapper{Sealer: newTestSealer(t)}
		proc := keyprocessor.NewProcessor(newTestSecretGen(), newTestCryptor(), nil, parent, newTestVault(t))

		_, err := proc.CreateSecret(t.Context(), keyprocessor.CreateSecretRequest{
			KeyVersion: req.OldKeyVersion,
			AAD:        req.OldKeyVersion.AAD(),
		})
		require.NoError(t, err)

		original, err := proc.ResolveSecret(t.Context(), req.OldKeyVersion)
		require.NoError(t, err)
		originalBytes := append([]byte(nil), original.Data.SecureBytes()...)
		require.NoError(t, original.Data.Destroy())

		calls := make([]string, 0, 2)
		var resealedMaterial *securemem.Data
		parent.unsealFn = func(ctx context.Context, sealReq sealer.UnsealRequest) (sealer.UnsealResponse, error) {
			calls = append(calls, "unseal")
			assert.Equal(t, req.OldKeyVersion.TenantID, sealReq.TenantID)
			assert.Equal(t, *req.OldKeyVersion.ParentKeyID, sealReq.KeyID)
			assert.Equal(t, *req.OldKeyVersion.ParentKeyVersion, sealReq.KeyVersion)
			assert.Equal(t, req.OldKeyVersion.AAD(), sealReq.AAD)
			return parent.Sealer.Unseal(ctx, sealReq)
		}
		parent.sealFn = func(ctx context.Context, sealReq sealer.SealRequest) (sealer.SealResponse, error) {
			calls = append(calls, "seal")
			resealedMaterial = sealReq.Plaintext
			assert.Equal(t, req.NewKeyVersion.TenantID, sealReq.TenantID)
			assert.Equal(t, *req.NewKeyVersion.ParentKeyID, sealReq.KeyID)
			assert.Equal(t, *req.NewKeyVersion.ParentKeyVersion, sealReq.KeyVersion)
			assert.Equal(t, req.NewAAD, sealReq.AAD)
			return parent.Sealer.Seal(ctx, sealReq)
		}

		mgr := keyprocessor.NewTestManager(nil, nil, map[model.KeyKind]keyprocessor.Processor{req.KeyKind: *proc})
		resp, err := mgr.ResealSecret(t.Context(), req)

		require.NoError(t, err)
		assert.Equal(t, keyprocessor.ResealSecretResponse{}, resp)
		assert.Equal(t, []string{"unseal", "seal"}, calls)
		require.NotNil(t, resealedMaterial)
		assert.Nil(t, resealedMaterial.SecureBytes())

		// Stop observing calls made while verifying the stored revisions.
		parent.unsealFn = nil
		parent.sealFn = nil

		resealed, err := proc.ResolveSecret(t.Context(), req.NewKeyVersion)
		require.NoError(t, err)
		assert.Equal(t, originalBytes, []byte(resealed.Data.SecureBytes()))
		require.NoError(t, resealed.Data.Destroy())

		old, err := proc.ResolveSecret(t.Context(), req.OldKeyVersion)
		require.NoError(t, err)
		assert.Equal(t, originalBytes, []byte(old.Data.SecureBytes()))
		require.NoError(t, old.Data.Destroy())
	})
}

func newValidResealSecretRequest() keyprocessor.ResealSecretRequest {
	parentID := uuid.New().String()
	oldParentVersion, newParentVersion := 1, 2
	oldKV := model.NewKeyVersion(uuid.New().String(), uuid.New().String(), 1, &parentID, &oldParentVersion)
	newKV := oldKV
	newKV.Revision++
	newKV.ParentKeyVersion = &newParentVersion
	newKV.ProcessingState = model.KeyVersionResealing

	return keyprocessor.ResealSecretRequest{
		OldKeyVersion: oldKV,
		NewKeyVersion: newKV,
		NewAAD:        newKV.AAD(),
		KeyKind:       "K1",
	}
}

type exportSetup struct {
	tenantID string
	rootKey  model.Key
	key      model.Key
	kvStore  *storesql.KeyVersionStore
	proc     *keyprocessor.Processor
	mgr      *keyprocessor.Manager
}

func setupExportStack(t *testing.T) *exportSetup {
	t.Helper()
	db := createDatabase(t)
	tenantID := createTenant(t, db)
	keyStore := storesql.NewKeyStore(db)
	kvStore := storesql.NewKeyVersionStore(db)

	rootMgr := newTestRootManager(t, db)
	rootKey, _ := createRootProvider(t, db, rootMgr, tenantID)
	activateKey(t, db, rootKey)

	key := model.NewKey(tenantID, "exp-key-"+uuid.New().String(), "K1", &rootKey.ID, "test", nil)
	require.NoError(t, keyStore.CreateKey(t.Context(), key))
	activateKey(t, db, key)

	proc := keyprocessor.NewProcessor(newTestSecretGen(), newTestCryptor(), nil, rootMgr, newTestVault(t))
	mgr := keyprocessor.NewTestManager(keyStore, kvStore, map[model.KeyKind]keyprocessor.Processor{key.Kind: *proc})

	return &exportSetup{
		tenantID: tenantID,
		rootKey:  rootKey,
		key:      key,
		kvStore:  kvStore,
		proc:     proc,
		mgr:      mgr,
	}
}

func (es *exportSetup) addKeyVersionWithSecret(t *testing.T, kv model.KeyVersion) {
	t.Helper()
	_, err := es.kvStore.CreateKeyVersion(t.Context(), store.CreateKeyVersionQuery{KeyVersion: kv})
	require.NoError(t, err)
	_, err = es.proc.CreateSecret(t.Context(), keyprocessor.CreateSecretRequest{KeyVersion: kv})
	require.NoError(t, err)
}

func (es *exportSetup) exportSecretBytes(t *testing.T, version int) []byte {
	t.Helper()
	sec, err := es.mgr.ExportSecret(t.Context(), keyprocessor.ExportSecretRequest{
		TenantID:   es.tenantID,
		KeyID:      es.key.ID,
		KeyVersion: version,
	})
	require.NoError(t, err)
	require.NotNil(t, sec.Data)
	material := append([]byte(nil), sec.Data.SecureBytes()...)
	require.NoError(t, sec.Data.Destroy())
	return material
}
