package sql_test

import (
	"database/sql"
	"testing"
	"uuid"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	_ "github.com/lib/pq"

	"github.com/openkcm/krypton/internal/clock"
	"github.com/openkcm/krypton/pkg/model"
	"github.com/openkcm/krypton/pkg/store"
	storesql "github.com/openkcm/krypton/pkg/store/sql"
)

func TestCreateKeyVersion(t *testing.T) {
	ctx := t.Context()
	db, err := sql.Open("postgres", pgConnStr)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	require.NoError(t, storesql.Migrate(ctx, db, storesql.Root))
	kvStore := storesql.NewKeyVersionStore(db)
	keyStore := storesql.NewKeyStore(db)
	tenantStore := storesql.NewTenantStore(db)

	tenant := createTenant(t, tenantStore)
	key := model.NewKey(tenant.ID, "kv-create-key-"+uuid.New().String(), "K1", nil, "root", nil)
	require.NoError(t, keyStore.CreateKey(ctx, key))

	t.Run("should create key version without parent", func(t *testing.T) {
		// given
		now := clock.Now()
		kv := model.KeyVersion{
			TenantID:        tenant.ID,
			KeyID:           key.ID,
			Version:         1,
			Revision:        0,
			LifeCycleState:  model.KeyLifeCycleActive,
			ProcessingState: model.KeyVersionUsable,
			CreatedAt:       now,
			UpdatedAt:       now,
		}

		// when
		result, err := kvStore.CreateKeyVersion(ctx, store.CreateKeyVersionQuery{KeyVersion: kv})

		// then
		assert.NoError(t, err)
		assert.Equal(t, kv, result.KeyVersion)
	})

	t.Run("should create key version with parent references", func(t *testing.T) {
		// given: create a parent key_version first so the FK is satisfied
		parentKeyID := key.ID
		parentKeyVersion := 10
		parentNow := clock.Now()
		parent := model.KeyVersion{
			TenantID:        tenant.ID,
			KeyID:           parentKeyID,
			Version:         parentKeyVersion,
			Revision:        0,
			LifeCycleState:  model.KeyLifeCycleActive,
			ProcessingState: model.KeyVersionUsable,
			CreatedAt:       parentNow,
			UpdatedAt:       parentNow,
		}
		_, err := kvStore.CreateKeyVersion(ctx, store.CreateKeyVersionQuery{KeyVersion: parent})
		require.NoError(t, err)

		now := clock.Now()
		kv := model.KeyVersion{
			TenantID:         tenant.ID,
			KeyID:            key.ID,
			Version:          2,
			Revision:         0,
			ParentKeyID:      &parentKeyID,
			ParentKeyVersion: &parentKeyVersion,
			LifeCycleState:   model.KeyLifeCycleActive,
			ProcessingState:  model.KeyVersionUsable,
			CreatedAt:        now,
			UpdatedAt:        now,
		}

		// when
		result, err := kvStore.CreateKeyVersion(ctx, store.CreateKeyVersionQuery{KeyVersion: kv})

		// then
		assert.NoError(t, err)
		assert.Equal(t, &parentKeyID, result.KeyVersion.ParentKeyID)
		assert.Equal(t, &parentKeyVersion, result.KeyVersion.ParentKeyVersion)
	})

	t.Run("should fail on duplicate composite key", func(t *testing.T) {
		// given
		now := clock.Now()
		kv := model.KeyVersion{
			TenantID:        tenant.ID,
			KeyID:           key.ID,
			Version:         3,
			Revision:        0,
			LifeCycleState:  model.KeyLifeCycleActive,
			ProcessingState: model.KeyVersionUsable,
			CreatedAt:       now,
			UpdatedAt:       now,
		}
		_, err := kvStore.CreateKeyVersion(ctx, store.CreateKeyVersionQuery{KeyVersion: kv})
		require.NoError(t, err)

		// when
		_, err = kvStore.CreateKeyVersion(ctx, store.CreateKeyVersionQuery{KeyVersion: kv})

		// then
		assert.Error(t, err)
	})

	t.Run("should fail with invalid tenant reference", func(t *testing.T) {
		// given
		now := clock.Now()
		kv := model.KeyVersion{
			TenantID:        uuid.New().String(),
			KeyID:           key.ID,
			Version:         1,
			Revision:        0,
			LifeCycleState:  model.KeyLifeCycleActive,
			ProcessingState: model.KeyVersionUsable,
			CreatedAt:       now,
			UpdatedAt:       now,
		}

		// when
		_, err := kvStore.CreateKeyVersion(ctx, store.CreateKeyVersionQuery{KeyVersion: kv})

		// then
		assert.Error(t, err)
	})
}

func TestListKeyVersions(t *testing.T) {
	ctx := t.Context()
	db, err := sql.Open("postgres", pgConnStr)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	require.NoError(t, storesql.Migrate(ctx, db, storesql.Root))
	kvStore := storesql.NewKeyVersionStore(db)
	keyStore := storesql.NewKeyStore(db)
	tenantStore := storesql.NewTenantStore(db)

	tenant := createTenant(t, tenantStore)
	key := model.NewKey(tenant.ID, "kv-list-key-"+uuid.New().String(), "K1", nil, "root", nil)
	require.NoError(t, keyStore.CreateKey(ctx, key))

	// seed: version "1" with revisions 0, 1 (usable), 2 (re-wrapping)
	seeds := []struct {
		version         int
		revision        int
		processingState model.KeyVersionProcessingState
		lifeCycleState  model.KeyLifeCycleState
	}{
		{1, 1, model.KeyVersionUsable, model.KeyLifeCycleCompromised},
		{1, 2, model.KeyVersionUsable, model.KeyLifeCyclePreActivation},
		{2, 1, model.KeyVersionReWrapping, model.KeyLifeCycleActive},
		{2, 3, model.KeyVersionReWrapping, model.KeyLifeCycleActive},
	}
	for i, s := range seeds {
		now := clock.Now() + clock.UnixNano(i) // ensure unique timestamps
		kv := model.KeyVersion{
			TenantID:        tenant.ID,
			KeyID:           key.ID,
			Version:         s.version,
			Revision:        s.revision,
			LifeCycleState:  s.lifeCycleState,
			ProcessingState: s.processingState,
			CreatedAt:       now,
			UpdatedAt:       now,
		}
		_, err := kvStore.CreateKeyVersion(ctx, store.CreateKeyVersionQuery{KeyVersion: kv})
		require.NoError(t, err)
	}

	t.Run("should list all revisions for a key version", func(t *testing.T) {
		// when
		result, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID: tenant.ID,
			KeyID:    key.ID,
			Version:  1,
		})

		// then
		assert.NoError(t, err)
		assert.Len(t, result.KeyVersions, 2)
	})

	t.Run("should filter by processing state", func(t *testing.T) {
		// when
		result, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID:        tenant.ID,
			KeyID:           key.ID,
			Version:         1,
			ProcessingState: model.KeyVersionUsable,
		})

		// then
		assert.NoError(t, err)
		assert.Len(t, result.KeyVersions, 2)
	})

	t.Run("should order by revision descending", func(t *testing.T) {
		// when
		result, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID: tenant.ID,
			KeyID:    key.ID,
			Version:  1,
			OrderBy:  []store.KeyVersionOrder{store.KeyVersionOrderRevisionDesc},
		})

		// then
		assert.NoError(t, err)
		require.Len(t, result.KeyVersions, 2)
		assert.Equal(t, 2, result.KeyVersions[0].Revision)
		assert.Equal(t, 1, result.KeyVersions[1].Revision)
	})

	t.Run("should limit results", func(t *testing.T) {
		// when
		result, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID: tenant.ID,
			KeyID:    key.ID,
			Version:  1,
			OrderBy:  []store.KeyVersionOrder{store.KeyVersionOrderRevisionDesc},
			Limit:    1,
		})

		// then
		assert.NoError(t, err)
		require.Len(t, result.KeyVersions, 1)
		assert.Equal(t, 2, result.KeyVersions[0].Revision)
	})

	t.Run("should resolve highest usable revision", func(t *testing.T) {
		// given
		expRevision := 2

		// when
		result, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID:        tenant.ID,
			KeyID:           key.ID,
			Version:         1,
			ProcessingState: model.KeyVersionUsable,
			OrderBy:         []store.KeyVersionOrder{store.KeyVersionOrderRevisionDesc},
			Limit:           1,
		})

		// then
		assert.NoError(t, err)
		require.Len(t, result.KeyVersions, 1)
		assert.Equal(t, expRevision, result.KeyVersions[0].Revision)
		assert.Equal(t, model.KeyVersionUsable, result.KeyVersions[0].ProcessingState)
	})

	t.Run("should order newest created versions first", func(t *testing.T) {
		// when
		result, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID: tenant.ID,
			KeyID:    key.ID,
			OrderBy:  []store.KeyVersionOrder{store.KeyVersionOrderCreatedAtDesc},
		})

		// then
		assert.NoError(t, err)
		require.Len(t, result.KeyVersions, 4)

		time := clock.UnixNano(0)
		for _, kv := range result.KeyVersions[:2] {
			assert.Equal(t, 2, kv.Version)
			if time != 0 {
				assert.Greater(t, time, kv.CreatedAt)
			}
			time = kv.CreatedAt
		}
		for _, kv := range result.KeyVersions[2:] {
			assert.Equal(t, 1, kv.Version)
			if time != 0 {
				assert.Greater(t, time, kv.CreatedAt)
			}
			time = kv.CreatedAt
		}
	})

	t.Run("should resolve latest usable version when no version filter is set", func(t *testing.T) {
		// when
		result, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID:        tenant.ID,
			KeyID:           key.ID,
			ProcessingState: model.KeyVersionUsable,
			OrderBy: []store.KeyVersionOrder{
				store.KeyVersionOrderCreatedAtDesc,
				store.KeyVersionOrderRevisionDesc,
			},
			Limit: 1,
		})

		// then
		assert.NoError(t, err)
		require.Len(t, result.KeyVersions, 1)
		assert.Equal(t, 1, result.KeyVersions[0].Version)
		assert.Equal(t, 2, result.KeyVersions[0].Revision)
		assert.Equal(t, model.KeyVersionUsable, result.KeyVersions[0].ProcessingState)
	})

	t.Run("should resolve highest usable revision of old version when newer version exists", func(t *testing.T) {
		// when
		result, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID:        tenant.ID,
			KeyID:           key.ID,
			Version:         1,
			ProcessingState: model.KeyVersionUsable,
			OrderBy:         []store.KeyVersionOrder{store.KeyVersionOrderRevisionDesc},
			Limit:           1,
		})

		// then
		assert.NoError(t, err)
		require.Len(t, result.KeyVersions, 1)
		assert.Equal(t, 1, result.KeyVersions[0].Version)
		assert.Equal(t, 2, result.KeyVersions[0].Revision)
	})

	t.Run("should return keyversion based on the lifecycle state filter", func(t *testing.T) {
		// when
		result, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID:        tenant.ID,
			KeyID:           key.ID,
			LifeCycleStates: []model.KeyLifeCycleState{model.KeyLifeCycleCompromised},
		})

		// then
		assert.NoError(t, err)
		require.Len(t, result.KeyVersions, 1)
		assert.Equal(t, model.KeyLifeCycleCompromised, result.KeyVersions[0].LifeCycleState)
	})

	t.Run("should get the latest keyversion based on the lifecycle state filter", func(t *testing.T) {
		// when
		result, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID:        tenant.ID,
			KeyID:           key.ID,
			LifeCycleStates: []model.KeyLifeCycleState{model.KeyLifeCycleActive},
			OrderBy:         []store.KeyVersionOrder{store.KeyVersionOrderVersionDesc, store.KeyVersionOrderRevisionDesc},
			Limit:           1,
		})

		// then
		assert.NoError(t, err)
		require.Len(t, result.KeyVersions, 1)
		assert.Equal(t, model.KeyLifeCycleActive, result.KeyVersions[0].LifeCycleState)
		assert.Equal(t, 2, result.KeyVersions[0].Version)
		assert.Equal(t, 3, result.KeyVersions[0].Revision)
	})

	t.Run("should return key versions matching any of multiple lifecycle states", func(t *testing.T) {
		// when — Compromised (version 1, revision 1) and PreActivation (version 1, revision 2)
		result, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID:        tenant.ID,
			KeyID:           key.ID,
			LifeCycleStates: []model.KeyLifeCycleState{model.KeyLifeCycleCompromised, model.KeyLifeCyclePreActivation},
		})

		// then
		assert.NoError(t, err)
		require.Len(t, result.KeyVersions, 2)
		for _, kv := range result.KeyVersions {
			assert.Contains(t,
				[]model.KeyLifeCycleState{model.KeyLifeCycleCompromised, model.KeyLifeCyclePreActivation},
				kv.LifeCycleState,
			)
		}
	})

	t.Run("should return empty slice when no lifecycle state matches", func(t *testing.T) {
		// when — Deactivated is not present in the seed data
		result, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID:        tenant.ID,
			KeyID:           key.ID,
			LifeCycleStates: []model.KeyLifeCycleState{model.KeyLifeCycleDeactivated},
		})

		// then
		assert.NoError(t, err)
		assert.Empty(t, result.KeyVersions)
	})

	t.Run("should return empty slice when no matches", func(t *testing.T) {
		// when
		result, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID: tenant.ID,
			KeyID:    key.ID,
			Version:  99,
		})

		// then
		assert.NoError(t, err)
		assert.Empty(t, result.KeyVersions)
	})
}

func TestGetKeyVersion(t *testing.T) {
	ctx := t.Context()
	db, err := sql.Open("postgres", pgConnStr)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	require.NoError(t, storesql.Migrate(ctx, db, storesql.Root))
	kvStore := storesql.NewKeyVersionStore(db)
	keyStore := storesql.NewKeyStore(db)
	tenantStore := storesql.NewTenantStore(db)

	tenant := createTenant(t, tenantStore)
	key := model.NewKey(tenant.ID, "kv-get-key-"+uuid.New().String(), "K1", nil, "root", nil)
	require.NoError(t, keyStore.CreateKey(ctx, key))

	// seed a key version with system-assigned labels (reserved prefix allowed)
	seeded := model.NewKeyVersion(tenant.ID, key.ID, 1, nil, nil).WithLabels(model.Labels{
		"krypton:origin": "root",
		"region":         "eu-west-1",
	})
	_, err = kvStore.CreateKeyVersion(ctx, store.CreateKeyVersionQuery{KeyVersion: seeded})
	require.NoError(t, err)

	t.Run("should return the key version when it exists", func(t *testing.T) {
		// when
		result, err := kvStore.GetKeyVersion(ctx, store.GetKeyVersionQuery{
			TenantID: tenant.ID,
			KeyID:    key.ID,
			Version:  1,
			Revision: 1,
		})

		// then
		require.NoError(t, err)
		assert.Equal(t, seeded, result.KeyVersion)
		assert.Equal(t, "root", result.KeyVersion.Labels["krypton:origin"])
	})

	t.Run("should return ErrKeyVersionNotFound when not found", func(t *testing.T) {
		// when
		_, err := kvStore.GetKeyVersion(ctx, store.GetKeyVersionQuery{
			TenantID: tenant.ID,
			KeyID:    key.ID,
			Version:  999,
			Revision: 1,
		})

		// then
		assert.ErrorIs(t, err, store.ErrKeyVersionNotFound)
	})
}

func TestUpdateKeyVersionStates(t *testing.T) {
	ctx := t.Context()
	db, err := sql.Open("postgres", pgConnStr)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	require.NoError(t, storesql.Migrate(ctx, db, storesql.Root))
	kvStore := storesql.NewKeyVersionStore(db)
	keyStore := storesql.NewKeyStore(db)
	tenantStore := storesql.NewTenantStore(db)

	tenant := createTenant(t, tenantStore)

	t.Run("should update processing state", func(t *testing.T) {
		// given
		// seed: version "1" with revision 1 (usable)
		key := model.NewKey(tenant.ID, "kv-update-key-"+uuid.New().String(), "K1", nil, "key-1", nil)
		require.NoError(t, keyStore.CreateKey(ctx, key))

		_, err = kvStore.CreateKeyVersion(ctx, store.CreateKeyVersionQuery{KeyVersion: model.NewKeyVersion(tenant.ID, key.ID, 1, nil, nil)})
		require.NoError(t, err)

		// when
		err := kvStore.UpdateKeyVersionStates(ctx, store.UpdateKeyVersionStatesQuery{
			TenantID:            tenant.ID,
			KeyID:               key.ID,
			Version:             1,
			Revision:            1,
			FromProcessingState: []model.KeyVersionProcessingState{model.KeyVersionUsable},
			ToProcessingState:   model.KeyVersionReWrapping,
			FromLifeCycleState:  []model.KeyLifeCycleState{model.KeyLifeCycleActive},
			ToLifeCycleState:    model.KeyLifeCycleCompromised,
		})

		// then
		assert.NoError(t, err)

		result, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID: tenant.ID,
			KeyID:    key.ID,
			Version:  1,
		})
		require.NoError(t, err)
		require.Len(t, result.KeyVersions, 1)
		assert.Equal(t, model.KeyVersionReWrapping, result.KeyVersions[0].ProcessingState)
		assert.Equal(t, model.KeyLifeCycleCompromised, result.KeyVersions[0].LifeCycleState)
	})

	t.Run("should return error if", func(t *testing.T) {
		// given
		// seed: version "1" with revision 1 (usable)
		key := model.NewKey(tenant.ID, "kv-update-key-"+uuid.New().String(), "K1", nil, "key-2", nil)
		require.NoError(t, keyStore.CreateKey(ctx, key))

		_, err = kvStore.CreateKeyVersion(ctx, store.CreateKeyVersionQuery{KeyVersion: model.NewKeyVersion(tenant.ID, key.ID, 1, nil, nil)})
		require.NoError(t, err)

		tts := []struct {
			name  string
			query store.UpdateKeyVersionStatesQuery
		}{
			{
				name: "from processing state does not match",
				query: store.UpdateKeyVersionStatesQuery{
					TenantID:            tenant.ID,
					KeyID:               key.ID,
					Version:             1,
					Revision:            1,
					FromProcessingState: []model.KeyVersionProcessingState{model.KeyVersionActivating},
					ToProcessingState:   model.KeyVersionReWrapping,
					FromLifeCycleState:  []model.KeyLifeCycleState{model.KeyLifeCycleActive},
					ToLifeCycleState:    model.KeyLifeCycleCompromised,
				},
			},
			{
				name: "from lifecycle state does not match",
				query: store.UpdateKeyVersionStatesQuery{
					TenantID:            tenant.ID,
					KeyID:               key.ID,
					Version:             1,
					Revision:            1,
					FromProcessingState: []model.KeyVersionProcessingState{model.KeyVersionUsable},
					ToProcessingState:   model.KeyVersionReWrapping,
					FromLifeCycleState:  []model.KeyLifeCycleState{model.KeyLifeCyclePreActivation},
					ToLifeCycleState:    model.KeyLifeCycleCompromised,
				},
			},
			{
				name: "key version does not exist",
				query: store.UpdateKeyVersionStatesQuery{
					TenantID:            tenant.ID,
					KeyID:               key.ID,
					Version:             99,
					Revision:            1,
					FromProcessingState: []model.KeyVersionProcessingState{model.KeyVersionUsable},
					ToProcessingState:   model.KeyVersionReWrapping,
					FromLifeCycleState:  []model.KeyLifeCycleState{model.KeyLifeCycleActive},
					ToLifeCycleState:    model.KeyLifeCycleCompromised,
				},
			},
			{
				name: "key version does not exist with given revision",
				query: store.UpdateKeyVersionStatesQuery{
					TenantID:            tenant.ID,
					KeyID:               key.ID,
					Version:             1,
					Revision:            99,
					FromProcessingState: []model.KeyVersionProcessingState{model.KeyVersionUsable},
					ToProcessingState:   model.KeyVersionReWrapping,
					FromLifeCycleState:  []model.KeyLifeCycleState{model.KeyLifeCycleActive},
					ToLifeCycleState:    model.KeyLifeCycleCompromised,
				},
			},
			{
				name: "key version does not exist with given tenant",
				query: store.UpdateKeyVersionStatesQuery{
					TenantID:            uuid.New().String(),
					KeyID:               key.ID,
					Version:             1,
					Revision:            1,
					FromProcessingState: []model.KeyVersionProcessingState{model.KeyVersionUsable},
					ToProcessingState:   model.KeyVersionReWrapping,
					FromLifeCycleState:  []model.KeyLifeCycleState{model.KeyLifeCycleActive},
					ToLifeCycleState:    model.KeyLifeCycleCompromised,
				},
			},
			{
				name: "key version does not exist with given key",
				query: store.UpdateKeyVersionStatesQuery{
					TenantID:            tenant.ID,
					KeyID:               uuid.New().String(),
					Version:             1,
					Revision:            1,
					FromProcessingState: []model.KeyVersionProcessingState{model.KeyVersionUsable},
					ToProcessingState:   model.KeyVersionReWrapping,
					FromLifeCycleState:  []model.KeyLifeCycleState{model.KeyLifeCycleActive},
					ToLifeCycleState:    model.KeyLifeCycleCompromised,
				},
			},
		}

		for _, tt := range tts {
			t.Run(tt.name, func(t *testing.T) {
				err := kvStore.UpdateKeyVersionStates(ctx, tt.query)
				assert.Error(t, err)
				assert.ErrorIs(t, err, store.ErrKeyVersionNotFound)
			})
		}
	})

	t.Run("should return error if query input is invalid", func(t *testing.T) {
		validUUID := uuid.New().String()
		tts := []struct {
			name  string
			query store.UpdateKeyVersionStatesQuery
		}{
			{
				name: "missing tenantID",
				query: store.UpdateKeyVersionStatesQuery{
					KeyID:               validUUID,
					Version:             1,
					Revision:            1,
					FromProcessingState: []model.KeyVersionProcessingState{model.KeyVersionUsable},
					ToProcessingState:   model.KeyVersionReWrapping,
					FromLifeCycleState:  []model.KeyLifeCycleState{model.KeyLifeCycleActive},
					ToLifeCycleState:    model.KeyLifeCycleCompromised,
				},
			},
			{
				name: "missing keyID",
				query: store.UpdateKeyVersionStatesQuery{
					TenantID:            validUUID,
					Version:             1,
					Revision:            1,
					FromProcessingState: []model.KeyVersionProcessingState{model.KeyVersionUsable},
					ToProcessingState:   model.KeyVersionReWrapping,
					FromLifeCycleState:  []model.KeyLifeCycleState{model.KeyLifeCycleActive},
					ToLifeCycleState:    model.KeyLifeCycleCompromised,
				},
			},
			{
				name: "missing version",
				query: store.UpdateKeyVersionStatesQuery{
					TenantID:            validUUID,
					KeyID:               validUUID,
					Revision:            1,
					FromProcessingState: []model.KeyVersionProcessingState{model.KeyVersionUsable},
					ToProcessingState:   model.KeyVersionReWrapping,
					FromLifeCycleState:  []model.KeyLifeCycleState{model.KeyLifeCycleActive},
					ToLifeCycleState:    model.KeyLifeCycleCompromised,
				},
			},
			{
				name: "missing revision",
				query: store.UpdateKeyVersionStatesQuery{
					TenantID:            validUUID,
					KeyID:               validUUID,
					Version:             1,
					FromProcessingState: []model.KeyVersionProcessingState{model.KeyVersionUsable},
					ToProcessingState:   model.KeyVersionReWrapping,
					FromLifeCycleState:  []model.KeyLifeCycleState{model.KeyLifeCycleActive},
					ToLifeCycleState:    model.KeyLifeCycleCompromised,
				},
			},
			{
				name: "missing from processing state",
				query: store.UpdateKeyVersionStatesQuery{
					TenantID:           validUUID,
					KeyID:              validUUID,
					Version:            1,
					Revision:           1,
					ToProcessingState:  model.KeyVersionReWrapping,
					FromLifeCycleState: []model.KeyLifeCycleState{model.KeyLifeCycleActive},
					ToLifeCycleState:   model.KeyLifeCycleCompromised,
				},
			},
			{
				name: "missing to processing state",
				query: store.UpdateKeyVersionStatesQuery{
					TenantID:            validUUID,
					KeyID:               validUUID,
					Version:             1,
					Revision:            1,
					FromProcessingState: []model.KeyVersionProcessingState{model.KeyVersionUsable},
					FromLifeCycleState:  []model.KeyLifeCycleState{model.KeyLifeCycleActive},
					ToLifeCycleState:    model.KeyLifeCycleCompromised,
				},
			},
			{
				name: "missing from lifecycle state",
				query: store.UpdateKeyVersionStatesQuery{
					TenantID:            validUUID,
					KeyID:               validUUID,
					Version:             1,
					Revision:            1,
					FromProcessingState: []model.KeyVersionProcessingState{model.KeyVersionUsable},
					ToProcessingState:   model.KeyVersionReWrapping,
					ToLifeCycleState:    model.KeyLifeCycleCompromised,
				},
			},
			{
				name: "missing to lifecycle state",
				query: store.UpdateKeyVersionStatesQuery{
					TenantID:            validUUID,
					KeyID:               validUUID,
					Version:             1,
					Revision:            1,
					FromProcessingState: []model.KeyVersionProcessingState{model.KeyVersionUsable},
					ToProcessingState:   model.KeyVersionReWrapping,
					FromLifeCycleState:  []model.KeyLifeCycleState{model.KeyLifeCycleActive},
				},
			},
		}

		for _, tt := range tts {
			t.Run(tt.name, func(t *testing.T) {
				err := kvStore.UpdateKeyVersionStates(ctx, tt.query)
				assert.Error(t, err)
				assert.ErrorIs(t, err, store.ErrKeyVersionQueryInvalid)
			})
		}
	})
}
