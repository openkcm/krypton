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

	// seed: version "1" with revisions 0, 1 (usable), 2 (resealing)
	seeds := []struct {
		version         int
		revision        int
		processingState model.KeyVersionProcessingState
		lifeCycleState  model.KeyLifeCycleState
	}{
		{1, 1, model.KeyVersionUsable, model.KeyLifeCycleCompromised},
		{1, 2, model.KeyVersionUsable, model.KeyLifeCyclePreActivation},
		{2, 1, model.KeyVersionResealing, model.KeyLifeCycleActive},
		{2, 3, model.KeyVersionResealing, model.KeyLifeCycleActive},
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
			TenantID:       tenant.ID,
			KeyID:          key.ID,
			LifeCycleState: model.KeyLifeCycleCompromised,
		})

		// then
		assert.NoError(t, err)
		require.Len(t, result.KeyVersions, 1)
		assert.Equal(t, model.KeyLifeCycleCompromised, result.KeyVersions[0].LifeCycleState)
	})

	t.Run("should get the latest keyversion based on the lifecycle state filter", func(t *testing.T) {
		// when
		result, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID:       tenant.ID,
			KeyID:          key.ID,
			LifeCycleState: model.KeyLifeCycleActive,
			OrderBy:        []store.KeyVersionOrder{store.KeyVersionOrderVersionDesc, store.KeyVersionOrderRevisionDesc},
			Limit:          1,
		})

		// then
		assert.NoError(t, err)
		require.Len(t, result.KeyVersions, 1)
		assert.Equal(t, model.KeyLifeCycleActive, result.KeyVersions[0].LifeCycleState)
		assert.Equal(t, 2, result.KeyVersions[0].Version)
		assert.Equal(t, 3, result.KeyVersions[0].Revision)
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

	t.Run("should fetch all keyversion which are not destroyfailed", func(t *testing.T) {
		// given
		// when
		kvs, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID:              tenant.ID,
			KeyID:                 key.ID,
			NotInProcessingStates: []model.KeyVersionProcessingState{model.KeyVersionDestroyFailed},
		})

		// then
		assert.NoError(t, err)
		assert.Len(t, kvs.KeyVersions, 4)
		for _, kv := range kvs.KeyVersions {
			assert.NotEqual(t, model.KeyVersionDestroyFailed, kv.ProcessingState)
		}
	})

	t.Run("should fetch all keyversion which are not usable", func(t *testing.T) {
		// given
		// when
		kvs, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID:              tenant.ID,
			KeyID:                 key.ID,
			NotInProcessingStates: []model.KeyVersionProcessingState{model.KeyVersionUsable},
		})

		// then
		assert.NoError(t, err)
		assert.Len(t, kvs.KeyVersions, 2)
		for _, kv := range kvs.KeyVersions {
			assert.NotEqual(t, model.KeyVersionUsable, kv.ProcessingState)
		}
	})

	t.Run("should fetch all keyversion which are not usable,resealing", func(t *testing.T) {
		// given
		// when
		kvs, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID:              tenant.ID,
			KeyID:                 key.ID,
			NotInProcessingStates: []model.KeyVersionProcessingState{model.KeyVersionUsable, model.KeyVersionResealing},
		})

		// then
		assert.NoError(t, err)
		assert.Empty(t, kvs.KeyVersions)
	})

	t.Run("should fetch all keyversion which are not usable and lifeCycleState active", func(t *testing.T) {
		// given
		// when
		kvs, err := kvStore.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
			TenantID:              tenant.ID,
			KeyID:                 key.ID,
			NotInProcessingStates: []model.KeyVersionProcessingState{model.KeyVersionUsable},
			LifeCycleState:        model.KeyLifeCycleActive,
		})

		// then
		assert.NoError(t, err)
		assert.Len(t, kvs.KeyVersions, 2)
		for _, kv := range kvs.KeyVersions {
			assert.Equal(t, model.KeyVersionResealing, kv.ProcessingState)
			assert.Equal(t, model.KeyLifeCycleActive, kv.LifeCycleState)
		}
	})
}

func TestListStaleKeyVersions(t *testing.T) {
	ctx := t.Context()
	db, err := sql.Open("postgres", pgConnStr)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	require.NoError(t, storesql.Migrate(ctx, db, storesql.Root))
	kvStore := storesql.NewKeyVersionStore(db)
	keyStore := storesql.NewKeyStore(db)
	tenantStore := storesql.NewTenantStore(db)

	createVersion := func(t *testing.T, kv model.KeyVersion) {
		t.Helper()
		_, err := kvStore.CreateKeyVersion(ctx, store.CreateKeyVersionQuery{KeyVersion: kv})
		require.NoError(t, err)
	}

	t.Run("should select stale usable revisions", func(t *testing.T) {
		tts := []struct {
			name         string
			parentState  model.KeyLifeCycleState
			keyState     model.KeyLifeCycleState
			versions     func(parent, child model.KeyVersion) []model.KeyVersion
			wantRevision int
		}{
			{
				name:         "newer usable parent version exists",
				wantRevision: 1,
			},
			{
				name:        "pre-activation parent",
				parentState: model.KeyLifeCyclePreActivation,
			},
			{
				name:        "suspended parent",
				parentState: model.KeyLifeCycleSuspended,
			},
			{
				name:        "deactivated parent",
				parentState: model.KeyLifeCycleDeactivated,
			},
			{
				name:        "compromised parent",
				parentState: model.KeyLifeCycleCompromised,
			},
			{
				name:        "destroyed parent",
				parentState: model.KeyLifeCycleDestroyed,
			},
			{
				name:     "pre-activation key",
				keyState: model.KeyLifeCyclePreActivation,
			},
			{
				name:         "suspended key",
				keyState:     model.KeyLifeCycleSuspended,
				wantRevision: 1,
			},
			{
				name:         "deactivated key",
				keyState:     model.KeyLifeCycleDeactivated,
				wantRevision: 1,
			},
			{
				name:         "compromised key",
				keyState:     model.KeyLifeCycleCompromised,
				wantRevision: 1,
			},
			{
				name: "parent version lifecycle does not affect eligibility",
				versions: func(parent, child model.KeyVersion) []model.KeyVersion {
					parent.LifeCycleState = model.KeyLifeCycleDeactivated
					return []model.KeyVersion{parent, child}
				},
				wantRevision: 1,
			},
			{
				name: "already sealed under latest parent version",
				versions: func(parent, child model.KeyVersion) []model.KeyVersion {
					child.ParentKeyVersion = &parent.Version
					return []model.KeyVersion{parent, child}
				},
			},
			{
				name: "newer parent revision alone does not make child stale",
				versions: func(parent, child model.KeyVersion) []model.KeyVersion {
					parent.Version = 1
					parent.Revision = 2
					return []model.KeyVersion{parent, child}
				},
			},
			{
				name: "newer parent version is not usable",
				versions: func(parent, child model.KeyVersion) []model.KeyVersion {
					parent.ProcessingState = model.KeyVersionActivating
					return []model.KeyVersion{parent, child}
				},
			},
			{
				name: "no parent reference",
				versions: func(parent, child model.KeyVersion) []model.KeyVersion {
					child.ParentKeyID = nil
					child.ParentKeyVersion = nil
					return []model.KeyVersion{parent, child}
				},
			},
			{
				name:     "destroyed key",
				keyState: model.KeyLifeCycleDestroyed,
			},
			{
				name: "destroyed key version",
				versions: func(parent, child model.KeyVersion) []model.KeyVersion {
					child.LifeCycleState = model.KeyLifeCycleDestroyed
					return []model.KeyVersion{parent, child}
				},
			},
			{
				name: "resealing key version",
				versions: func(parent, child model.KeyVersion) []model.KeyVersion {
					child.ProcessingState = model.KeyVersionResealing
					return []model.KeyVersion{parent, child}
				},
			},
			{
				name: "activating key version",
				versions: func(parent, child model.KeyVersion) []model.KeyVersion {
					child.ProcessingState = model.KeyVersionActivating
					return []model.KeyVersion{parent, child}
				},
			},
			{
				name: "only highest usable revision is returned",
				versions: func(parent, child model.KeyVersion) []model.KeyVersion {
					newer := child
					newer.Revision = 2
					return []model.KeyVersion{parent, child, newer}
				},
				wantRevision: 2,
			},
			{
				name: "newer non-usable revision does not hide stale usable revision",
				versions: func(parent, child model.KeyVersion) []model.KeyVersion {
					newer := child
					newer.Revision = 2
					newer.ProcessingState = model.KeyVersionResealing
					newer.ParentKeyVersion = &parent.Version
					return []model.KeyVersion{parent, child, newer}
				},
				wantRevision: 1,
			},
			{
				name: "newer up-to-date usable revision hides stale revision",
				versions: func(parent, child model.KeyVersion) []model.KeyVersion {
					newer := child
					newer.Revision = 2
					newer.ParentKeyVersion = &parent.Version
					return []model.KeyVersion{parent, child, newer}
				},
			},
		}

		for _, tt := range tts {
			t.Run(tt.name, func(t *testing.T) {
				// given
				tenant := createTenant(t, tenantStore)
				parent := model.NewKey(tenant.ID, "parent", "K1", nil, "root", nil)
				parent.LifeCycleState = model.KeyLifeCycleActive
				if tt.parentState != "" {
					parent.LifeCycleState = tt.parentState
				}
				require.NoError(t, keyStore.CreateKey(ctx, parent))
				child := model.NewKey(tenant.ID, "child", "K2", &parent.ID, "root", nil)
				child.LifeCycleState = model.KeyLifeCycleActive
				if tt.keyState != "" {
					child.LifeCycleState = tt.keyState
				}
				require.NoError(t, keyStore.CreateKey(ctx, child))

				oldParent := model.NewKeyVersion(tenant.ID, parent.ID, 1, nil, nil)
				createVersion(t, oldParent)
				newParent := model.NewKeyVersion(tenant.ID, parent.ID, 2, nil, nil)
				childVersion := model.NewKeyVersion(tenant.ID, child.ID, 1, &parent.ID, &oldParent.Version).
					WithLabels(model.Labels{"region": "eu-west-1"})
				versions := []model.KeyVersion{newParent, childVersion}
				if tt.versions != nil {
					versions = tt.versions(newParent, childVersion)
				}
				var expected []model.KeyVersion
				for _, kv := range versions {
					createVersion(t, kv)
					if kv.KeyID == child.ID && kv.Revision == tt.wantRevision {
						expected = append(expected, kv)
					}
				}

				for _, query := range []store.ListStaleKeyVersionsQuery{
					{TenantID: tenant.ID, KeyID: child.ID, Limit: 10},
					{TenantID: tenant.ID, ParentKeyID: parent.ID, Limit: 10},
				} {
					// when
					result, err := kvStore.ListStaleKeyVersions(ctx, query)

					// then
					require.NoError(t, err)
					assert.Equal(t, expected, result.KeyVersions, "query: %+v", query)
				}
			})
		}
	})

	t.Run("should filter order and limit stale versions", func(t *testing.T) {
		// given
		tenant := createTenant(t, tenantStore)
		otherTenant := createTenant(t, tenantStore)
		parent := model.NewKey(tenant.ID, "parent", "K1", nil, "root", nil)
		otherParent := model.NewKey(tenant.ID, "other-parent", "K1", nil, "root", nil)
		first := model.NewKey(tenant.ID, "first", "K2", &parent.ID, "root", nil)
		second := model.NewKey(tenant.ID, "second", "K2", &parent.ID, "root", nil)
		if first.ID > second.ID {
			first, second = second, first
		}
		unrelated := model.NewKey(tenant.ID, "unrelated", "K2", &otherParent.ID, "root", nil)
		grandchild := model.NewKey(tenant.ID, "grandchild", "K3", &first.ID, "root", nil)
		oldVersion := 1
		firstV1 := model.NewKeyVersion(tenant.ID, first.ID, 1, &parent.ID, &oldVersion)
		firstV2 := model.NewKeyVersion(tenant.ID, first.ID, 2, &parent.ID, &oldVersion)
		secondV1 := model.NewKeyVersion(tenant.ID, second.ID, 1, &parent.ID, &oldVersion)

		for _, key := range []model.Key{parent, otherParent, first, second, unrelated, grandchild} {
			key.LifeCycleState = model.KeyLifeCycleActive
			require.NoError(t, keyStore.CreateKey(ctx, key))
		}
		for _, kv := range []model.KeyVersion{
			model.NewKeyVersion(tenant.ID, parent.ID, 1, nil, nil),
			model.NewKeyVersion(tenant.ID, parent.ID, 2, nil, nil),
			model.NewKeyVersion(tenant.ID, otherParent.ID, 1, nil, nil),
			model.NewKeyVersion(tenant.ID, otherParent.ID, 2, nil, nil),
			secondV1, firstV2, firstV1,
			model.NewKeyVersion(tenant.ID, unrelated.ID, 1, &otherParent.ID, &oldVersion),
			model.NewKeyVersion(tenant.ID, grandchild.ID, 1, &first.ID, &oldVersion),
		} {
			createVersion(t, kv)
		}

		tts := []struct {
			name     string
			query    store.ListStaleKeyVersionsQuery
			expected []model.KeyVersion
		}{
			{
				name:     "key filter returns each material version",
				query:    store.ListStaleKeyVersionsQuery{TenantID: tenant.ID, KeyID: first.ID, Limit: 10},
				expected: []model.KeyVersion{firstV1, firstV2},
			},
			{
				name:     "parent filter returns only immediate children ordered by key and version",
				query:    store.ListStaleKeyVersionsQuery{TenantID: tenant.ID, ParentKeyID: parent.ID, Limit: 10},
				expected: []model.KeyVersion{firstV1, firstV2, secondV1},
			},
			{
				name:     "matching key and parent filters",
				query:    store.ListStaleKeyVersionsQuery{TenantID: tenant.ID, KeyID: first.ID, ParentKeyID: parent.ID, Limit: 10},
				expected: []model.KeyVersion{firstV1, firstV2},
			},
			{
				name:  "mismatched key and parent filters",
				query: store.ListStaleKeyVersionsQuery{TenantID: tenant.ID, KeyID: first.ID, ParentKeyID: otherParent.ID, Limit: 10},
			},
			{
				name:     "limit applies after ordering",
				query:    store.ListStaleKeyVersionsQuery{TenantID: tenant.ID, ParentKeyID: parent.ID, Limit: 1},
				expected: []model.KeyVersion{firstV1},
			},
			{
				name:  "unknown key",
				query: store.ListStaleKeyVersionsQuery{TenantID: tenant.ID, KeyID: uuid.New().String(), Limit: 10},
			},
			{
				name:  "unknown parent",
				query: store.ListStaleKeyVersionsQuery{TenantID: tenant.ID, ParentKeyID: uuid.New().String(), Limit: 10},
			},
			{
				name:  "key belongs to another tenant",
				query: store.ListStaleKeyVersionsQuery{TenantID: otherTenant.ID, KeyID: first.ID, Limit: 10},
			},
			{
				name:  "parent belongs to another tenant",
				query: store.ListStaleKeyVersionsQuery{TenantID: otherTenant.ID, ParentKeyID: parent.ID, Limit: 10},
			},
			{
				name:  "unknown tenant",
				query: store.ListStaleKeyVersionsQuery{TenantID: uuid.New().String(), ParentKeyID: parent.ID, Limit: 10},
			},
		}
		for _, tt := range tts {
			t.Run(tt.name, func(t *testing.T) {
				// when
				result, err := kvStore.ListStaleKeyVersions(ctx, tt.query)

				// then
				require.NoError(t, err)
				assert.Equal(t, tt.expected, result.KeyVersions)
			})
		}
	})

	t.Run("should reject invalid queries", func(t *testing.T) {
		id := uuid.New().String()
		tts := []struct {
			name  string
			query store.ListStaleKeyVersionsQuery
		}{
			{
				name:  "missing tenant",
				query: store.ListStaleKeyVersionsQuery{KeyID: id, Limit: 1},
			},
			{
				name:  "missing key and parent filters",
				query: store.ListStaleKeyVersionsQuery{TenantID: id, Limit: 1},
			},
			{
				name:  "zero limit",
				query: store.ListStaleKeyVersionsQuery{TenantID: id, KeyID: id},
			},
			{
				name:  "negative limit",
				query: store.ListStaleKeyVersionsQuery{TenantID: id, ParentKeyID: id, Limit: -1},
			},
		}
		for _, tt := range tts {
			t.Run(tt.name, func(t *testing.T) {
				result, err := kvStore.ListStaleKeyVersions(ctx, tt.query)
				assert.ErrorIs(t, err, store.ErrKeyVersionQueryInvalid)
				assert.Empty(t, result.KeyVersions)
			})
		}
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
			ToProcessingState:   model.KeyVersionResealing,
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
		assert.Equal(t, model.KeyVersionResealing, result.KeyVersions[0].ProcessingState)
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
					ToProcessingState:   model.KeyVersionResealing,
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
					ToProcessingState:   model.KeyVersionResealing,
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
					ToProcessingState:   model.KeyVersionResealing,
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
					ToProcessingState:   model.KeyVersionResealing,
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
					ToProcessingState:   model.KeyVersionResealing,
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
					ToProcessingState:   model.KeyVersionResealing,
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
					ToProcessingState:   model.KeyVersionResealing,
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
					ToProcessingState:   model.KeyVersionResealing,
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
					ToProcessingState:   model.KeyVersionResealing,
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
					ToProcessingState:   model.KeyVersionResealing,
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
					ToProcessingState:  model.KeyVersionResealing,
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
					ToProcessingState:   model.KeyVersionResealing,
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
					ToProcessingState:   model.KeyVersionResealing,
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
