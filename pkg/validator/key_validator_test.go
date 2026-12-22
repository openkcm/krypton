package validator_test

import (
	"context"
	"errors"
	"testing"
	"uuid"

	"github.com/stretchr/testify/assert"

	"github.com/openkcm/krypton/internal/config"
	"github.com/openkcm/krypton/internal/keylifecycle"
	"github.com/openkcm/krypton/internal/spec"
	"github.com/openkcm/krypton/pkg/model"
	"github.com/openkcm/krypton/pkg/store"
	"github.com/openkcm/krypton/pkg/validator"
)

var (
	validUUID   = uuid.New().String()
	invalidUUID = "invalid-uuid"
)

type stubTenantStore struct {
	store.Tenant

	getTenant func(ctx context.Context, q store.GetTenantQuery) (store.GetTenantResult, error)
}

func (s *stubTenantStore) GetTenant(ctx context.Context, q store.GetTenantQuery) (store.GetTenantResult, error) {
	return s.getTenant(ctx, q)
}

type stubKeyStore struct {
	store.Key

	getParentKeys func(ctx context.Context, query store.GetParentKeysQuery) (store.GetParentKeysResult, error)
	getKeyByID    func(ctx context.Context, id, tenantID string) (*model.Key, error)
	getKey        func(ctx context.Context, query store.GetKeyQuery) (store.GetKeyResult, error)
}

func (s *stubKeyStore) GetParentKeys(ctx context.Context, query store.GetParentKeysQuery) (store.GetParentKeysResult, error) {
	return s.getParentKeys(ctx, query)
}

func (s *stubKeyStore) GetKeyByID(ctx context.Context, id, tenantID string) (*model.Key, error) {
	return s.getKeyByID(ctx, id, tenantID)
}

func (s *stubKeyStore) GetKey(ctx context.Context, query store.GetKeyQuery) (store.GetKeyResult, error) {
	if s.getKey != nil {
		return s.getKey(ctx, query)
	}
	return store.GetKeyResult{}, nil
}

func tenantFound() store.Tenant {
	return &stubTenantStore{
		getTenant: func(_ context.Context, _ store.GetTenantQuery) (store.GetTenantResult, error) {
			return store.GetTenantResult{Tenant: model.Tenant{ID: validUUID}}, nil
		},
	}
}

func tenantReturning(err error) store.Tenant {
	return &stubTenantStore{
		getTenant: func(_ context.Context, _ store.GetTenantQuery) (store.GetTenantResult, error) {
			return store.GetTenantResult{}, err
		},
	}
}

func keyStoreReturning(key *model.Key, err error) store.Key {
	return &stubKeyStore{
		getKeyByID: func(_ context.Context, _, _ string) (*model.Key, error) {
			return key, err
		},
		getKey: func(_ context.Context, _ store.GetKeyQuery) (store.GetKeyResult, error) {
			if err != nil {
				return store.GetKeyResult{}, err
			}
			return store.GetKeyResult{Key: *key}, nil
		},
	}
}

func TestValidator_ValidateKeyUpsert(t *testing.T) {
	baseValid := validator.UpsertKeyInput{
		TenantID:       validUUID,
		KeyID:          uuid.New().String(),
		Kind:           "K1",
		Name:           "some-name",
		ManagedBy:      "agent-aws",
		ParentID:       uuid.New().String(),
		LifecycleState: string(model.KeyLifeCyclePreActivation),
	}

	withField := func(mut func(*validator.UpsertKeyInput)) validator.UpsertKeyInput {
		in := baseValid
		mut(&in)
		return in
	}

	tests := []struct {
		name    string
		input   validator.UpsertKeyInput
		wantErr error
	}{
		{
			name:    "invalid tenantID",
			input:   withField(func(in *validator.UpsertKeyInput) { in.TenantID = invalidUUID }),
			wantErr: validator.ErrInvalidTenantID,
		},
		{
			name:    "invalid keyID",
			input:   withField(func(in *validator.UpsertKeyInput) { in.KeyID = invalidUUID }),
			wantErr: validator.ErrInvalidKeyID,
		},
		{
			name:    "empty kind",
			input:   withField(func(in *validator.UpsertKeyInput) { in.Kind = "" }),
			wantErr: validator.ErrEmptyKeyKind,
		},
		{
			name:    "empty name",
			input:   withField(func(in *validator.UpsertKeyInput) { in.Name = "" }),
			wantErr: validator.ErrEmptyName,
		},
		{
			name:    "empty managed_by",
			input:   withField(func(in *validator.UpsertKeyInput) { in.ManagedBy = "" }),
			wantErr: validator.ErrEmptyManagedBy,
		},
		{
			name:    "invalid parent_id",
			input:   withField(func(in *validator.UpsertKeyInput) { in.ParentID = invalidUUID }),
			wantErr: validator.ErrInvalidParentID,
		},
		{
			name:    "empty parent_id",
			input:   withField(func(in *validator.UpsertKeyInput) { in.ParentID = "" }),
			wantErr: validator.ErrInvalidParentID,
		},
		{
			name:    "empty lifecycle_state",
			input:   withField(func(in *validator.UpsertKeyInput) { in.LifecycleState = "" }),
			wantErr: validator.ErrEmptyLifecycleState,
		},
		{
			name:    "unknown lifecycle_state",
			input:   withField(func(in *validator.UpsertKeyInput) { in.LifecycleState = "bogus" }),
			wantErr: validator.ErrUnknownLifecycleState,
		},
		{
			name:    "valid with pre-activation",
			input:   baseValid,
			wantErr: nil,
		},
		{
			name:    "valid with active",
			input:   withField(func(in *validator.UpsertKeyInput) { in.LifecycleState = string(model.KeyLifeCycleActive) }),
			wantErr: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validator.ValidateKeyUpsert(tc.input)
			if tc.wantErr == nil {
				assert.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, tc.wantErr)
		})
	}
}

func TestValidator_ValidateKeyRequest(t *testing.T) {
	tests := []struct {
		name    string
		input   validator.KeyIdentifierInput
		wantErr error
	}{
		{
			name:    "invalid tenantID",
			input:   validator.KeyIdentifierInput{TenantID: invalidUUID, ID: validUUID},
			wantErr: validator.ErrInvalidTenantID,
		},
		{
			name:    "empty tenantID",
			input:   validator.KeyIdentifierInput{TenantID: "", ID: validUUID},
			wantErr: validator.ErrInvalidTenantID,
		},
		{
			name:    "invalid keyID",
			input:   validator.KeyIdentifierInput{TenantID: validUUID, ID: invalidUUID},
			wantErr: validator.ErrInvalidKeyID,
		},
		{
			name:    "empty keyID and empty name",
			input:   validator.KeyIdentifierInput{TenantID: validUUID, ID: "", Name: ""},
			wantErr: validator.ErrInvalidKeyID,
		},
		{
			name:    "valid keyID",
			input:   validator.KeyIdentifierInput{TenantID: validUUID, ID: validUUID},
			wantErr: nil,
		},
		{
			name:    "name only",
			input:   validator.KeyIdentifierInput{TenantID: validUUID, Name: "my-key"},
			wantErr: nil,
		},
		{
			name:    "both keyID and name valid",
			input:   validator.KeyIdentifierInput{TenantID: validUUID, ID: validUUID, Name: "my-key"},
			wantErr: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validator.ValidateKeyRequest(tc.input)
			if tc.wantErr == nil {
				assert.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, tc.wantErr)
		})
	}
}

func TestValidator_ValidateKeyAnnounceRequest(t *testing.T) {
	cfg := config.RootConfig{
		Segment: spec.HierarchySegment{StartKind: "K0", EndKind: "K1"},
		Hierarchy: spec.KeyHierarchy{
			Name: "test-hierarchy",
			KeySpecs: []spec.KeySpec{
				{Kind: "K0", Role: spec.KeyRoleRoot},
				{
					Kind: "K1",
					Role: spec.KeyRoleKek,
					LabelsSpec: spec.LabelsSpec{
						Requirements: map[string]spec.LabelRequirement{"env": {IsRequired: true}},
					},
				},
				{Kind: "K2", Role: spec.KeyRoleDek, LabelsSpec: spec.LabelsSpec{AllowUserLabels: true}},
			},
		},
		Topology: spec.Topology{
			Segments: []spec.TopologySegment{
				{
					Name:    "agent-aws",
					Segment: spec.HierarchySegment{StartKind: "K2", EndKind: "K2"},
					KeyBindings: map[string]spec.KeyBinding{
						"K2": {LabelsSpec: &spec.LabelsSpec{
							Requirements: map[string]spec.LabelRequirement{
								"accountId": {
									IsRequired: true,
									Validator: &spec.LabelValidator{
										Type:   spec.ValidatorTypeRegex,
										Params: map[string]string{spec.ValidatorTypeRegexKey: "^aws-"},
									},
								},
							},
						}},
					},
				},
				{
					Name:    "agent-eu",
					Segment: spec.HierarchySegment{StartKind: "K2", EndKind: "K2"},
				},
			},
		},
	}

	baseValid := validator.AnnounceInput{
		TenantID: validUUID,
		KeyKind:  "K0",
		Name:     "some-name",
	}

	withField := func(mut func(*validator.AnnounceInput)) validator.AnnounceInput {
		in := baseValid
		mut(&in)
		return in
	}

	tests := []struct {
		name    string
		input   validator.AnnounceInput
		wantErr error
	}{
		{
			name:    "invalid tenantID",
			input:   withField(func(in *validator.AnnounceInput) { in.TenantID = invalidUUID }),
			wantErr: validator.ErrInvalidTenantID,
		},
		{
			name:    "empty name",
			input:   withField(func(in *validator.AnnounceInput) { in.Name = "" }),
			wantErr: validator.ErrEmptyName,
		},
		{
			name:    "empty key kind",
			input:   withField(func(in *validator.AnnounceInput) { in.KeyKind = "" }),
			wantErr: validator.ErrEmptyKeyKind,
		},
		{
			name:    "target not in topology",
			input:   withField(func(in *validator.AnnounceInput) { in.TargetName = "unknown" }),
			wantErr: validator.ErrTargetNotInTopology,
		},
		{
			name: "target does not manage key kind",
			input: withField(func(in *validator.AnnounceInput) {
				in.TargetName = "agent-aws"
				in.KeyKind = "K0"
			}),
			wantErr: validator.ErrTargetDoesNotManageKeyKind,
		},
		{
			name:    "key kind outside default segment",
			input:   withField(func(in *validator.AnnounceInput) { in.KeyKind = "K2" }),
			wantErr: validator.ErrTargetDoesNotManageKeyKind,
		},
		{
			name:    "valid in default segment",
			input:   baseValid,
			wantErr: nil,
		},
		{
			name: "valid via target",
			input: withField(func(in *validator.AnnounceInput) {
				in.TargetName = "agent-aws"
				in.KeyKind = "K2"
				in.Labels = model.Labels{"accountId": "aws-1"}
			}),
			wantErr: nil,
		},
		{
			name: "root key with hierarchy label",
			input: withField(func(in *validator.AnnounceInput) {
				in.KeyKind = "K1"
				in.Labels = model.Labels{"env": "prod"}
			}),
			wantErr: nil,
		},
		{
			name:    "root key missing hierarchy label",
			input:   withField(func(in *validator.AnnounceInput) { in.KeyKind = "K1" }),
			wantErr: spec.ErrLabelsValidationFailed,
		},
		{
			name: "target key missing node label",
			input: withField(func(in *validator.AnnounceInput) {
				in.TargetName = "agent-aws"
				in.KeyKind = "K2"
			}),
			wantErr: spec.ErrLabelsValidationFailed,
		},
		{
			name: "target key with invalid node label",
			input: withField(func(in *validator.AnnounceInput) {
				in.TargetName = "agent-aws"
				in.KeyKind = "K2"
				in.Labels = model.Labels{"accountId": "gcp-1"}
			}),
			wantErr: spec.ErrLabelValidatorRegexFailed,
		},
		{
			name: "target key with label not allowed by node",
			input: withField(func(in *validator.AnnounceInput) {
				in.TargetName = "agent-aws"
				in.KeyKind = "K2"
				in.Labels = model.Labels{"accountId": "aws-1", "env": "prod"}
			}),
			wantErr: spec.ErrLabelsValidationFailed,
		},
		{
			name: "target without node spec accepts any labels",
			input: withField(func(in *validator.AnnounceInput) {
				in.TargetName = "agent-eu"
				in.KeyKind = "K2"
				in.Labels = model.Labels{"env": "prod"}
			}),
			wantErr: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validator.ValidateKeyAnnounceRequest(tc.input, cfg)
			if tc.wantErr == nil {
				assert.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, tc.wantErr)
		})
	}
}

func TestValidator_ValidateKeyHierarchy(t *testing.T) {
	errBoom := errors.New("boom")

	hierarchy := spec.KeyHierarchy{
		Name: "test-hierarchy",
		KeySpecs: []spec.KeySpec{
			{Kind: "K0", Role: spec.KeyRoleRoot},
			{Kind: "K1", Role: spec.KeyRoleKek},
			{Kind: "K2", Role: spec.KeyRoleDek},
		},
	}

	tests := []struct {
		name      string
		key       model.Key
		parent    *model.Key
		getKeyErr error
		wantNil   bool
		wantErrIs []error
	}{
		{
			name:      "unknown key kind",
			key:       model.Key{TenantID: validUUID, Kind: "ZZ"},
			wantErrIs: []error{validator.ErrInvalidKeyKind},
		},
		{
			name:    "root without parent",
			key:     model.Key{TenantID: validUUID, Kind: "K0"},
			wantNil: true,
		},
		{
			name:      "root with parent",
			key:       model.Key{TenantID: validUUID, Kind: "K0", ParentID: new("parent-id")},
			wantErrIs: []error{validator.ErrRootKeyParent},
		},
		{
			name:      "non-root without parent",
			key:       model.Key{TenantID: validUUID, Kind: "K1"},
			wantErrIs: []error{validator.ErrNonRootKey},
		},
		{
			name:      "parent not found",
			key:       model.Key{TenantID: validUUID, Kind: "K1", ParentID: new("parent-id")},
			getKeyErr: store.ErrKeyNotFound,
			wantErrIs: []error{validator.ErrInvalidParentKey},
		},
		{
			name:      "generic store error",
			key:       model.Key{TenantID: validUUID, Kind: "K1", ParentID: new("parent-id")},
			getKeyErr: errBoom,
			wantErrIs: []error{errBoom},
		},
		{
			name:      "non-adjacent parent",
			key:       model.Key{TenantID: validUUID, Kind: "K2", ParentID: new("parent-id")},
			parent:    &model.Key{ID: "parent-id", Kind: "K0"},
			wantErrIs: []error{validator.ErrParentKeyAdjacency},
		},
		{
			name:    "valid adjacency",
			key:     model.Key{TenantID: validUUID, Kind: "K1", ParentID: new("parent-id")},
			parent:  &model.Key{ID: "parent-id", Kind: "K0"},
			wantNil: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			keys := keyStoreReturning(tc.parent, tc.getKeyErr)
			step := validator.ValidateKeyHierarchy(tc.key, hierarchy)
			err := step(t.Context(), store.Stores{Tenants: tenantFound(), Keys: keys})

			if tc.wantNil {
				assert.NoError(t, err)
				return
			}
			if !assert.Error(t, err) {
				return
			}
			for _, s := range tc.wantErrIs {
				assert.ErrorIs(t, err, s)
			}
		})
	}
}

func TestValidator_ValidateKeyRotatable(t *testing.T) {
	t.Parallel()
	errBoom := errors.New("boom")

	hierarchy := spec.KeyHierarchy{
		Name: "test-hierarchy",
		KeySpecs: []spec.KeySpec{
			{Kind: "K0", Role: spec.KeyRoleRoot},
			{Kind: "K1", Role: spec.KeyRoleKek},
		},
	}

	tests := []struct {
		name      string
		keyID     string
		keyName   string
		key       *model.Key
		getKeyErr error
		wantNil   bool
		wantErrIs []error
	}{
		// ID-based lookup
		{
			name:      "by ID: key not found",
			keyID:     validUUID,
			getKeyErr: store.ErrKeyNotFound,
			wantErrIs: []error{store.ErrKeyNotFound},
		},
		{
			name:      "by ID: generic store error",
			keyID:     validUUID,
			getKeyErr: errBoom,
			wantErrIs: []error{errBoom},
		},
		{
			name:      "by ID: unknown key kind",
			keyID:     validUUID,
			key:       &model.Key{Kind: "ZZ"},
			wantErrIs: []error{validator.ErrInvalidKeyKind},
		},
		{
			name:      "by ID: root key",
			keyID:     validUUID,
			key:       &model.Key{Kind: "K0"},
			wantErrIs: []error{validator.ErrRootKeyRotation},
		},
		{
			name:    "by ID: non-root key",
			keyID:   validUUID,
			key:     &model.Key{Kind: "K1"},
			wantNil: true,
		},

		// Name-based lookup
		{
			name:      "by name: key not found",
			keyName:   "my-key",
			getKeyErr: store.ErrKeyNotFound,
			wantErrIs: []error{store.ErrKeyNotFound},
		},
		{
			name:      "by name: generic store error",
			keyName:   "my-key",
			getKeyErr: errBoom,
			wantErrIs: []error{errBoom},
		},
		{
			name:      "by name: unknown key kind",
			keyName:   "my-key",
			key:       &model.Key{Kind: "ZZ"},
			wantErrIs: []error{validator.ErrInvalidKeyKind},
		},
		{
			name:      "by name: root key",
			keyName:   "my-key",
			key:       &model.Key{Kind: "K0"},
			wantErrIs: []error{validator.ErrRootKeyRotation},
		},
		{
			name:    "by name: non-root key",
			keyName: "my-key",
			key:     &model.Key{Kind: "K1"},
			wantNil: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			keys := keyStoreReturning(tc.key, tc.getKeyErr)
			step := validator.ValidateKeyRotatable(validUUID, tc.keyID, tc.keyName, hierarchy)
			err := step(t.Context(), store.Stores{Tenants: tenantFound(), Keys: keys})

			if tc.wantNil {
				assert.NoError(t, err)
				return
			}
			if !assert.Error(t, err) {
				return
			}
			for _, s := range tc.wantErrIs {
				assert.ErrorIs(t, err, s)
			}
		})
	}
}

// stubKeyVersionStore implements only ListKeyVersions; other methods panic.
type stubKeyVersionStore struct {
	store.KeyVersion

	listKeyVersions func(ctx context.Context, q store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error)
}

func (s *stubKeyVersionStore) ListKeyVersions(ctx context.Context, q store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
	return s.listKeyVersions(ctx, q)
}

func TestValidator_ValidateKeyHasMaterial(t *testing.T) {
	t.Parallel()
	errBoom := errors.New("boom")

	tests := []struct {
		name                  string
		keyID                 string
		keyName               string
		versions              []model.KeyVersion
		listErr               error
		getKeyErr             error
		wantErr               error
		wantGetKeyCalled      bool
		wantListVersionsKeyID string
	}{
		// ID-based lookup
		{
			name:                  "by ID: has material",
			keyID:                 "key-id",
			versions:              []model.KeyVersion{{Version: 1, ProcessingState: model.KeyVersionUsable}},
			wantGetKeyCalled:      false,
			wantListVersionsKeyID: "key-id",
		},
		{
			name:                  "by ID: no material",
			keyID:                 "key-id",
			wantErr:               validator.ErrNoKeyMaterial,
			wantGetKeyCalled:      false,
			wantListVersionsKeyID: "key-id",
		},
		{
			name:                  "by ID: list error",
			keyID:                 "key-id",
			listErr:               errBoom,
			wantErr:               errBoom,
			wantGetKeyCalled:      false,
			wantListVersionsKeyID: "key-id",
		},

		// Name-based lookup
		{
			name:                  "by name: has material",
			keyName:               "my-key",
			versions:              []model.KeyVersion{{Version: 1, ProcessingState: model.KeyVersionUsable}},
			wantGetKeyCalled:      true,
			wantListVersionsKeyID: "resolved-id",
		},
		{
			name:                  "by name: get key error",
			keyName:               "my-key",
			getKeyErr:             store.ErrKeyNotFound,
			wantErr:               store.ErrKeyNotFound,
			wantGetKeyCalled:      true,
			wantListVersionsKeyID: "",
		},
		{
			name:                  "by name: no material",
			keyName:               "my-key",
			versions:              []model.KeyVersion{},
			wantErr:               validator.ErrNoKeyMaterial,
			wantGetKeyCalled:      true,
			wantListVersionsKeyID: "resolved-id",
		},

		// Both ID and name
		{
			name:                  "both: ID takes precedence",
			keyID:                 "key-id",
			keyName:               "my-key",
			versions:              []model.KeyVersion{{Version: 1, ProcessingState: model.KeyVersionUsable}},
			wantGetKeyCalled:      false,
			wantListVersionsKeyID: "key-id",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var (
				getKeyCalled      bool
				listVersionsQuery store.ListKeyVersionsQuery
			)

			keys := &stubKeyStore{
				getKey: func(_ context.Context, _ store.GetKeyQuery) (store.GetKeyResult, error) {
					getKeyCalled = true
					if tc.getKeyErr != nil {
						return store.GetKeyResult{}, tc.getKeyErr
					}
					return store.GetKeyResult{Key: model.Key{ID: "resolved-id"}}, nil
				},
			}

			versions := &stubKeyVersionStore{
				listKeyVersions: func(_ context.Context, q store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
					listVersionsQuery = q
					return store.ListKeyVersionsResult{KeyVersions: tc.versions}, tc.listErr
				},
			}

			step := validator.ValidateKeyHasMaterial(validUUID, tc.keyID, tc.keyName)
			err := step(t.Context(), store.Stores{
				Tenants:     tenantFound(),
				Keys:        keys,
				KeyVersions: versions,
			})

			// Verify GetKey was called only when needed
			assert.Equal(t, tc.wantGetKeyCalled, getKeyCalled, "GetKey call mismatch")

			// Verify correct key ID was used for ListKeyVersions
			if tc.wantListVersionsKeyID != "" {
				assert.Equal(t, tc.wantListVersionsKeyID, listVersionsQuery.KeyID, "ListKeyVersions KeyID mismatch")
			}

			if tc.wantErr != nil {
				assert.ErrorIs(t, err, tc.wantErr)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestValidator_ValidateTenant(t *testing.T) {
	errBoom := errors.New("boom")

	tests := []struct {
		name         string
		tenants      store.Tenant
		wantNil      bool
		wantErrIs    []error
		wantErrIsNot []error
	}{
		{
			name:    "tenant found",
			tenants: tenantFound(),
			wantNil: true,
		},
		{
			name:      "tenant not found",
			tenants:   tenantReturning(store.ErrTenantNotFound),
			wantErrIs: []error{store.ErrTenantNotFound},
		},
		{
			name:         "generic store error",
			tenants:      tenantReturning(errBoom),
			wantErrIs:    []error{errBoom},
			wantErrIsNot: []error{store.ErrTenantNotFound},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			step := validator.ValidateTenant(validUUID)
			err := step(t.Context(), store.Stores{Tenants: tc.tenants, Keys: &stubKeyStore{}})

			if tc.wantNil {
				assert.NoError(t, err)
				return
			}
			if !assert.Error(t, err) {
				return
			}
			for _, s := range tc.wantErrIs {
				assert.ErrorIs(t, err, s)
			}
			for _, s := range tc.wantErrIsNot {
				assert.NotErrorIs(t, err, s, "unexpected: err matches %v", s)
			}
		})
	}
}

func TestValidator_ValidateTransition(t *testing.T) {
	errBoom := errors.New("boom")

	tests := []struct {
		name         string
		key          *model.Key
		getKeyErr    error
		wantNil      bool
		wantErrIs    []error
		wantErrIsNot []error
	}{
		{
			name:      "key not found",
			getKeyErr: store.ErrKeyNotFound,
			wantErrIs: []error{store.ErrKeyNotFound},
		},
		{
			name:         "generic store error",
			getKeyErr:    errBoom,
			wantErrIs:    []error{errBoom},
			wantErrIsNot: []error{store.ErrKeyNotFound},
		},
		{
			name: "invalid transition",
			key: &model.Key{
				ID:             validUUID,
				LifeCycleState: model.KeyLifeCycleDestroyed,
			},
			wantErrIs: []error{keylifecycle.ErrInvalidKeyStateTransition},
		},
		{
			name: "valid transition",
			key: &model.Key{
				ID:             validUUID,
				LifeCycleState: model.KeyLifeCyclePreActivation,
			},
			wantNil: true,
		},
		{
			name: "no-op due to unchanged lifecycle state",
			key: &model.Key{
				ID:             validUUID,
				LifeCycleState: model.KeyLifeCycleActive,
			},
			wantNil: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			keys := keyStoreReturning(tc.key, tc.getKeyErr)
			step := validator.ValidateTransition(validUUID, validUUID, model.KeyLifeCycleActive)
			err := step(t.Context(), store.Stores{Tenants: tenantFound(), Keys: keys})

			if tc.wantNil {
				assert.NoError(t, err)
				return
			}
			if !assert.Error(t, err) {
				return
			}
			for _, s := range tc.wantErrIs {
				assert.ErrorIs(t, err, s)
			}
			for _, s := range tc.wantErrIsNot {
				assert.NotErrorIs(t, err, s, "unexpected: err matches %v", s)
			}
		})
	}
}

func TestValidator_ValidateKeyUsage(t *testing.T) {
	errBoom := errors.New("boom")
	tenantID := uuid.New().String()
	keyID := uuid.New().String()

	tests := []struct {
		name      string
		key       *model.Key
		getKeyErr error
		usage     spec.KeyUsage
		wantErr   error
	}{
		{
			name:      "key not found",
			getKeyErr: store.ErrKeyNotFound,
			usage:     spec.KeyUsageEncrypt,
			wantErr:   store.ErrKeyNotFound,
		},
		{
			name:      "generic store error",
			getKeyErr: errBoom,
			usage:     spec.KeyUsageEncrypt,
			wantErr:   errBoom,
		},
		{
			name: "key processing is not completed",
			key: &model.Key{
				LifeCycleState:     model.KeyLifeCycleActive,
				KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
			},
			usage:   spec.KeyUsageEncrypt,
			wantErr: validator.ErrKeyTransientState,
		},
		{
			name: "usage permitted in lifecycle state",
			key: &model.Key{
				LifeCycleState:     model.KeyLifeCycleActive,
				KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
			},
			usage: spec.KeyUsageEncrypt,
		},
		{
			name: "usage denied in lifecycle state",
			key: &model.Key{
				LifeCycleState:     model.KeyLifeCycleActive,
				KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
			},
			usage:   spec.KeyUsageLink,
			wantErr: keylifecycle.ErrOperationNotAllowedInState,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			keys := &stubKeyStore{
				getKeyByID: func(_ context.Context, id, gotTenantID string) (*model.Key, error) {
					assert.Equal(t, keyID, id)
					assert.Equal(t, tenantID, gotTenantID)
					return tc.key, tc.getKeyErr
				},
			}

			step := validator.ValidateKeyUsage(tenantID, keyID, tc.usage)
			err := step(t.Context(), store.Stores{Keys: keys})

			assert.ErrorIs(t, err, tc.wantErr)
		})
	}
}

func TestValidator_ValidateKeyParents(t *testing.T) {
	t.Parallel()
	errBoom := errors.New("boom")

	target := model.Key{
		ID:                 validUUID,
		Kind:               "K1",
		Name:               "some-name",
		LifeCycleState:     model.KeyLifeCyclePreActivation,
		KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
		ParentID:           new("parent-id"),
	}
	activeCompletedAncestor := model.Key{
		ID:                 "ancestor-id",
		Name:               "ancestor-key",
		Kind:               "K0",
		LifeCycleState:     model.KeyLifeCycleActive,
		KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
	}
	suspendedAncestor := model.Key{
		ID:                 "ancestor-id",
		Name:               "ancestor-key",
		Kind:               "K0",
		LifeCycleState:     model.KeyLifeCycleSuspended,
		KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
	}
	pendingAncestor := model.Key{
		ID:                 "ancestor-id",
		Name:               "ancestor-key",
		Kind:               "K0",
		LifeCycleState:     model.KeyLifeCycleActive,
		KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingPending},
	}

	tests := []struct {
		name      string
		keyID     string
		keyName   string
		parents   []model.Key
		listErr   error
		wantNil   bool
		wantErrIs []error
	}{
		{
			name:      "by ID: key not found",
			keyID:     validUUID,
			listErr:   store.ErrKeyNotFound,
			wantErrIs: []error{store.ErrKeyNotFound},
		},
		{
			name:      "by ID: generic store error",
			keyID:     validUUID,
			listErr:   errBoom,
			wantErrIs: []error{errBoom},
		},
		{
			name:      "by ID: ancestor not active",
			keyID:     validUUID,
			parents:   []model.Key{suspendedAncestor, target},
			wantErrIs: []error{validator.ErrParentKeyTransientState},
		},
		{
			name:      "by ID: ancestor not completed",
			keyID:     validUUID,
			parents:   []model.Key{pendingAncestor, target},
			wantErrIs: []error{validator.ErrParentKeyTransientState},
		},
		{
			name:    "by ID: only target key (root)",
			keyID:   validUUID,
			parents: []model.Key{target},
			wantNil: true,
		},
		{
			name:    "by ID: valid chain",
			keyID:   validUUID,
			parents: []model.Key{activeCompletedAncestor, target},
			wantNil: true,
		},
		{
			name:      "by name: key not found",
			keyName:   "my-key",
			listErr:   store.ErrKeyNotFound,
			wantErrIs: []error{store.ErrKeyNotFound},
		},
		{
			name:    "by name: valid chain",
			keyName: "my-key",
			parents: []model.Key{
				activeCompletedAncestor,
				{
					ID:                 "some-id",
					Name:               "my-key",
					Kind:               "K1",
					LifeCycleState:     model.KeyLifeCyclePreActivation,
					KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
				},
			},
			wantNil: true,
		},
		{
			name:    "by name: ancestor not active",
			keyName: "my-key",
			parents: []model.Key{
				suspendedAncestor,
				{
					ID:                 "some-id",
					Name:               "my-key",
					Kind:               "K1",
					LifeCycleState:     model.KeyLifeCyclePreActivation,
					KeyProcessingState: model.KeyProcessingState{Status: model.KeyProcessingCompleted},
				},
			},
			wantErrIs: []error{validator.ErrParentKeyTransientState},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			keys := &stubKeyStore{
				getParentKeys: func(_ context.Context, _ store.GetParentKeysQuery) (store.GetParentKeysResult, error) {
					if tc.listErr != nil {
						return store.GetParentKeysResult{}, tc.listErr
					}
					return store.GetParentKeysResult{Keys: tc.parents}, nil
				},
			}

			step := validator.ValidateKeyParents(validUUID, tc.keyID, tc.keyName)
			err := step(t.Context(), store.Stores{Tenants: tenantFound(), Keys: keys})

			if tc.wantNil {
				assert.NoError(t, err)
				return
			}
			if !assert.Error(t, err) {
				return
			}
			for _, s := range tc.wantErrIs {
				assert.ErrorIs(t, err, s)
			}
		})
	}
}
