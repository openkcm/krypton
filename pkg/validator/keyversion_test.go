package validator_test

import (
	"testing"
	"uuid"

	"github.com/stretchr/testify/assert"

	"github.com/openkcm/krypton/internal/keylifecycle"
	"github.com/openkcm/krypton/pkg/model"
	"github.com/openkcm/krypton/pkg/validator"
)

func TestValidateUpsertKeyVersionRequest(t *testing.T) {
	baseValid := validator.UpsertKeyVersionInput{
		TenantID:         uuid.New().String(),
		KeyID:            uuid.New().String(),
		Version:          1,
		Revision:         1,
		ParentKeyID:      uuid.New().String(),
		ParentKeyVersion: 1,
		LifeCycleState:   string(model.KeyLifeCycleActive),
		ProcessingState:  string(model.KeyVersionUsable),
	}

	withField := func(mut func(*validator.UpsertKeyVersionInput)) validator.UpsertKeyVersionInput {
		in := baseValid
		mut(&in)
		return in
	}

	tts := []struct {
		name   string
		input  validator.UpsertKeyVersionInput
		expErr error
	}{
		{
			name:   "valid input",
			input:  baseValid,
			expErr: nil,
		},
		{
			name:   "valid input without parent",
			input:  withField(func(in *validator.UpsertKeyVersionInput) { in.ParentKeyID = ""; in.ParentKeyVersion = 0 }),
			expErr: nil,
		},
		{
			name:   "invalid tenantID",
			input:  withField(func(in *validator.UpsertKeyVersionInput) { in.TenantID = "not-a-uuid" }),
			expErr: validator.ErrInvalidTenantID,
		},
		{
			name:   "empty tenantID",
			input:  withField(func(in *validator.UpsertKeyVersionInput) { in.TenantID = "" }),
			expErr: validator.ErrInvalidTenantID,
		},
		{
			name:   "invalid keyID",
			input:  withField(func(in *validator.UpsertKeyVersionInput) { in.KeyID = "not-a-uuid" }),
			expErr: validator.ErrInvalidKeyID,
		},
		{
			name:   "empty keyID",
			input:  withField(func(in *validator.UpsertKeyVersionInput) { in.KeyID = "" }),
			expErr: validator.ErrInvalidKeyID,
		},
		{
			name:   "zero version",
			input:  withField(func(in *validator.UpsertKeyVersionInput) { in.Version = 0 }),
			expErr: validator.ErrInvalidVersion,
		},
		{
			name:   "negative version",
			input:  withField(func(in *validator.UpsertKeyVersionInput) { in.Version = -1 }),
			expErr: validator.ErrInvalidVersion,
		},
		{
			name:   "zero revision",
			input:  withField(func(in *validator.UpsertKeyVersionInput) { in.Revision = 0 }),
			expErr: validator.ErrInvalidRevision,
		},
		{
			name:   "negative revision",
			input:  withField(func(in *validator.UpsertKeyVersionInput) { in.Revision = -1 }),
			expErr: validator.ErrInvalidRevision,
		},
		{
			name:   "invalid parentKeyID format",
			input:  withField(func(in *validator.UpsertKeyVersionInput) { in.ParentKeyID = "not-a-uuid" }),
			expErr: validator.ErrInvalidParentKeyID,
		},
		{
			name:   "negative parentKeyVersion",
			input:  withField(func(in *validator.UpsertKeyVersionInput) { in.ParentKeyVersion = -1 }),
			expErr: validator.ErrInvalidParentKeyVersion,
		},
		{
			name:   "zero parentKeyVersion is valid",
			input:  withField(func(in *validator.UpsertKeyVersionInput) { in.ParentKeyVersion = 0 }),
			expErr: nil,
		},
		{
			name:   "unknown lifecycle state",
			input:  withField(func(in *validator.UpsertKeyVersionInput) { in.LifeCycleState = "bogus" }),
			expErr: validator.ErrUnknownLifecycleState,
		},
		{
			name:   "empty lifecycle state",
			input:  withField(func(in *validator.UpsertKeyVersionInput) { in.LifeCycleState = "" }),
			expErr: validator.ErrUnknownLifecycleState,
		},
		{
			name:   "unknown processing state",
			input:  withField(func(in *validator.UpsertKeyVersionInput) { in.ProcessingState = "bogus" }),
			expErr: validator.ErrUnknownProcessingState,
		},
		{
			name:   "empty processing state",
			input:  withField(func(in *validator.UpsertKeyVersionInput) { in.ProcessingState = "" }),
			expErr: validator.ErrUnknownProcessingState,
		},
		{
			name:   "valid with pre-activation lifecycle",
			input:  withField(func(in *validator.UpsertKeyVersionInput) { in.LifeCycleState = string(model.KeyLifeCyclePreActivation) }),
			expErr: nil,
		},
		{
			name:   "valid with resealing processing state",
			input:  withField(func(in *validator.UpsertKeyVersionInput) { in.ProcessingState = string(model.KeyVersionResealing) }),
			expErr: nil,
		},
		{
			name:   "valid with activating processing state",
			input:  withField(func(in *validator.UpsertKeyVersionInput) { in.ProcessingState = string(model.KeyVersionActivating) }),
			expErr: nil,
		},
	}

	for _, tt := range tts {
		t.Run(tt.name, func(t *testing.T) {
			// when
			err := validator.ValidateUpsertKeyVersionRequest(tt.input)

			// then
			if tt.expErr == nil {
				assert.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, tt.expErr)
		})
	}
}

func TestValidateResealKeyVersionRequest(t *testing.T) {
	baseValid := validator.ResealKeyVersionInput{
		TenantID:         uuid.New().String(),
		KeyID:            uuid.New().String(),
		Version:          1,
		FromRevision:     1,
		ToRevision:       2,
		ParentKeyID:      uuid.New().String(),
		ParentKeyVersion: 2,
		LifeCycleState:   string(model.KeyLifeCycleActive),
	}

	withField := func(mut func(*validator.ResealKeyVersionInput)) validator.ResealKeyVersionInput {
		in := baseValid
		mut(&in)
		return in
	}

	tts := []struct {
		name   string
		input  validator.ResealKeyVersionInput
		expErr error
	}{
		{
			name:  "valid input",
			input: baseValid,
		},
		{
			name:   "invalid tenantID",
			input:  withField(func(in *validator.ResealKeyVersionInput) { in.TenantID = "not-a-uuid" }),
			expErr: validator.ErrInvalidTenantID,
		},
		{
			name:   "invalid keyID",
			input:  withField(func(in *validator.ResealKeyVersionInput) { in.KeyID = "" }),
			expErr: validator.ErrInvalidKeyID,
		},
		{
			name:   "zero version",
			input:  withField(func(in *validator.ResealKeyVersionInput) { in.Version = 0 }),
			expErr: validator.ErrInvalidVersion,
		},
		{
			name:   "zero from revision",
			input:  withField(func(in *validator.ResealKeyVersionInput) { in.FromRevision = 0; in.ToRevision = 1 }),
			expErr: validator.ErrInvalidRevision,
		},
		{
			name:   "to revision equal to from revision",
			input:  withField(func(in *validator.ResealKeyVersionInput) { in.ToRevision = in.FromRevision }),
			expErr: validator.ErrInvalidToRevision,
		},
		{
			name:   "to revision skips a revision",
			input:  withField(func(in *validator.ResealKeyVersionInput) { in.ToRevision = in.FromRevision + 2 }),
			expErr: validator.ErrInvalidToRevision,
		},
		{
			name:   "empty parentKeyID",
			input:  withField(func(in *validator.ResealKeyVersionInput) { in.ParentKeyID = "" }),
			expErr: validator.ErrInvalidParentKeyID,
		},
		{
			name:   "zero parent version",
			input:  withField(func(in *validator.ResealKeyVersionInput) { in.ParentKeyVersion = 0 }),
			expErr: validator.ErrInvalidResealParentVersion,
		},
		{
			name:  "suspended lifecycle",
			input: withField(func(in *validator.ResealKeyVersionInput) { in.LifeCycleState = string(model.KeyLifeCycleSuspended) }),
		},
		{
			name:  "deactivated lifecycle",
			input: withField(func(in *validator.ResealKeyVersionInput) { in.LifeCycleState = string(model.KeyLifeCycleDeactivated) }),
		},
		{
			name:  "compromised lifecycle",
			input: withField(func(in *validator.ResealKeyVersionInput) { in.LifeCycleState = string(model.KeyLifeCycleCompromised) }),
		},
		{
			name:   "pre-activation lifecycle",
			input:  withField(func(in *validator.ResealKeyVersionInput) { in.LifeCycleState = string(model.KeyLifeCyclePreActivation) }),
			expErr: keylifecycle.ErrOperationNotAllowedInState,
		},
		{
			name:   "destroyed lifecycle",
			input:  withField(func(in *validator.ResealKeyVersionInput) { in.LifeCycleState = string(model.KeyLifeCycleDestroyed) }),
			expErr: keylifecycle.ErrOperationNotAllowedInState,
		},
		{
			name:   "unknown lifecycle",
			input:  withField(func(in *validator.ResealKeyVersionInput) { in.LifeCycleState = "bogus" }),
			expErr: keylifecycle.ErrOperationNotAllowedInState,
		},
	}

	for _, tt := range tts {
		t.Run(tt.name, func(t *testing.T) {
			// when
			err := validator.ValidateResealKeyVersionRequest(tt.input)

			// then
			if tt.expErr == nil {
				assert.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, tt.expErr)
		})
	}
}
