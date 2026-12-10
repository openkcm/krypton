package orchestrator_test

import (
	"testing"

	"github.com/openkcm/orbital"
	"github.com/stretchr/testify/assert"

	"github.com/openkcm/krypton/internal/orchestrator"
)

func TestOrbitalContinue(t *testing.T) {
	// given
	// when
	subj := orchestrator.OrbitalContinue(assert.AnError)

	// then
	resp := applyResponse(t, subj)
	assert.Equal(t, string(orbital.TaskStatusProcessing), resp.Status)
	assert.Positive(t, resp.ReconcileAfterSec)
}

func TestOrbitalFail(t *testing.T) {
	// given
	// when
	subj := orchestrator.OrbitalFail(assert.AnError)

	// then
	resp := applyResponse(t, subj)
	assert.Equal(t, string(orbital.TaskStatusFailed), resp.Status)
	assert.Equal(t, assert.AnError.Error(), resp.ErrorMessage)
	assert.Zero(t, resp.ReconcileAfterSec)
}

func TestOrbitalComplete(t *testing.T) {
	// given
	// when
	subj := orchestrator.OrbitalComplete()

	// then
	resp := applyResponse(t, subj)
	assert.Equal(t, string(orbital.TaskStatusDone), resp.Status)
	assert.Zero(t, resp.ReconcileAfterSec)
}

func TestCheckRollback(t *testing.T) {
	tts := []struct {
		name string
		subj *orchestrator.OrbitalOperatorError
		exp  error
	}{
		{
			name: "successful phase commits",
		},
		{
			name: "intermediate progress commits",
			subj: orchestrator.OrbitalContinue(nil),
		},
		{
			name: "failed attempt rolls back",
			subj: orchestrator.OrbitalContinue(assert.AnError),
			exp:  assert.AnError,
		},
		{
			name: "failed state commits",
			subj: orchestrator.OrbitalFail(assert.AnError),
			exp:  nil,
		},
		{
			name: "completion commits",
			subj: orchestrator.OrbitalComplete(),
			exp:  nil,
		},
	}
	for _, tt := range tts {
		t.Run(tt.name, func(t *testing.T) {
			// when
			actErr := tt.subj.CheckRollback()

			// then
			assert.ErrorIs(t, actErr, tt.exp)
		})
	}
}

func TestApplyDefault(t *testing.T) {
	t.Run("unknown status should update response to processing", func(t *testing.T) {
		// given
		subj := &orchestrator.OrbitalOperatorError{}

		// when
		resp := applyResponse(t, subj)

		// then
		assert.Equal(t, string(orbital.TaskStatusProcessing), resp.Status)
		assert.Positive(t, resp.ReconcileAfterSec)
	})
}
