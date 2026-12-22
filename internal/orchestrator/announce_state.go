package orchestrator

import (
	"github.com/openkcm/krypton/pkg/model"
)

type announceState struct {
	state  model.KeyProcessingStatus
	errMsg string
}

func newAnnounceState() *announceState {
	return &announceState{}
}

func (m *announceState) withState(state model.KeyProcessingStatus) *announceState {
	m.state = state
	return m
}

func (m *announceState) withErrorMessage(msg string) *announceState {
	m.errMsg = msg
	return m
}

func (m *announceState) isTerminalState() bool {
	if m == nil {
		return false
	}
	return m.state != "" || m.errMsg != ""
}
