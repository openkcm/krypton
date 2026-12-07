package orchestrator

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"

	"github.com/openkcm/orbital"

	"github.com/openkcm/krypton/internal/config"
	"github.com/openkcm/krypton/internal/grpcconn"
	"github.com/openkcm/krypton/internal/keyprocessor"
	"github.com/openkcm/krypton/pkg/model"
	"github.com/openkcm/krypton/pkg/store"
)

// TaskHandler executes one transaction phase per invocation.
type TaskHandler struct {
	cfg        HandlerConfig
	rootCfg    *config.RootConfig
	transactor store.Transactor
	registry   *grpcconn.Registry
	manager    *keyprocessor.Manager
}

var _ OrbitalTaskHandler = &TaskHandler{}

func NewTaskHandler(
	handlerCfg HandlerConfig,
	transactor store.Transactor,
	registry *grpcconn.Registry,
	manager *keyprocessor.Manager,
	rootCfg *config.RootConfig,
) *TaskHandler {
	return &TaskHandler{
		cfg:        handlerCfg,
		rootCfg:    rootCfg,
		transactor: transactor,
		registry:   registry,
		manager:    manager,
	}
}

// TaskType implements [OrbitalTaskHandler].
func (m *TaskHandler) TaskType() string {
	return m.cfg.handlerType
}

// Handle implements [OrbitalTaskHandler].
func (m *TaskHandler) Handle(ctx context.Context, req orbital.HandlerRequest, resp *orbital.HandlerResponse) {
	var kid KeyIdentifier

	err := json.Unmarshal(req.TaskData, &kid)
	if err != nil {
		resp.Fail(fmt.Sprintf("handler %v failed to unmarshal task data: %v", m.cfg.handlerType, err))
		return
	}

	state, err := resp.WorkingState()
	if err != nil {
		resp.Fail(err.Error())
		return
	}

	phase, err := m.cfg.resolvePhase(state)
	if err != nil {
		resp.Fail(err.Error())
		return
	}

	if or := m.executePhase(ctx, kid, phase.current, state); or != nil {
		or.Apply(resp)
		return
	}

	if phase.isLast() {
		resp.Complete()
		return
	}
	state.Set("phase", phase.nextName)
	resp.ContinueAndWaitFor(0)
}

func (m *TaskHandler) executePhase(ctx context.Context, kid KeyIdentifier, phase operatorPhase, state *orbital.WorkingState) *OrbitalOperatorError {
	var or *OrbitalOperatorError
	err := store.ChainTransaction(ctx, m.transactor,
		ValidateTenantID(kid.TenantID),
		EnsureKey(kid, func(key *model.Key) bool {
			return key.LifeCycleState == m.cfg.toState &&
				key.KeyProcessingState.Status == m.cfg.toStatus
		}),
		func(ctx context.Context, stores store.Stores) error {
			op := NewKeyOperator(KeyOperatorConfig{
				Manager:      m.manager,
				RootConfig:   m.rootCfg,
				Registry:     m.registry,
				Stores:       stores,
				KID:          &kid,
				WorkingState: state,
			})
			or = op.Execute(ctx, phase.pipeline)
			return or.checkRollback()
		},
	)
	if err != nil {
		state.DiscardChanges()

		if or, ok := errors.AsType[*OrbitalOperatorError](err); ok {
			return or
		}

		slog.Error("phase transaction failed",
			"handler", m.cfg.handlerType,
			"phase", phase.name,
			"key_id", kid.ID,
			"tenant_id", kid.TenantID,
			"error", err,
		)
		return OrbitalContinue(err)
	}

	return or
}
