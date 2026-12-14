// Package orchestrator wraps the orbital library to give Krypton key
// operations a single reusable orchestration backbone.
//
// Orbital models work as a job that resolves into tasks, and runs each task as
// a request/response reconcile loop against an operator. This package lets a
// caller register handlers for that model and runs them:
//
//   - A [OrbitalTaskResolver] owns one job type: it confirms the job, resolves it into
//     tasks, and observes the job's terminal events.
//   - A [OrbitalJobGroupHandler] owns one job-group type and observes the group's
//     terminal events (the group is refetched with its jobs before dispatch).
//   - A [OrbitalTaskHandler] owns one task type. It runs in-process in an embedded
//     operator. Its Handle method IS orbital's handler contract, minus the type
//     switch this package performs for you. Whatever the handler does inside —
//     a multi-phase state machine or a single call — is the handler's business,
//     not this package's.
//
// # Adding an operation
//
//  1. Define the job, job-group, and task type constants for the operation.
//  2. Implement a [OrbitalTaskResolver] (and, for grouped work, a [OrbitalJobGroupHandler]).
//  3. Implement a [OrbitalTaskHandler] for each task type the operation runs on root.
//  4. Pass them to [New] via [OrbitalHandlers].
//  5. Register the orchestrator where the process is wired (a later PR moves the
//     running binaries onto this package).
//
// Label keys written to orbital must be prefixed "krypton/"; the "orbital/"
// prefix is reserved by the library.
package orchestrator

import (
	"context"
	"errors"
	"fmt"

	"github.com/openkcm/orbital"

	"github.com/openkcm/krypton/pkg/model"
)

const (
	AnnounceKey   = "announce-key"
	ActivateKey   = "activate-key"
	RotateKey     = "rotate-key"
	ResumeKey     = "resume-key"
	SuspendKey    = "suspend-key"
	DeactivateKey = "deactivate-key"
	CompromiseKey = "compromise-key"
	DestroyKey    = "destroy-key"
)

const (
	provisionPhase    = "provision"
	reconcilePhase    = "reconcile"
	applyPhase        = "apply"
	initializeDestroy = "initialize-destroy"
	provisionDestroy  = "provision-destroy"
	executeDestroy    = "execute-destroy"
	finalizeDestroy   = "finalize-destroy"
)

var (
	ErrNoPhasesConfigured = errors.New("no phases configured")
	ErrInvalidPhaseType   = errors.New("phase must be a string")
	ErrUnknownPhase       = errors.New("unknown phase")
)

// TODO: Distinguish activation, rotation, and resume failures
type HandlerConfig struct {
	handlerType string
	toState     model.KeyLifeCycleState
	toStatus    model.KeyProcessingStatus
	// skipIfCompleted skips keys already in toState with completed processing.
	skipIfCompleted bool
	// Each phase runs in a separate transaction.
	phases []operatorPhase
}

func AnnounceHandlerConfig() HandlerConfig {
	return HandlerConfig{
		handlerType:     AnnounceKey,
		toState:         model.KeyLifeCyclePreActivation,
		toStatus:        model.KeyProcessingPending,
		skipIfCompleted: true,
	}
}

func ActivateHandlerConfig() HandlerConfig {
	return HandlerConfig{
		handlerType:     ActivateKey,
		toState:         model.KeyLifeCycleActive,
		toStatus:        model.KeyProcessingPending,
		skipIfCompleted: true,
		phases: []operatorPhase{
			{
				name: provisionPhase,
				pipeline: func(op *KeyOperator) []operatorStepFunc {
					return provisionVersionPipeline(op, op.CreateVersion)
				},
			},
			{
				name: reconcilePhase,
				pipeline: func(op *KeyOperator) []operatorStepFunc {
					return []operatorStepFunc{
						op.LoadKey,
						op.ReconcileKeySealing,
						op.MarkKeyCompleted,
					}
				},
			},
		},
	}
}

// TODO: Key and task completion are separate writes. A new rotation can start
// before the previous task terminates, allowing its retries to interfere.
//
// TODO: Replaying a committed provision phase (e.g. a lost task response) bumps
// one extra version.
func RotateHandlerConfig() HandlerConfig {
	return HandlerConfig{
		handlerType: RotateKey,
		toState:     model.KeyLifeCycleActive,
		toStatus:    model.KeyProcessingRotating,
		phases: []operatorPhase{
			{
				name: provisionPhase,
				pipeline: func(op *KeyOperator) []operatorStepFunc {
					return provisionVersionPipeline(op, op.BumpVersion)
				},
			},
			{
				name: reconcilePhase,
				pipeline: func(op *KeyOperator) []operatorStepFunc {
					return []operatorStepFunc{
						op.LoadKey,
						op.ReconcileKeySealing,
						op.ReconcileChildSealing,
						op.MarkKeyCompleted,
					}
				},
			},
		},
	}
}

func SuspendHandlerConfig() HandlerConfig {
	return HandlerConfig{
		handlerType:     SuspendKey,
		toState:         model.KeyLifeCycleSuspended,
		toStatus:        model.KeyProcessingPending,
		skipIfCompleted: true,
		phases:          []operatorPhase{{name: applyPhase, pipeline: keyUpsertPipeline}},
	}
}

// TODO: Wire rotation/resume into root registration, API routing, and action reporting.
func ResumeHandlerConfig() HandlerConfig {
	return HandlerConfig{
		handlerType:     ResumeKey,
		toState:         model.KeyLifeCycleActive,
		toStatus:        model.KeyProcessingPending,
		skipIfCompleted: true,
		phases:          []operatorPhase{{name: applyPhase, pipeline: keyUpsertPipeline}},
	}
}

func DeactivateHandlerConfig() HandlerConfig {
	return HandlerConfig{
		handlerType:     DeactivateKey,
		toState:         model.KeyLifeCycleDeactivated,
		toStatus:        model.KeyProcessingPending,
		skipIfCompleted: true,
		phases:          []operatorPhase{{name: applyPhase, pipeline: keyUpsertPipeline}},
	}
}

func CompromiseHandlerConfig() HandlerConfig {
	return HandlerConfig{
		handlerType:     CompromiseKey,
		toState:         model.KeyLifeCycleCompromised,
		toStatus:        model.KeyProcessingPending,
		skipIfCompleted: true,
		phases:          []operatorPhase{{name: applyPhase, pipeline: keyUpsertPipeline}},
	}
}

func DestroyHandlerConfig() HandlerConfig {
	return HandlerConfig{
		handlerType:     DestroyKey,
		toState:         model.KeyLifeCycleDestroyed,
		toStatus:        model.KeyProcessingPending,
		skipIfCompleted: true,
		phases: []operatorPhase{
			{name: initializeDestroy, pipeline: keyUpsertRemotePipeline},
			{name: provisionDestroy, pipeline: markKeyVersionDestroyingPipeline},
			{name: executeDestroy, pipeline: markKeyVersionDestroyedPipeline},
			{name: finalizeDestroy, pipeline: markKeyDestroyedPipeline},
		},
	}
}

func keyUpsertRemotePipeline(op *KeyOperator) []operatorStepFunc {
	return []operatorStepFunc{
		op.LoadKey,
		op.UpsertRemoteKey,
	}
}

func markKeyVersionDestroyingPipeline(op *KeyOperator) []operatorStepFunc {
	return []operatorStepFunc{
		op.LoadKey,
		op.MarkKeyVersionsDestroying,
	}
}

func markKeyVersionDestroyedPipeline(op *KeyOperator) []operatorStepFunc {
	return []operatorStepFunc{
		op.LoadKey,
		op.MarkKeyVersionsDestroyed,
	}
}

func markKeyDestroyedPipeline(op *KeyOperator) []operatorStepFunc {
	return []operatorStepFunc{
		op.LoadKey,
		op.MarkKeyDestroyed,
	}
}

func provisionVersionPipeline(op *KeyOperator, versionStep operatorStepFunc) []operatorStepFunc {
	return []operatorStepFunc{
		op.LoadKey,
		versionStep,
		op.GenerateAndSealLocalSecret,
		op.UpsertRemoteKey,
		op.UpsertRemoteKeyVersion,
		op.MarkKeyVersionUsable,
	}
}

func keyUpsertPipeline(op *KeyOperator) []operatorStepFunc {
	return []operatorStepFunc{
		op.LoadKey,
		op.UpsertRemoteKey,
		op.MarkKeyCompleted,
	}
}

// OrbitalTaskResolver owns the orbital lifecycle for a single Krypton job type.
type OrbitalTaskResolver interface {
	JobType() string
	ConfirmJob(ctx context.Context, job orbital.Job) (orbital.JobConfirmerResult, error)
	ResolveTasks(ctx context.Context, job orbital.Job, cursor orbital.TaskResolverCursor) (orbital.TaskResolverResult, error)
	OnJobDone(ctx context.Context, job orbital.Job) error
	OnJobFailed(ctx context.Context, job orbital.Job) error
	OnJobCanceled(ctx context.Context, job orbital.Job) error
}

// OrbitalJobGroupHandler observes the terminal events of a single Krypton job-group
// type. The group passed to each method is refetched from the repository so its
// Jobs slice is populated (orbital's event callback omits it).
type OrbitalJobGroupHandler interface {
	JobGroupType() string
	OnJobGroupDone(ctx context.Context, group orbital.JobGroup) error
	OnJobGroupFailed(ctx context.Context, group orbital.JobGroup) error
	OnJobGroupCanceled(ctx context.Context, group orbital.JobGroup) error
}

// OrbitalTaskHandler runs a single task type in-process in the embedded operator. Its
// Handle signature is orbital.HandlerFunc; the package routes tasks to the
// handler registered for req.TaskType and leaves the body entirely to it.
type OrbitalTaskHandler interface {
	TaskType() string
	Handle(ctx context.Context, req orbital.HandlerRequest, resp *orbital.HandlerResponse)
}

// OrbitalHandlers bundles the handlers registered with a Manager.
type OrbitalHandlers struct {
	TaskResolvers []OrbitalTaskResolver
	GroupHandlers []OrbitalJobGroupHandler
	TaskHandlers  []OrbitalTaskHandler
}

type operatorPhase struct {
	name     string
	pipeline operatorPipelineFunc
}

type resolvedPhase struct {
	current  operatorPhase
	nextName string
}

func (p resolvedPhase) isLast() bool {
	return p.nextName == ""
}

func (cfg HandlerConfig) resolvePhase(state *orbital.WorkingState) (resolvedPhase, error) {
	if len(cfg.phases) == 0 {
		return resolvedPhase{}, fmt.Errorf("%w: %s", ErrNoPhasesConfigured, cfg.handlerType)
	}

	name := cfg.phases[0].name
	if value, exists := state.Value("phase"); exists {
		var ok bool
		name, ok = value.(string)
		if !ok {
			return resolvedPhase{}, ErrInvalidPhaseType
		}
	}

	for i, phase := range cfg.phases {
		if phase.name != name {
			continue
		}

		result := resolvedPhase{current: phase}
		if i+1 < len(cfg.phases) {
			result.nextName = cfg.phases[i+1].name
		}
		return result, nil
	}

	return resolvedPhase{}, fmt.Errorf("%w: %q", ErrUnknownPhase, name)
}
