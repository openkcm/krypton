package orchestrator

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"

	"github.com/openkcm/orbital"

	"github.com/openkcm/krypton/internal/keyoperator"
	"github.com/openkcm/krypton/pkg/model"
	"github.com/openkcm/krypton/pkg/store"
)

var (
	// ErrNoKeysFound signals that no keys were found in the key tree.
	ErrNoKeysFound = errors.New("keys not found")

	// ErrNoEligibleKeys signals that the key tree was non-empty but all
	// keys were already at the target state with completed processing;
	// no transition was required.
	ErrNoEligibleKeys = errors.New("no eligible keys found for processing")
)

// JobGroupPreparer prepares a job group for scheduling via orbital.
type JobGroupPreparer interface {
	PrepareJobGroup(ctx context.Context, group orbital.JobGroup) (orbital.JobGroup, error)
}

// KeyFilter constrains which keys are eligible for a key action based on
// lifecycle state and processing status.
type KeyFilter struct {
	LifeCycleState model.KeyLifeCycleState
	Status         []model.KeyProcessingStatus
}

// ApplyKeyActionRequest describes a key-tree action to apply: the target
// state, which keys match, and how to group the resulting orbital jobs.
type ApplyKeyActionRequest struct {
	TenantID    string
	KeyID       string
	KeyName     string
	KeyFilters  []KeyFilter
	IsCascading bool
	// BottomUp, when true, iterates the key tree from leaves to root
	// (using IterKeysByLayerDsc) instead of the default root-to-leaf order.
	// Set to true when the action must reach leaves before their parents
	// (e.g. SuspendKey).
	BottomUp         bool
	HandlerConfig    HandlerConfig
	JobGroupLabelsFn func(model.Key, bool) orbital.Labels
}

// ApplyKeyAction fetches a key tree (single key or full descendant tree
// depending on Cascading), then iterates layer by layer from root to leaf
// building a job group. When configured, keys already at the target lifecycle
// state with completed processing are skipped. Other keys are transitioned to
// the configured lifecycle and processing states via a compare-and-set update.
// Each layer with at least one transitioned key produces one job. Returns
// ErrNoEligibleKeys when no keys require processing. The caller must provide
// transaction-scoped stores so all key claims commit together.
func ApplyKeyAction(ctx context.Context, stores store.Stores, preparer JobGroupPreparer, action ApplyKeyActionRequest) (orbital.JobGroup, error) {
	kt, err := fetchKeytree(ctx, stores.Keys, action)
	if err != nil {
		return orbital.JobGroup{}, err
	}

	var jobs []orbital.Job

	itr := kt.IterKeysByLayerAsc()
	if action.BottomUp {
		itr = kt.IterKeysByLayerDsc()
	}
	var keyInAction model.Key
	for layer := range itr {
		ids := make([]KeyIdentifier, 0, len(layer))

		for _, key := range layer {
			if isKeyInAction(key, action) {
				keyInAction = key
			}
			if action.HandlerConfig.skipIfCompleted &&
				key.LifeCycleState == action.HandlerConfig.toState &&
				key.KeyProcessingState.Status == model.KeyProcessingCompleted {
				continue
			}

			// Claim the key in the configured lifecycle and processing states.
			err := keyoperator.UpdateKeyState(key.TenantID, key.ID, keyoperator.Transition{
				FromLifeCycle:  []model.KeyLifeCycleState{key.LifeCycleState},
				ToLifeCycle:    action.HandlerConfig.toState,
				FromProcessing: []model.KeyProcessingStatus{key.KeyProcessingState.Status},
				ToProcessing:   action.HandlerConfig.toStatus,
			})(ctx, stores)
			if err != nil {
				return orbital.JobGroup{}, fmt.Errorf("updating key %s state: %w", key.ID, err)
			}

			ids = append(ids, KeyIdentifier{
				ID:       key.ID,
				TenantID: key.TenantID,
			})
		}

		if len(ids) == 0 {
			continue
		}

		data, err := json.Marshal(KeyLayer{Identifiers: ids})
		if err != nil {
			return orbital.JobGroup{}, fmt.Errorf("%w: marshaling keys for job data: %w", ErrInternal, err)
		}

		jobs = append(jobs, orbital.NewJob(action.HandlerConfig.handlerType, data))
	}

	if len(jobs) == 0 {
		return orbital.JobGroup{}, fmt.Errorf("%w: no actionable keys found", ErrNoEligibleKeys)
	}

	grp := orbital.NewJobGroup(action.HandlerConfig.handlerType, jobs...)
	if action.JobGroupLabelsFn != nil {
		grp = grp.WithLabels(action.JobGroupLabelsFn(keyInAction, action.IsCascading))
	}
	return preparer.PrepareJobGroup(ctx, grp)
}

func fetchKeytree(ctx context.Context, keyStore store.Key, action ApplyKeyActionRequest) (model.KeyTreeTraverser, error) {
	// cascading is true, get all descendant keys and return the key tree
	if action.IsCascading {
		filters := toStoreFilters(action.KeyFilters)
		kt, err := keyStore.GetDescendantKeys(ctx, store.GetDescendantKeysQuery{
			TenantID: action.TenantID,
			KeyID:    action.KeyID,
			KeyName:  action.KeyName,
			Filters:  filters,
		})
		if err != nil {
			return nil, mapKeyNotFoundErr(err)
		}
		return kt.KeyTree, nil
	}

	// getting the key by ID and returning it as a single-layer key tree
	krs, err := keyStore.GetKey(ctx, store.GetKeyQuery{
		TenantID: action.TenantID,
		KeyID:    action.KeyID,
		KeyName:  action.KeyName,
	})
	if err != nil {
		return nil, mapKeyNotFoundErr(err)
	}
	key := krs.Key
	for _, f := range action.KeyFilters {
		if f.LifeCycleState == key.LifeCycleState && (len(f.Status) == 0 || key.KeyProcessingState.Status.IsOneOf(f.Status...)) {
			return model.KeyTree{[]model.Key{key}}, nil
		}
	}
	return nil, ErrNoKeysFound
}

func toStoreFilters(fs []KeyFilter) []store.KeyFilter {
	res := make([]store.KeyFilter, 0, len(fs))
	for _, f := range fs {
		res = append(res, store.KeyFilter{
			LifeCycleState: f.LifeCycleState,
			Status:         f.Status,
		})
	}
	return res
}

func mapKeyNotFoundErr(err error) error {
	if errors.Is(err, store.ErrKeyNotFound) {
		return ErrNoKeysFound
	}
	return err
}

func isKeyInAction(key model.Key, action ApplyKeyActionRequest) bool {
	return key.ID == action.KeyID || key.Name == action.KeyName
}
