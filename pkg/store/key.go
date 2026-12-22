package store

import (
	"context"
	"errors"
	"fmt"
	"uuid"

	"github.com/openkcm/krypton/internal/keylifecycle"
	"github.com/openkcm/krypton/pkg/model"
)

var (
	ErrKeyNotFound       = errors.New("key not found")
	ErrKeyInsertConflict = errors.New("key insert skipped due to conflict")
	ErrInvalidQuery      = errors.New("invalid query")
)

type Key interface {
	CreateKey(ctx context.Context, key model.Key) error
	GetKeyByID(ctx context.Context, id, tenantID string) (*model.Key, error)
	GetKey(ctx context.Context, query GetKeyQuery) (GetKeyResult, error)
	GetParentKeys(ctx context.Context, query GetParentKeysQuery) (GetParentKeysResult, error)
	GetDescendantKeys(ctx context.Context, query GetDescendantKeysQuery) (GetDescendantKeysResult, error)
	ListKeys(ctx context.Context, query ListKeysQuery) (ListKeysResult, error)
	UpdateKeyLifeCycleState(ctx context.Context, query UpdateKeyLifeCycleStateQuery) error
	UpdateKeyProcessingState(ctx context.Context, query UpdateKeyProcessingStateQuery) error
	UpdateKeyStates(ctx context.Context, query UpdateKeyStatesQuery) error
}

type GetKeyQuery struct {
	TenantID string
	KeyID    string
	KeyName  string
}

type GetKeyResult struct {
	Key model.Key
}

type GetParentKeysQuery struct {
	TenantID string
	KeyID    string
	KeyName  string
}

type GetParentKeysResult struct {
	Keys []model.Key
}

// KeyFilter represents a single filter condition for descendant key queries.
// Within a filter, non-empty fields are AND'd together. Across multiple
// filters in a query, they are OR'd: a key passes if it matches at least one.
//
// Both fields are optional. When LifeCycleState is empty, any lifecycle state
// matches. When Status is empty, any processing status matches. A filter with
// all fields at their zero value produces no condition and is ignored.
type KeyFilter struct {
	LifeCycleState model.KeyLifeCycleState
	Status         []model.KeyProcessingStatus
}

type GetDescendantKeysQuery struct {
	TenantID string
	KeyID    string
	KeyName  string
	Filters  []KeyFilter
}

type GetDescendantKeysResult struct {
	KeyTree model.KeyTreeTraverser
}

type ListKeysQuery struct {
	TenantID              string
	Name                  string
	Kind                  model.KeyKind
	LifeCycleState        model.KeyLifeCycleState
	ManagedBy             string
	Labels                model.Labels
	IsOrderByCreatedAtAsc bool
	Cursor                string
	Limit                 int
}

type ListKeysResult struct {
	Keys   []model.Key
	Cursor string
}

type UpdateKeyLifeCycleStateQuery struct {
	ID       string
	TenantID string
	NewState model.KeyLifeCycleState
}

type UpdateKeyProcessingStateQuery struct {
	ID        string
	TenantID  string
	NewStatus model.KeyProcessingStatus
	NewJobID  string
}

type UpdateKeyStatesQuery struct {
	ID         string
	TenantID   string
	ToState    model.KeyLifeCycleState
	ToStatus   model.KeyProcessingStatus
	FromState  []model.KeyLifeCycleState
	FromStatus []model.KeyProcessingStatus
}

func (q GetKeyQuery) Validate() error {
	return validateTenantAndKeyIdentifier(q.TenantID, q.KeyID, q.KeyName)
}

func (q GetParentKeysQuery) Validate() error {
	return validateTenantAndKeyIdentifier(q.TenantID, q.KeyID, q.KeyName)
}

func (q GetDescendantKeysQuery) Validate() error {
	err := validateTenantAndKeyIdentifier(q.TenantID, q.KeyID, q.KeyName)
	if err != nil {
		return err
	}
	for _, filter := range q.Filters {
		if filter.LifeCycleState != "" && !keylifecycle.IsKnown(filter.LifeCycleState) {
			return fmt.Errorf("%w: invalid query: unknown lifecycle state %q", ErrInvalidQuery, filter.LifeCycleState)
		}
		for _, status := range filter.Status {
			if !model.IsKnownKeyStatus(status) {
				return fmt.Errorf("%w: invalid query: unknown processing status %q", ErrInvalidQuery, status)
			}
		}
	}
	return nil
}

func validateTenantAndKeyIdentifier(tenantID, keyID, keyName string) error {
	if !isValidUUID(tenantID) {
		return fmt.Errorf("%w: invalid query: TenantID must be a valid UUID, got %q", ErrInvalidQuery, tenantID)
	}
	err := validateKeyIdentifier(keyID, keyName)
	if err != nil {
		return err
	}
	return nil
}

func validateKeyIdentifier(keyID, keyName string) error {
	if keyID == "" && keyName == "" {
		return fmt.Errorf("either key_id or key_name is required: %w", ErrInvalidQuery)
	}
	if keyID != "" && !isValidUUID(keyID) {
		return fmt.Errorf("%w: invalid query: KeyID must be a valid UUID, got %q", ErrInvalidQuery, keyID)
	}
	return nil
}

func isValidUUID(id string) bool {
	if len(id) != 36 {
		return false
	}
	_, err := uuid.Parse(id)
	return err == nil
}
