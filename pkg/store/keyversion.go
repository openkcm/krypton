package store

import (
	"context"
	"errors"

	"github.com/openkcm/krypton/pkg/model"
)

var (
	ErrKeyVersionNotFound     = errors.New("key version not found")
	ErrKeyVersionQueryInvalid = errors.New("invalid key version query")
)

type KeyVersion interface {
	CreateKeyVersion(ctx context.Context, query CreateKeyVersionQuery) (CreateKeyVersionResult, error)
	GetKeyVersion(ctx context.Context, query GetKeyVersionQuery) (GetKeyVersionResult, error)
	ListKeyVersions(ctx context.Context, query ListKeyVersionsQuery) (ListKeyVersionsResult, error)
	ListStaleKeyVersions(ctx context.Context, query ListStaleKeyVersionsQuery) (ListKeyVersionsResult, error)
	UpdateKeyVersionStates(ctx context.Context, query UpdateKeyVersionStatesQuery) error
}

type CreateKeyVersionQuery struct {
	KeyVersion model.KeyVersion
}

type CreateKeyVersionResult struct {
	KeyVersion model.KeyVersion
}

// KeyVersionOrder is a sort key for listing key versions. The zero value is
// invalid so accidental zero values fail instead of silently ordering.
type KeyVersionOrder int

const (
	KeyVersionOrderUnspecified KeyVersionOrder = iota
	KeyVersionOrderVersionDesc
	KeyVersionOrderCreatedAtDesc
	KeyVersionOrderRevisionDesc
)

type ListKeyVersionsQuery struct {
	TenantID              string
	KeyID                 string
	Version               int
	LifeCycleState        model.KeyLifeCycleState
	ProcessingState       model.KeyVersionProcessingState
	NotInProcessingStates []model.KeyVersionProcessingState
	// OrderBy applies the sort keys in the given order.
	OrderBy []KeyVersionOrder
	Limit   int
}

// ListStaleKeyVersionsQuery selects parent-backed usable revisions sealed under an older parent
// material version than the highest usable one. KeyID limits the key being repaired;
// ParentKeyID limits discovery to a rotating parent's immediate children.
type ListStaleKeyVersionsQuery struct {
	TenantID    string
	KeyID       string
	ParentKeyID string
	Limit       int
}

type ListKeyVersionsResult struct {
	KeyVersions []model.KeyVersion
}

type UpdateKeyVersionStatesQuery struct {
	TenantID            string
	KeyID               string
	Version             int
	Revision            int
	FromProcessingState []model.KeyVersionProcessingState
	ToProcessingState   model.KeyVersionProcessingState
	FromLifeCycleState  []model.KeyLifeCycleState
	ToLifeCycleState    model.KeyLifeCycleState
}

type GetKeyVersionQuery struct {
	TenantID string
	KeyID    string
	Version  int
	Revision int
}

type GetKeyVersionResult struct {
	KeyVersion model.KeyVersion
}
