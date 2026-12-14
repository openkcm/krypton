package sql

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/openkcm/krypton/internal/clock"
	"github.com/openkcm/krypton/pkg/model"
	"github.com/openkcm/krypton/pkg/store"
)

type KeyVersionStore struct {
	db DBTX
}

var _ store.KeyVersion = &KeyVersionStore{}

var keyVersionOrderSQL = map[store.KeyVersionOrder]string{
	store.KeyVersionOrderVersionDesc:   "version DESC",
	store.KeyVersionOrderCreatedAtDesc: "created_at DESC",
	store.KeyVersionOrderRevisionDesc:  "revision DESC",
}

func NewKeyVersionStore(db DBTX) *KeyVersionStore {
	return &KeyVersionStore{db: db}
}

func (s *KeyVersionStore) CreateKeyVersion(ctx context.Context, query store.CreateKeyVersionQuery) (store.CreateKeyVersionResult, error) {
	stmt := `
		INSERT INTO key_versions (tenant_id, key_id, version, revision, parent_key_id, parent_key_version, life_cycle_state, processing_state, labels, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`

	kv := query.KeyVersion
	labelsJSON, err := json.Marshal(kv.Labels)
	if err != nil {
		return store.CreateKeyVersionResult{}, err
	}

	_, err = s.db.ExecContext(ctx, stmt,
		kv.TenantID,
		kv.KeyID,
		kv.Version,
		kv.Revision,
		kv.ParentKeyID,
		kv.ParentKeyVersion,
		kv.LifeCycleState,
		kv.ProcessingState,
		labelsJSON,
		kv.CreatedAt,
		kv.UpdatedAt,
	)
	if err != nil {
		return store.CreateKeyVersionResult{}, err
	}

	return store.CreateKeyVersionResult{KeyVersion: kv}, nil
}

func (s *KeyVersionStore) GetKeyVersion(ctx context.Context, query store.GetKeyVersionQuery) (store.GetKeyVersionResult, error) {
	stmt := `
	SELECT tenant_id, key_id, version, revision, parent_key_id, parent_key_version, life_cycle_state, processing_state, labels, created_at, updated_at
	FROM key_versions WHERE tenant_id = $1 AND key_id = $2 AND version = $3 AND revision = $4
	`
	row := s.db.QueryRowContext(ctx, stmt, query.TenantID, query.KeyID, query.Version, query.Revision)

	var kv model.KeyVersion
	var labelsData []byte
	err := row.Scan(
		&kv.TenantID,
		&kv.KeyID,
		&kv.Version,
		&kv.Revision,
		&kv.ParentKeyID,
		&kv.ParentKeyVersion,
		&kv.LifeCycleState,
		&kv.ProcessingState,
		&labelsData,
		&kv.CreatedAt,
		&kv.UpdatedAt,
	)
	if err != nil {
		if err == sql.ErrNoRows {
			return store.GetKeyVersionResult{}, store.ErrKeyVersionNotFound
		}
		return store.GetKeyVersionResult{}, err
	}

	if len(labelsData) > 0 {
		if err := json.Unmarshal(labelsData, &kv.Labels); err != nil {
			return store.GetKeyVersionResult{}, err
		}
	}

	return store.GetKeyVersionResult{KeyVersion: kv}, nil
}

func (s *KeyVersionStore) ListKeyVersions(ctx context.Context, query store.ListKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
	params := make([]any, 0, 6)
	nextParam := func(v any) string {
		params = append(params, v)
		return fmt.Sprintf("$%d", len(params))
	}

	var q strings.Builder
	fmt.Fprintf(&q, `SELECT tenant_id, key_id, version, revision, parent_key_id, parent_key_version, life_cycle_state, processing_state, labels, created_at, updated_at
		FROM key_versions WHERE tenant_id = %s `, nextParam(query.TenantID))

	if query.KeyID != "" {
		fmt.Fprintf(&q, "AND key_id = %s ", nextParam(query.KeyID))
	}
	if query.Version != 0 {
		fmt.Fprintf(&q, "AND version = %s ", nextParam(query.Version))
	}
	if query.ProcessingState != "" {
		fmt.Fprintf(&q, "AND processing_state = %s ", nextParam(query.ProcessingState))
	}
	if len(query.NotInProcessingStates) > 0 {
		fmt.Fprintf(&q, "AND NOT (processing_state = ANY(%s)) ", nextParam(query.NotInProcessingStates))
	}
	if query.LifeCycleState != "" {
		fmt.Fprintf(&q, "AND life_cycle_state = %s ", nextParam(query.LifeCycleState))
	}

	if len(query.OrderBy) > 0 {
		orderCols := make([]string, 0, len(query.OrderBy))
		for _, o := range query.OrderBy {
			col, ok := keyVersionOrderSQL[o]
			if !ok {
				return store.ListKeyVersionsResult{}, fmt.Errorf("unsupported key version order: %d", o)
			}
			orderCols = append(orderCols, col)
		}
		fmt.Fprintf(&q, "ORDER BY %s ", strings.Join(orderCols, ", "))
	}

	if query.Limit > 0 {
		fmt.Fprintf(&q, "LIMIT %s ", nextParam(query.Limit))
	}

	rows, err := s.db.QueryContext(ctx, q.String(), params...)
	if err != nil {
		return store.ListKeyVersionsResult{}, err
	}
	defer rows.Close()

	return scanKeyVersions(rows)
}

func scanKeyVersions(rows *sql.Rows) (store.ListKeyVersionsResult, error) {
	var keyVersions []model.KeyVersion
	for rows.Next() {
		var kv model.KeyVersion
		var labelsData []byte
		err := rows.Scan(
			&kv.TenantID,
			&kv.KeyID,
			&kv.Version,
			&kv.Revision,
			&kv.ParentKeyID,
			&kv.ParentKeyVersion,
			&kv.LifeCycleState,
			&kv.ProcessingState,
			&labelsData,
			&kv.CreatedAt,
			&kv.UpdatedAt,
		)
		if err != nil {
			return store.ListKeyVersionsResult{}, err
		}
		if len(labelsData) > 0 {
			if err := json.Unmarshal(labelsData, &kv.Labels); err != nil {
				return store.ListKeyVersionsResult{}, err
			}
		}
		keyVersions = append(keyVersions, kv)
	}
	if err := rows.Err(); err != nil {
		return store.ListKeyVersionsResult{}, err
	}

	return store.ListKeyVersionsResult{KeyVersions: keyVersions}, nil
}

func (s *KeyVersionStore) ListStaleKeyVersions(ctx context.Context, q store.ListStaleKeyVersionsQuery) (store.ListKeyVersionsResult, error) {
	if q.TenantID == "" || (q.KeyID == "" && q.ParentKeyID == "") || q.Limit < 1 {
		return store.ListKeyVersionsResult{}, store.ErrKeyVersionQueryInvalid
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT v.tenant_id, v.key_id, v.version, v.revision, v.parent_key_id,
		       v.parent_key_version, v.life_cycle_state, v.processing_state,
		       v.labels, v.created_at, v.updated_at
		FROM key_versions v
		JOIN keys k ON k.tenant_id = v.tenant_id AND k.id = v.key_id
		JOIN keys pk ON pk.tenant_id = v.tenant_id AND pk.id = v.parent_key_id
		WHERE v.tenant_id = $1
		  AND ($2 = '' OR v.key_id = NULLIF($2, '')::uuid)
		  AND ($3 = '' OR v.parent_key_id = NULLIF($3, '')::uuid)
		  AND pk.life_cycle_state = $5
		  AND k.life_cycle_state NOT IN ($6, $7)
		  AND v.life_cycle_state <> $6
		  AND v.processing_state = $8
		  AND NOT EXISTS (
		      SELECT 1 FROM key_versions newer
		      WHERE newer.tenant_id = v.tenant_id AND newer.key_id = v.key_id
		        AND newer.version = v.version AND newer.revision > v.revision
		        AND newer.processing_state = $8
		  )
		  AND EXISTS (
		      SELECT 1 FROM key_versions p
		      WHERE p.tenant_id = v.tenant_id AND p.key_id = v.parent_key_id
		        AND p.processing_state = $8 AND p.version > v.parent_key_version
		  )
		ORDER BY v.key_id, v.version
		LIMIT $4`,
		q.TenantID, q.KeyID, q.ParentKeyID, q.Limit,
		model.KeyLifeCycleActive,
		model.KeyLifeCycleDestroyed,
		model.KeyLifeCyclePreActivation,
		model.KeyVersionUsable,
	)
	if err != nil {
		return store.ListKeyVersionsResult{}, err
	}
	defer rows.Close()
	return scanKeyVersions(rows)
}

func (s *KeyVersionStore) UpdateKeyVersionStates(ctx context.Context, query store.UpdateKeyVersionStatesQuery) error {
	if query.TenantID == "" || query.KeyID == "" || query.Version == 0 ||
		query.Revision == 0 || len(query.FromProcessingState) == 0 || query.ToProcessingState == "" ||
		len(query.FromLifeCycleState) == 0 || query.ToLifeCycleState == "" {
		return fmt.Errorf("missing required fields: %w", store.ErrKeyVersionQueryInvalid)
	}

	now := clock.Now()
	result, err := s.db.ExecContext(
		ctx,
		`UPDATE key_versions
		SET processing_state = $1,
		life_cycle_state = $2,
		updated_at = $3
		WHERE tenant_id = $4
		AND key_id = $5
		AND version = $6
		AND revision = $7
		AND processing_state = ANY($8)
		AND life_cycle_state = ANY($9)`,
		query.ToProcessingState,
		query.ToLifeCycleState,
		now,
		query.TenantID,
		query.KeyID,
		query.Version,
		query.Revision,
		query.FromProcessingState,
		query.FromLifeCycleState,
	)
	if err != nil {
		return err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if rows == 0 {
		return store.ErrKeyVersionNotFound
	}
	return nil
}
