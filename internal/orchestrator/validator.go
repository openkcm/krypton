package orchestrator

import (
	"context"
	"errors"

	"github.com/openkcm/krypton/pkg/model"
	"github.com/openkcm/krypton/pkg/store"
	"github.com/openkcm/krypton/pkg/validator"
)

// ValidateTenantID checks that the tenant exists.
// Returns [OrbitalFail] if not found, [OrbitalContinue] on transient errors.
func ValidateTenantID(tenantID string) store.TransactionFunc {
	return func(ctx context.Context, stores store.Stores) error {
		err := validator.ValidateTenant(tenantID)(ctx, stores)
		if err == nil {
			return nil
		}
		if errors.Is(err, store.ErrTenantNotFound) {
			return OrbitalFail(err)
		}
		return OrbitalContinue(err)
	}
}

// EnsureKey loads the key and evaluates cond. Returns [OrbitalFail] if not
// found, [OrbitalContinue] on transient errors, or [OrbitalComplete] if cond
// is false (skips remaining steps). A nil cond is treated as always-true.
func EnsureKey(kid KeyIdentifier, cond func(key model.Key) bool) store.TransactionFunc {
	return func(ctx context.Context, stores store.Stores) error {
		krs, err := stores.Keys.GetKey(ctx, store.GetKeyQuery{
			KeyID:    kid.ID,
			TenantID: kid.TenantID,
		})
		if err != nil {
			if errors.Is(err, store.ErrKeyNotFound) {
				return OrbitalFail(err)
			}
			return OrbitalContinue(err)
		}
		key := krs.Key

		if cond != nil && !cond(key) {
			return OrbitalComplete()
		}
		return nil
	}
}
