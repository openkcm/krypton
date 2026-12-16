package keys

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"strconv"

	"github.com/openkcm/orbital"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/openkcm/krypton/internal/config"
	"github.com/openkcm/krypton/internal/keyoperator"
	"github.com/openkcm/krypton/internal/keyprocessor"
	"github.com/openkcm/krypton/internal/orchestrator"
	"github.com/openkcm/krypton/pkg/api/v1/proto"
	"github.com/openkcm/krypton/pkg/api/v1/proto/admin/actions"
	"github.com/openkcm/krypton/pkg/model"
	"github.com/openkcm/krypton/pkg/store"
	"github.com/openkcm/krypton/pkg/validator"
)

type KeyService struct {
	UnimplementedKeyServiceServer

	transactor store.Transactor
	keyStore   store.Key
	preparer   orchestrator.JobGroupPreparer
	manager    *keyprocessor.Manager
	config     config.RootConfig
}

var ErrKeyNotResolved = errors.New("key not resolved")

func NewKeyService(cfg config.RootConfig, transactor store.Transactor, keyStore store.Key, preparer keyoperator.JobGroupPreparer, manager *keyprocessor.Manager) *KeyService {
	return &KeyService{
		transactor: transactor,
		keyStore:   keyStore,
		preparer:   preparer,
		manager:    manager,
		config:     cfg,
	}
}

func (s *KeyService) AnnounceKey(ctx context.Context, req *AnnounceKeyRequest) (*AnnounceKeyResponse, error) {
	err := validator.ValidateKeyAnnounceRequest(validator.AnnounceInput{
		TenantID:   req.GetTenantId(),
		KeyKind:    req.GetKind(),
		Name:       req.GetName(),
		ParentID:   req.GetParentId(),
		TargetName: req.GetTargetName(),
		Labels:     req.GetLabels(),
	}, s.config)
	if err != nil {
		return nil, proto.ErrDetailsWithCode(
			status.New(codes.InvalidArgument, err.Error()),
			proto.Code_ERROR_CODE_ABORT,
		)
	}

	newKey := s.newKey(req)
	err = store.ChainTransaction(ctx, s.transactor,
		validator.ValidateTenant(newKey.TenantID),
		validator.ValidateKeyHierarchy(newKey, s.config.Hierarchy),
		keyoperator.UpsertKey(&newKey),
		s.prepareAnnounceJobGroup(&newKey),
	)
	if err != nil {
		return nil, mappedOrInternal(err)
	}

	return &AnnounceKeyResponse{Key: KeyToProto(newKey)}, nil
}

func (s *KeyService) ActivateKey(ctx context.Context, req *ActivateKeyRequest) (*ActivateKeyResponse, error) {
	tenantID := req.GetTenantId()
	keyID := req.GetId()
	keyName := req.GetName()

	if err := validator.ValidateKeyRequest(validator.KeyIdentifierInput{
		TenantID: tenantID, ID: keyID, Name: keyName,
	}); err != nil {
		return nil, proto.ErrDetailsWithCode(
			status.New(codes.InvalidArgument, err.Error()),
			proto.Code_ERROR_CODE_ABORT,
		)
	}

	keyID, err := s.resolveKeyID(ctx, tenantID, keyID, keyName)
	if err != nil {
		return nil, err
	}

	var group orbital.JobGroup
	err = store.ChainTransaction(ctx, s.transactor,
		validator.ValidateTenant(tenantID),
		validator.ValidateKeyParents(tenantID, keyID),
		func(ctx context.Context, stores store.Stores) error {
			grp, err := orchestrator.ApplyKeyAction(ctx, stores, s.preparer, orchestrator.ApplyKeyActionRequest{
				TenantID:      tenantID,
				KeyID:         keyID,
				HandlerConfig: orchestrator.ActivateHandlerConfig(),
				KeyFilters: []orchestrator.KeyFilter{
					{
						LifeCycleState: model.KeyLifeCycleActive,
						Status: []model.KeyProcessingStatus{
							model.KeyProcessingCompleted,
							model.KeyProcessingFailed,
						},
					},
					{
						LifeCycleState: model.KeyLifeCycleSuspended,
						Status: []model.KeyProcessingStatus{
							model.KeyProcessingCompleted,
						},
					},
					{
						LifeCycleState: model.KeyLifeCyclePreActivation,
						Status: []model.KeyProcessingStatus{
							model.KeyProcessingCompleted,
						},
					},
				},
				Cascading:      req.GetCascading(),
				JobGroupLabels: jobGroupLabels(tenantID, keyID, req.GetCascading()),
			})
			if err != nil {
				return err
			}
			group = grp
			return nil
		},
	)
	if err != nil {
		return nil, mappedOrInternal(err)
	}

	return &ActivateKeyResponse{JobGroupId: group.ID.String()}, nil
}

func (s *KeyService) DeactivateKey(ctx context.Context, req *DeactivateKeyRequest) (*DeactivateKeyResponse, error) {
	tenantID := req.GetTenantId()
	keyID := req.GetId()
	keyName := req.GetName()

	if err := validator.ValidateKeyRequest(validator.KeyIdentifierInput{
		TenantID: tenantID, ID: keyID, Name: keyName,
	}); err != nil {
		return nil, proto.ErrDetailsWithCode(
			status.New(codes.InvalidArgument, err.Error()),
			proto.Code_ERROR_CODE_ABORT,
		)
	}

	keyID, err := s.resolveKeyID(ctx, tenantID, keyID, keyName)
	if err != nil {
		return nil, err
	}

	var group orbital.JobGroup
	err = store.ChainTransaction(ctx, s.transactor,
		validator.ValidateTenant(tenantID),
		func(ctx context.Context, stores store.Stores) error {
			grp, err := orchestrator.ApplyKeyAction(ctx, stores, s.preparer, orchestrator.ApplyKeyActionRequest{
				TenantID:      tenantID,
				KeyID:         keyID,
				HandlerConfig: orchestrator.DeactivateHandlerConfig(),
				KeyFilters: []orchestrator.KeyFilter{
					{
						LifeCycleState: model.KeyLifeCycleDeactivated,
						Status: []model.KeyProcessingStatus{
							model.KeyProcessingCompleted,
							model.KeyProcessingFailed,
						},
					},
					{
						LifeCycleState: model.KeyLifeCycleActive,
						Status: []model.KeyProcessingStatus{
							model.KeyProcessingCompleted,
						},
					},
					{
						LifeCycleState: model.KeyLifeCycleSuspended,
						Status:         model.AllProcessingStates(),
					},
				},
				Cascading:      req.GetCascading(),
				BottomUp:       true,
				JobGroupLabels: jobGroupLabels(tenantID, keyID, req.GetCascading()),
			})
			if err != nil {
				return err
			}
			group = grp
			return nil
		},
	)
	if err != nil {
		return nil, mappedOrInternal(err)
	}

	return &DeactivateKeyResponse{JobGroupId: group.ID.String()}, nil
}

func (s *KeyService) SuspendKey(ctx context.Context, req *SuspendKeyRequest) (*SuspendKeyResponse, error) {
	tenantID := req.GetTenantId()
	keyID := req.GetId()
	keyName := req.GetName()

	if err := validator.ValidateKeyRequest(validator.KeyIdentifierInput{
		TenantID: tenantID, ID: keyID, Name: keyName,
	}); err != nil {
		return nil, proto.ErrDetailsWithCode(
			status.New(codes.InvalidArgument, err.Error()),
			proto.Code_ERROR_CODE_ABORT,
		)
	}

	keyID, err := s.resolveKeyID(ctx, tenantID, keyID, keyName)
	if err != nil {
		return nil, err
	}

	var group orbital.JobGroup
	err = store.ChainTransaction(ctx, s.transactor,
		validator.ValidateTenant(tenantID),
		func(ctx context.Context, stores store.Stores) error {
			grp, err := orchestrator.ApplyKeyAction(ctx, stores, s.preparer, orchestrator.ApplyKeyActionRequest{
				TenantID:      tenantID,
				KeyID:         keyID,
				HandlerConfig: orchestrator.SuspendHandlerConfig(),
				KeyFilters: []orchestrator.KeyFilter{
					{
						LifeCycleState: model.KeyLifeCycleSuspended,
						Status: []model.KeyProcessingStatus{
							model.KeyProcessingCompleted,
							model.KeyProcessingFailed,
						},
					},
					{
						LifeCycleState: model.KeyLifeCycleActive,
						Status: []model.KeyProcessingStatus{
							model.KeyProcessingCompleted,
						},
					},
				},
				Cascading:      req.GetCascading(),
				JobGroupLabels: jobGroupLabels(tenantID, keyID, req.GetCascading()),
				BottomUp:       true,
			})
			if err != nil {
				return err
			}
			group = grp
			return nil
		},
	)
	if err != nil {
		return nil, mappedOrInternal(err)
	}

	return &SuspendKeyResponse{JobGroupId: group.ID.String()}, nil
}

func (s *KeyService) CompromiseKey(ctx context.Context, req *CompromiseKeyRequest) (*CompromiseKeyResponse, error) {
	tenantID := req.GetTenantId()
	keyID := req.GetId()
	keyName := req.GetName()

	if err := validator.ValidateKeyRequest(validator.KeyIdentifierInput{
		TenantID: tenantID, ID: keyID, Name: keyName,
	}); err != nil {
		return nil, proto.ErrDetailsWithCode(
			status.New(codes.InvalidArgument, err.Error()),
			proto.Code_ERROR_CODE_ABORT,
		)
	}

	keyID, err := s.resolveKeyID(ctx, tenantID, keyID, keyName)
	if err != nil {
		return nil, err
	}

	var group orbital.JobGroup
	err = store.ChainTransaction(ctx, s.transactor,
		validator.ValidateTenant(tenantID),
		func(ctx context.Context, stores store.Stores) error {
			grp, err := orchestrator.ApplyKeyAction(ctx, stores, s.preparer, orchestrator.ApplyKeyActionRequest{
				TenantID:      tenantID,
				KeyID:         keyID,
				HandlerConfig: orchestrator.CompromiseHandlerConfig(),
				KeyFilters: []orchestrator.KeyFilter{
					{
						LifeCycleState: model.KeyLifeCycleCompromised,
						Status: []model.KeyProcessingStatus{
							model.KeyProcessingCompleted,
							model.KeyProcessingFailed,
						},
					},
					{
						LifeCycleState: model.KeyLifeCyclePreActivation,
						Status: []model.KeyProcessingStatus{
							model.KeyProcessingCompleted,
						},
					},
					{
						LifeCycleState: model.KeyLifeCycleActive,
						Status: []model.KeyProcessingStatus{
							model.KeyProcessingCompleted,
						},
					},
					{
						LifeCycleState: model.KeyLifeCycleDeactivated,
						Status:         model.AllProcessingStates(),
					},
					{
						LifeCycleState: model.KeyLifeCycleSuspended,
						Status:         model.AllProcessingStates(),
					},
				},
				Cascading:      req.GetCascading(),
				JobGroupLabels: jobGroupLabels(tenantID, keyID, req.GetCascading()),
				BottomUp:       true,
			})
			if err != nil {
				return err
			}
			group = grp
			return nil
		},
	)
	if err != nil {
		return nil, mappedOrInternal(err)
	}
	return &CompromiseKeyResponse{JobGroupId: group.ID.String()}, nil
}

func (s *KeyService) DestroyKey(ctx context.Context, req *DestroyKeyRequest) (*DestroyKeyResponse, error) {
	tenantID := req.GetTenantId()
	keyID := req.GetId()
	keyName := req.GetName()

	if err := validator.ValidateKeyRequest(validator.KeyIdentifierInput{
		TenantID: tenantID, ID: keyID, Name: keyName,
	}); err != nil {
		return nil, proto.ErrDetailsWithCode(
			status.New(codes.InvalidArgument, err.Error()),
			proto.Code_ERROR_CODE_ABORT,
		)
	}

	keyID, err := s.resolveKeyID(ctx, tenantID, keyID, keyName)
	if err != nil {
		return nil, err
	}

	var group orbital.JobGroup
	err = store.ChainTransaction(ctx, s.transactor,
		validator.ValidateTenant(tenantID),
		func(ctx context.Context, stores store.Stores) error {
			grp, err := orchestrator.ApplyKeyAction(ctx, stores, s.preparer, orchestrator.ApplyKeyActionRequest{
				TenantID:      tenantID,
				KeyID:         keyID,
				HandlerConfig: orchestrator.DestroyHandlerConfig(),
				KeyFilters: []orchestrator.KeyFilter{
					{
						LifeCycleState: model.KeyLifeCyclePreActivation,
						Status:         model.AllProcessingStates(),
					},
					{
						LifeCycleState: model.KeyLifeCycleActive,
						Status:         model.AllProcessingStates(),
					},
					{
						LifeCycleState: model.KeyLifeCycleCompromised,
						Status:         model.AllProcessingStates(),
					},
					{
						LifeCycleState: model.KeyLifeCycleDeactivated,
						Status:         model.AllProcessingStates(),
					},
					{
						LifeCycleState: model.KeyLifeCycleSuspended,
						Status:         model.AllProcessingStates(),
					},
					{
						LifeCycleState: model.KeyLifeCycleDestroyed,
						Status: []model.KeyProcessingStatus{
							model.KeyProcessingFailed,
							model.KeyProcessingCompleted,
						},
					},
				},
				Cascading:      req.GetCascading(),
				JobGroupLabels: jobGroupLabels(tenantID, keyID, req.GetCascading()),
				BottomUp:       true,
			})
			if err != nil {
				return err
			}
			group = grp
			return nil
		},
	)
	if err != nil {
		return nil, mappedOrInternal(err)
	}
	return &DestroyKeyResponse{JobGroupId: group.ID.String()}, nil
}

func (s *KeyService) RotateKey(ctx context.Context, req *RotateKeyRequest) (*RotateKeyResponse, error) {
	tenantID := req.GetTenantId()
	keyID := req.GetId()
	keyName := req.GetName()

	if err := validator.ValidateKeyRequest(validator.KeyIdentifierInput{
		TenantID: tenantID, ID: keyID, Name: keyName,
	}); err != nil {
		return nil, proto.ErrDetailsWithCode(
			status.New(codes.InvalidArgument, err.Error()),
			proto.Code_ERROR_CODE_ABORT,
		)
	}

	keyID, err := s.resolveKeyID(ctx, tenantID, keyID, keyName)
	if err != nil {
		return nil, err
	}

	var group orbital.JobGroup
	err = store.ChainTransaction(ctx, s.transactor,
		validator.ValidateTenant(tenantID),
		validator.ValidateKeyParents(tenantID, keyID),
		validator.ValidateKeyRotatable(tenantID, keyID, s.config.Hierarchy),
		validator.ValidateKeyHasMaterial(tenantID, keyID),
		func(ctx context.Context, stores store.Stores) error {
			grp, err := orchestrator.ApplyKeyAction(ctx, stores, s.preparer, orchestrator.ApplyKeyActionRequest{
				TenantID:      tenantID,
				KeyID:         keyID,
				HandlerConfig: orchestrator.RotateHandlerConfig(),
				KeyFilters: []orchestrator.KeyFilter{
					{
						LifeCycleState: model.KeyLifeCycleActive,
						Status: []model.KeyProcessingStatus{
							model.KeyProcessingCompleted,
							model.KeyProcessingFailed,
						},
					},
				},
				Cascading:      req.GetCascading(),
				JobGroupLabels: jobGroupLabels(tenantID, keyID, req.GetCascading()),
			})
			if err != nil {
				return err
			}
			group = grp
			return nil
		},
	)
	if err != nil {
		return nil, mappedOrInternal(err)
	}
	return &RotateKeyResponse{JobGroupId: group.ID.String()}, nil
}

func (s *KeyService) GetKey(ctx context.Context, req *GetKeyRequest) (*GetKeyResponse, error) {
	key, err := s.keyStore.GetKeyByID(ctx, req.GetId(), req.GetTenantId())
	if err != nil {
		if errors.Is(err, store.ErrKeyNotFound) {
			return nil, proto.ErrDetailsWithCode(
				status.New(codes.NotFound, "key not found"),
				proto.Code_ERROR_CODE_ABORT,
			)
		}
		return nil, proto.ErrDetailsWithCode(
			status.New(codes.Internal, "failed to get key"),
			proto.Code_ERROR_CODE_RETRY,
		)
	}

	return &GetKeyResponse{Key: KeyToProto(*key)}, nil
}

func (s *KeyService) GetParentKeys(ctx context.Context, req *GetParentKeysRequest) (*GetParentKeysResponse, error) {
	res, err := s.keyStore.GetParentKeys(ctx, store.GetParentKeysQuery{
		KeyID:    req.GetId(),
		TenantID: req.GetTenantId(),
	})
	if err != nil {
		if errors.Is(err, store.ErrKeyNotFound) {
			return nil, proto.ErrDetailsWithCode(
				status.New(codes.NotFound, "key not found"),
				proto.Code_ERROR_CODE_ABORT,
			)
		}
		return nil, proto.ErrDetailsWithCode(
			status.New(codes.Internal, "failed to get parent keys"),
			proto.Code_ERROR_CODE_RETRY,
		)
	}

	return &GetParentKeysResponse{
		Keys: KeysToProto(res.Keys),
	}, nil
}

func (s *KeyService) GetDescendantKeys(ctx context.Context, req *GetDescendantKeysRequest) (*GetDescendantKeysResponse, error) {
	res, err := s.keyStore.GetDescendantKeys(ctx, store.GetDescendantKeysQuery{
		KeyID:    req.GetId(),
		TenantID: req.GetTenantId(),
	})
	if err != nil {
		if errors.Is(err, store.ErrKeyNotFound) {
			return nil, proto.ErrDetailsWithCode(
				status.New(codes.NotFound, "key not found"),
				proto.Code_ERROR_CODE_ABORT,
			)
		}
		return nil, proto.ErrDetailsWithCode(
			status.New(codes.Internal, "failed to get descendant keys"),
			proto.Code_ERROR_CODE_RETRY,
		)
	}

	return &GetDescendantKeysResponse{
		KeyTree: KeyTreeTraverserToProto(res.KeyTree),
	}, nil
}

func (s *KeyService) ListKeys(ctx context.Context, req *ListKeysRequest) (*ListKeysResponse, error) {
	res, err := s.keyStore.ListKeys(ctx, store.ListKeysQuery{
		TenantID:              req.GetTenantId(),
		Name:                  req.GetName(),
		Kind:                  model.KeyKind(req.GetKind()),
		LifeCycleState:        model.KeyLifeCycleState(req.GetLifeCycleState()),
		ManagedBy:             req.GetManagedBy(),
		Labels:                req.GetLabels(),
		IsOrderByCreatedAtAsc: req.GetIsOrderByCreatedAtAsc(),
		Cursor:                req.GetCursor(),
		Limit:                 int(req.GetLimit()),
	})
	if err != nil {
		if errors.Is(err, store.ErrKeyNotFound) {
			return nil, proto.ErrDetailsWithCode(
				status.New(codes.NotFound, "keys not found"),
				proto.Code_ERROR_CODE_ABORT,
			)
		}
		return nil, proto.ErrDetailsWithCode(
			status.New(codes.Internal, "failed to list keys"),
			proto.Code_ERROR_CODE_RETRY,
		)
	}

	return &ListKeysResponse{
		Keys:   KeysToProto(res.Keys),
		Cursor: res.Cursor,
	}, nil
}

func (s *KeyService) newKey(req *AnnounceKeyRequest) model.Key {
	var parentID *string
	if req.GetParentId() != "" {
		parentID = new(req.GetParentId())
	}

	target := cmp.Or(req.GetTargetName(), s.config.Name)

	return model.NewKey(
		req.GetTenantId(),
		req.GetName(),
		req.GetKind(),
		parentID,
		target,
		req.GetLabels(),
	)
}

func (s *KeyService) prepareAnnounceJobGroup(newKey *model.Key) func(ctx context.Context, _ store.Stores) error {
	return func(ctx context.Context, _ store.Stores) error {
		data, err := json.Marshal(newKey)
		if err != nil {
			return err
		}

		job := orbital.NewJob(orchestrator.AnnounceKey, data).WithExternalID(newKey.Name)
		jobGroup := orbital.NewJobGroup(orchestrator.AnnounceKey, job).WithLabels(orbital.Labels{
			actions.LabelKeyTargetType: actions.TargetType_TARGET_TYPE_KEY.String(),
			actions.LabelKeyTargetID:   newKey.TenantID + ":" + newKey.ID,
			actions.LabelKeyCascading:  "false",
		})

		_, err = s.preparer.PrepareJobGroup(ctx, jobGroup)
		return err
	}
}

func (s *KeyService) resolveKeyID(ctx context.Context, tenantID, keyID, keyName string) (string, error) {
	if keyID != "" {
		return keyID, nil
	}
	res, err := s.keyStore.GetKeyByName(ctx, store.GetKeyByNameQuery{
		TenantID: tenantID,
		Name:     keyName,
	})
	if err != nil {
		if errors.Is(err, store.ErrKeyNotFound) {
			return "", proto.ErrDetailsWithCode(
				status.New(codes.NotFound, "key not found"),
				proto.Code_ERROR_CODE_ABORT)
		}
		return "", proto.ErrDetailsWithCode(
			status.New(codes.Internal, "failed to get key"),
			proto.Code_ERROR_CODE_RETRY,
		)
	}
	return res.ID, nil
}

func mappedOrInternal(err error) error {
	if mapped := mapToProtoErr(err); mapped != nil {
		return mapped
	}
	return proto.ErrDetailsWithCode(
		status.New(codes.Internal, "transaction failed"),
		proto.Code_ERROR_CODE_RETRY,
	)
}

func jobGroupLabels(tenantID, keyID string, isCascading bool) orbital.Labels {
	return orbital.Labels{
		actions.LabelKeyTargetType: actions.TargetType_TARGET_TYPE_KEY.String(),
		actions.LabelKeyTargetID:   tenantID + ":" + keyID,
		actions.LabelKeyCascading:  strconv.FormatBool(isCascading),
	}
}
