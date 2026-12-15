package keyversions

import (
	"context"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/openkcm/krypton/pkg/api/v1/proto"
	"github.com/openkcm/krypton/pkg/model"
	"github.com/openkcm/krypton/pkg/store"
)

type Service struct {
	UnimplementedKeyVersionServiceServer

	keys     store.Key
	versions store.KeyVersion
}

func NewService(keys store.Key, versions store.KeyVersion) *Service {
	return &Service{keys: keys, versions: versions}
}

func (s *Service) ListKeyVersions(ctx context.Context, req *ListKeyVersionsRequest) (*ListKeyVersionsResponse, error) {
	if err := validateListRequest(req); err != nil {
		return nil, proto.ErrDetailsWithCode(
			status.New(codes.InvalidArgument, err.Error()),
			proto.Code_ERROR_CODE_ABORT,
		)
	}

	key, err := s.fetchKey(ctx, req)
	if err != nil {
		return nil, toStatus(err)
	}

	res, err := s.versions.ListKeyVersions(ctx, store.ListKeyVersionsQuery{
		TenantID: key.TenantID,
		KeyID:    key.ID,
		OrderBy: []store.KeyVersionOrder{
			store.KeyVersionOrderVersionDesc,
			store.KeyVersionOrderRevisionDesc,
		},
		Limit: int(req.GetLimit()),
	})
	if err != nil {
		return nil, toStatus(err)
	}

	return &ListKeyVersionsResponse{KeyVersions: KeyVersionsToProto(res.KeyVersions)}, nil
}

func (s *Service) fetchKey(ctx context.Context, req *ListKeyVersionsRequest) (*model.Key, error) {
	if name := req.GetName(); name != "" {
		return s.keys.GetKeyByName(ctx, store.GetKeyByNameQuery{
			TenantID: req.GetTenantId(),
			Name:     name,
		})
	}
	return s.keys.GetKeyByID(ctx, req.GetKeyId(), req.GetTenantId())
}

func validateListRequest(req *ListKeyVersionsRequest) error {
	if req.GetTenantId() == "" {
		return errors.New("tenant id is required")
	}
	if req.GetKeyId() == "" && req.GetName() == "" {
		return errors.New("either key id or name is required")
	}
	if req.GetLimit() < 0 {
		return errors.New("limit must not be negative")
	}
	return nil
}

func toStatus(err error) error {
	if errors.Is(err, store.ErrKeyNotFound) {
		return proto.ErrDetailsWithCode(
			status.New(codes.NotFound, "key not found"),
			proto.Code_ERROR_CODE_ABORT,
		)
	}
	return proto.ErrDetailsWithCode(
		status.New(codes.Internal, "failed to list key versions"),
		proto.Code_ERROR_CODE_RETRY,
	)
}

func KeyVersionsToProto(kvs []model.KeyVersion) []*KeyVersion {
	res := make([]*KeyVersion, len(kvs))
	for i, kv := range kvs {
		var parentKeyID string
		if kv.ParentKeyID != nil {
			parentKeyID = *kv.ParentKeyID
		}
		var parentKeyVersion int32
		if kv.ParentKeyVersion != nil {
			parentKeyVersion = int32(*kv.ParentKeyVersion)
		}
		res[i] = &KeyVersion{
			KeyId:            kv.KeyID,
			Version:          int32(kv.Version),
			Revision:         int32(kv.Revision),
			ParentKeyId:      parentKeyID,
			ParentKeyVersion: parentKeyVersion,
			LifeCycleState:   string(kv.LifeCycleState),
			ProcessingState:  string(kv.ProcessingState),
			Labels:           kv.Labels,
			CreatedAt:        int64(kv.CreatedAt),
			UpdatedAt:        int64(kv.UpdatedAt),
		}
	}
	return res
}
