package keyversions_test

import (
	"cmp"
	"context"
	"database/sql"
	"net"
	"os"
	"strings"
	"testing"
	"uuid"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	_ "github.com/lib/pq"

	protobuf "google.golang.org/protobuf/proto"

	"github.com/openkcm/krypton/pkg/api/v1/proto"
	"github.com/openkcm/krypton/pkg/api/v1/proto/admin/keyversions"
	"github.com/openkcm/krypton/pkg/model"
	"github.com/openkcm/krypton/pkg/store"
	storesql "github.com/openkcm/krypton/pkg/store/sql"
)

var pgConnStr string

func TestMain(m *testing.M) {
	pgCleanup, err := setupPostgres()
	if err != nil {
		os.Exit(1)
	}

	exitCode := m.Run()
	pgCleanup()
	os.Exit(exitCode)
}

func setupPostgres() (func(), error) {
	ctx := context.Background()

	pgContainer, err := postgres.Run(ctx,
		"postgres:18-alpine",
		postgres.WithDatabase("postgres"),
		postgres.WithUsername("testuser"),
		postgres.WithPassword("testpass"),
		postgres.BasicWaitStrategies(),
	)
	if err != nil {
		return nil, err
	}
	cleanUp := func() { _ = pgContainer.Terminate(ctx) }

	pgConnStr, err = pgContainer.ConnectionString(ctx, "sslmode=disable")

	return cleanUp, err
}

type serviceSetup struct {
	db          *sql.DB
	tenantStore store.Tenant
	keyStore    store.Key
	kvStore     store.KeyVersion
	cli         keyversions.KeyVersionServiceClient
}

func setupServerAndClient(t *testing.T) *serviceSetup {
	t.Helper()

	db := createDatabase(t)
	require.NoError(t, storesql.Migrate(t.Context(), db, storesql.Root))

	setup := &serviceSetup{
		db:          db,
		tenantStore: storesql.NewTenantStore(db),
		keyStore:    storesql.NewKeyStore(db),
		kvStore:     storesql.NewKeyVersionStore(db),
	}

	srv := grpc.NewServer()
	keyversions.RegisterKeyVersionServiceServer(srv, keyversions.NewService(setup.keyStore, setup.kvStore))

	const bufSize = 1024 * 1024
	lis := bufconn.Listen(bufSize)
	go func() {
		if err := srv.Serve(lis); err != nil {
			assert.Fail(t, "keyversion service server error", err)
		}
	}()
	t.Cleanup(srv.GracefulStop)

	conn, err := grpc.NewClient(
		"passthrough:///bufconn",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })

	setup.cli = keyversions.NewKeyVersionServiceClient(conn)
	return setup
}

func createDatabase(t *testing.T) *sql.DB {
	t.Helper()
	ctx := t.Context()

	db, err := sql.Open("postgres", pgConnStr)
	require.NoError(t, err)

	dbName := "test_" + strings.ReplaceAll(uuid.New().String(), "-", "")
	_, err = db.ExecContext(ctx, "CREATE DATABASE "+dbName)
	db.Close()
	require.NoError(t, err)

	sqlDB, err := sql.Open("postgres", strings.Replace(pgConnStr, "/postgres?", "/"+dbName+"?", 1))
	require.NoError(t, err)

	t.Cleanup(func() {
		sqlDB.Close()

		db, err := sql.Open("postgres", pgConnStr)
		if err == nil {
			_, _ = db.ExecContext(context.Background(), "DROP DATABASE "+dbName)
			db.Close()
		}
	})
	return sqlDB
}

func createTenant(t *testing.T, s store.Tenant) model.Tenant {
	t.Helper()
	tenant := model.NewTenant("test-tenant-"+uuid.New().String(), nil)
	result, err := s.UpsertTenant(t.Context(), store.UpsertTenantQuery{Tenant: tenant})
	require.NoError(t, err)
	return result.Tenant
}

func createKey(t *testing.T, s store.Key, tenantID string, parentID *string) model.Key {
	t.Helper()
	kind := "K0"
	if parentID != nil {
		kind = "K1"
	}
	key := model.NewKey(tenantID, "test-key-"+uuid.New().String(), kind, parentID, "root", nil)
	require.NoError(t, s.CreateKey(t.Context(), key))
	return key
}

func seedKeyVersions(t *testing.T, s store.KeyVersion, key model.Key, parent *model.Key, kvs ...model.KeyVersion) []model.KeyVersion {
	t.Helper()
	var parentID *string
	var parentVersion *int
	if parent != nil {
		parentID, parentVersion = &parent.ID, new(1)
	}

	seeded := make([]model.KeyVersion, 0, len(kvs))
	for _, kv := range kvs {
		base := model.NewKeyVersion(key.TenantID, key.ID, kv.Version, parentID, parentVersion)
		base.Revision = cmp.Or(kv.Revision, base.Revision)
		base.LifeCycleState = cmp.Or(kv.LifeCycleState, base.LifeCycleState)
		base.ProcessingState = cmp.Or(kv.ProcessingState, base.ProcessingState)
		base.Labels = kv.Labels

		res, err := s.CreateKeyVersion(t.Context(), store.CreateKeyVersionQuery{KeyVersion: base})
		require.NoError(t, err)
		seeded = append(seeded, res.KeyVersion)
	}
	return seeded
}

func assertKeyVersions(t *testing.T, want []model.KeyVersion, got []*keyversions.KeyVersion) {
	t.Helper()
	exp := keyversions.KeyVersionsToProto(want)
	require.Len(t, got, len(exp))
	for i := range exp {
		assert.True(t, protobuf.Equal(exp[i], got[i]), "key version %d:\nwant: %v\ngot:  %v", i, exp[i], got[i])
	}
}

func assertErrorDetails(t *testing.T, expCode proto.Code, actErr error) {
	t.Helper()

	dts := status.Convert(actErr).Details()
	require.Len(t, dts, 1, "expected 1 error detail")

	dt, ok := dts[0].(*proto.ErrorDetails)
	require.True(t, ok, "expected error details of type proto.ErrorDetails")
	assert.Equal(t, expCode, dt.GetCode())
}

func assertStatus(t *testing.T, err error, code codes.Code, detail proto.Code) {
	t.Helper()
	require.Error(t, err)
	assert.Equal(t, code, status.Code(err))
	assertErrorDetails(t, detail, err)
}
