package integration

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/openkcm/krypton/internal/sealer"
	"github.com/openkcm/krypton/internal/sealer/awskms"
	"github.com/openkcm/krypton/internal/spec"
	"github.com/openkcm/krypton/pkg/api/v1/proto/admin"
	"github.com/openkcm/krypton/pkg/api/v1/proto/admin/actions"
	"github.com/openkcm/krypton/pkg/api/v1/proto/admin/keys"
	"github.com/openkcm/krypton/pkg/api/v1/proto/admin/rootkey"
	"github.com/openkcm/krypton/pkg/model"
)

const (
	keyActivationWindow = 5 * time.Second
	keyPollInterval     = 200 * time.Millisecond
)

func TestAWSKMSRootKey(t *testing.T) {
	t.Parallel()

	// given
	emulator := startAWSEmulator(t)
	keyARN := emulator.createKey(t)
	roleARN := emulator.createRole(t, roleTrustPolicy, keyARN)

	infra := startAWSKMSRoot(t, emulator.caPath)
	rootconn := grpcConn(t, infra.Find(t, regionRoot).listener.port)
	tCli := admin.NewTenantServiceClient(rootconn)
	rCli := rootkey.NewServiceClient(rootconn)
	kCli := keys.NewKeyServiceClient(rootconn)
	aCli := actions.NewActionServiceClient(rootconn)

	tenantID := createTenant(t, tCli, "tenant1")
	kmipRoot := infra.KMIPClient(t, regionRoot, tenantID)

	k0ID := announceAndWait(t, kCli, tenantID, "K0", "")
	createAWSKMSProvider(t, rCli, tenantID, k0ID, emulator.endpoint, keyARN, staticAuth(emulator, roleARN))
	activateAndWait(t, kCli, aCli, tenantID, k0ID)

	// when
	k1ID := announceAndWait(t, kCli, tenantID, "K1", k0ID)
	activateAndWait(t, kCli, aCli, tenantID, k1ID)
	k2ID := announceAndWait(t, kCli, tenantID, "K2", k1ID)
	activateAndWait(t, kCli, aCli, tenantID, k2ID)

	// then
	assertKMIPKeyFound(t, kmipRoot, tenantID, k2ID)

	t.Run("should fail to read keys while the AWS KMS key is disabled", func(t *testing.T) {
		t.Parallel()

		// when
		emulator.disableKey(t, keyARN)

		// then
		assertKMIPKeyNotFound(t, kmipRoot, tenantID, k2ID)

		// when
		emulator.enableKey(t, keyARN)

		// then
		assertKMIPKeyFound(t, kmipRoot, tenantID, k2ID)
	})
}

func TestAWSKMSRootKeyWithWebIdentity(t *testing.T) {
	t.Parallel()

	// given
	emulator := startAWSEmulator(t)
	keyARN := emulator.createKey(t)
	idp := emulator.createCognitoIdP(t)
	roleARN := emulator.createRole(t, emulator.webIdentityTrustPolicy(t, idp), keyARN)
	staticRoleARN := emulator.createRole(t, roleTrustPolicy, keyARN)

	wrongSecret := proto.CloneOf(idp.credentials)
	wrongSecret.ClientSecret = "wrong-secret"
	unallowedScope := proto.CloneOf(idp.credentials)
	unallowedScope.Scope = cognitoResourceServer + "/other"

	infra := startAWSKMSRoot(t, emulator.caPath)
	rootconn := grpcConn(t, infra.Find(t, regionRoot).listener.port)
	tCli := admin.NewTenantServiceClient(rootconn)
	rCli := rootkey.NewServiceClient(rootconn)
	kCli := keys.NewKeyServiceClient(rootconn)
	aCli := actions.NewActionServiceClient(rootconn)

	tenantID := createTenant(t, tCli, "tenant1")
	kmipRoot := infra.KMIPClient(t, regionRoot, tenantID)

	t.Run("should seal child keys with a token from the identity provider", func(t *testing.T) {
		// given
		auth := webIdentityAuth(roleARN, idp.credentials)
		k0ID := announceAndWait(t, kCli, tenantID, "K0", "")
		createAWSKMSProvider(t, rCli, tenantID, k0ID, emulator.endpoint, keyARN, auth)
		activateAndWait(t, kCli, aCli, tenantID, k0ID)

		// when
		k1ID := announceAndWait(t, kCli, tenantID, "K1", k0ID)
		activateAndWait(t, kCli, aCli, tenantID, k1ID)
		k2ID := announceAndWait(t, kCli, tenantID, "K2", k1ID)
		activateAndWait(t, kCli, aCli, tenantID, k2ID)

		// then
		assertKMIPKeyFound(t, kmipRoot, tenantID, k2ID)
	})

	tests := []struct {
		name string
		auth *rootkey.AwsKmsAuth
	}{
		{
			name: "should not activate a child key when the identity provider rejects the client",
			auth: webIdentityAuth(roleARN, wrongSecret),
		},
		{
			name: "should not activate a child key when the scope is not allowed for the client",
			auth: webIdentityAuth(roleARN, unallowedScope),
		},
		{
			name: "should not activate a child key when the role does not trust the identity provider",
			auth: webIdentityAuth(staticRoleARN, idp.credentials),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// given
			k0ID := announceAndWait(t, kCli, tenantID, "K0", "")
			createAWSKMSProvider(t, rCli, tenantID, k0ID, emulator.endpoint, keyARN, tt.auth)
			activateAndWait(t, kCli, aCli, tenantID, k0ID)
			k1ID := announceAndWait(t, kCli, tenantID, "K1", k0ID)

			// when
			activateKey(t, kCli, tenantID, k1ID, false)

			// then
			// TODO: fail the activation on terminal sealer errors instead of leaving the key pending.
			assertKeyNeverActivated(t, kCli, tenantID, k1ID)
		})
	}
}

func assertKeyNeverActivated(t *testing.T, cli keys.KeyServiceClient, tenantID, keyID string) {
	t.Helper()
	window := time.After(keyActivationWindow)
	ticker := time.NewTicker(keyPollInterval)
	defer ticker.Stop()
	for {
		r, err := cli.GetKey(t.Context(), &keys.GetKeyRequest{Id: keyID, TenantId: tenantID})
		require.NoError(t, err)
		activated := r.GetKey().GetLifeCycleState() == string(model.KeyLifeCycleActive) &&
			r.GetKey().GetKeyProcessingState().GetStatus() == string(model.KeyProcessingCompleted)
		require.False(t, activated, "key %s in tenant %s was activated", keyID, tenantID)

		select {
		case <-window:
			return
		case <-ticker.C:
		}
	}
}

func startAWSKMSRoot(t *testing.T, caPath string) services {
	t.Helper()
	c := &cleanupCollector{}
	t.Cleanup(func() { runCleanups(c.fns) })

	cfg := rootLevelConfig
	cfg.RootKey = &spec.RootKeySpec{
		AllowedProviders: []sealer.Type{awskms.TypeAwsKms},
		Vault:            rootLevelConfig.RootKey.Vault,
	}

	infra, err := initKRInfraServices(c, cfg, "SSL_CERT_FILE="+caPath)
	require.NoError(t, err)
	t.Cleanup(infra.Close)
	return infra
}

func createAWSKMSProvider(
	t *testing.T,
	rCli rootkey.ServiceClient,
	tenantID, keyID, endpoint, keyARN string,
	auth *rootkey.AwsKmsAuth,
) {
	t.Helper()
	_, err := rCli.CreateProvider(t.Context(), &rootkey.CreateProviderRequest{
		TenantId: tenantID,
		KeyId:    keyID,
		Provider: &rootkey.Provider{Provider: &rootkey.Provider_AwsKms{
			AwsKms: &rootkey.AwsKmsProvider{
				Config: &rootkey.AwsKmsConfig{
					Region:      emulatorRegion,
					KmsEndpoint: endpoint,
					StsEndpoint: endpoint,
				},
				Auth:        auth,
				ProviderKey: &rootkey.AwsKmsKey{KeyArn: keyARN},
			},
		}},
	})
	require.NoError(t, err)
}

func staticAuth(emulator awsEmulator, roleARN string) *rootkey.AwsKmsAuth {
	return &rootkey.AwsKmsAuth{
		RoleArn: roleARN,
		CredentialSource: &rootkey.AwsKmsAuth_Static{Static: &rootkey.AwsStaticCredentials{
			AccessKeyId:     emulator.accessKey,
			SecretAccessKey: emulator.secretKey,
		}},
	}
}

func webIdentityAuth(roleARN string, credentials *rootkey.AwsWebIdentityCredentials) *rootkey.AwsKmsAuth {
	return &rootkey.AwsKmsAuth{
		RoleArn:          roleARN,
		CredentialSource: &rootkey.AwsKmsAuth_WebIdentity{WebIdentity: credentials},
	}
}

func announceAndWait(t *testing.T, kCli keys.KeyServiceClient, tenantID, kind, parentID string) string {
	t.Helper()
	keyID := announceKey(t, kCli, &keys.AnnounceKeyRequest{
		TenantId: tenantID,
		Kind:     kind,
		Name:     keyName(regionRoot),
		ParentId: parentID,
	})
	assertKeyStateAndStatus(t, kCli, tenantID, keyID, model.KeyLifeCyclePreActivation, model.KeyProcessingCompleted)
	return keyID
}

func activateAndWait(
	t *testing.T,
	kCli keys.KeyServiceClient,
	aCli actions.ActionServiceClient,
	tenantID, keyID string,
) {
	t.Helper()
	jobID := activateKey(t, kCli, tenantID, keyID, false)
	isJobFinished(t, aCli, jobID)
	assertKeyStateAndStatus(t, kCli, tenantID, keyID, model.KeyLifeCycleActive, model.KeyProcessingCompleted)
}
