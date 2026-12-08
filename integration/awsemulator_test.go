package integration

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	cognitotypes "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"

	"github.com/openkcm/krypton/pkg/api/v1/proto/admin/rootkey"
)

const (
	emulatorPort    = "9297"
	emulatorDataDir = "/home/emulator/.aws/emulator/" + emulatorPort + "/"
	emulatorRegion  = "us-east-1"

	roleTrustPolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow",` +
		`"Principal":{"AWS":"arn:aws:iam::000000000000:user/emulator"},"Action":"sts:AssumeRole"}]}`
	roleKMSPolicyFormat = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow",` +
		`"Action":["kms:Encrypt","kms:Decrypt"],"Resource":%q}]}`
	webIdentityTrustPolicyFormat = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow",` +
		`"Principal":{"Federated":%q},"Action":"sts:AssumeRoleWithWebIdentity"}]}`

	cognitoName           = "krypton-test"
	cognitoResourceServer = "krypton"
	cognitoScopeName      = "kms"
)

type cognitoIdP struct {
	issuer      string
	credentials *rootkey.AwsWebIdentityCredentials
}

type awsEmulator struct {
	endpoint   string
	caPath     string
	httpClient *http.Client
	accessKey  string
	secretKey  string
}

var emulatorImage = sync.OnceValues(func() (string, error) {
	provider, err := testcontainers.NewDockerProvider()
	if err != nil {
		return "", err
	}
	defer provider.Close()

	return provider.BuildImage(context.Background(), &testcontainers.ContainerRequest{
		Context:   "testdata/awsemulator",
		Repo:      "krypton-aws-emulator",
		Tag:       "test",
		KeepImage: true,
	})
})

func startAWSEmulator(t *testing.T) awsEmulator {
	t.Helper()
	ctx := t.Context()

	image, err := emulatorImage()
	require.NoError(t, err)

	container, err := testcontainers.Run(
		ctx,
		image,
		testcontainers.WithCmd("-p", emulatorPort, "-t", "off"),
		testcontainers.WithExposedPorts(emulatorPort+"/tcp"),
		testcontainers.WithWaitStrategy(wait.ForLog("emulator server information")),
	)
	testcontainers.CleanupContainer(t, container)
	require.NoError(t, err)

	endpoint, err := container.PortEndpoint(ctx, emulatorPort+"/tcp", "https")
	require.NoError(t, err)

	ca := readContainerFile(t, container, "ca.pem")
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(ca))
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caPath, ca, 0o600))

	accessKey, secretKey := parseCredentials(t, readContainerFile(t, container, "emulator_credentials"))

	return awsEmulator{
		endpoint: endpoint,
		caPath:   caPath,
		httpClient: &http.Client{Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		}},
		accessKey: accessKey,
		secretKey: secretKey,
	}
}

func readContainerFile(t *testing.T, container testcontainers.Container, name string) []byte {
	t.Helper()
	r, err := container.CopyFileFromContainer(t.Context(), emulatorDataDir+name)
	require.NoError(t, err)
	defer r.Close()
	b, err := io.ReadAll(r)
	require.NoError(t, err)
	return b
}

func parseCredentials(t *testing.T, file []byte) (string, string) {
	t.Helper()
	values := map[string]string{}
	for line := range strings.Lines(string(file)) {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			values[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	require.NotEmpty(t, values["aws_access_key_id"])
	require.NotEmpty(t, values["aws_secret_access_key"])
	return values["aws_access_key_id"], values["aws_secret_access_key"]
}

func (e awsEmulator) config() aws.Config {
	return aws.Config{
		Region:       emulatorRegion,
		Credentials:  credentials.NewStaticCredentialsProvider(e.accessKey, e.secretKey, ""),
		BaseEndpoint: aws.String(e.endpoint),
		HTTPClient:   e.httpClient,
	}
}

func (e awsEmulator) kmsAdmin() *kms.Client {
	return kms.NewFromConfig(e.config())
}

func (e awsEmulator) createKey(t *testing.T) string {
	t.Helper()
	out, err := e.kmsAdmin().CreateKey(t.Context(), &kms.CreateKeyInput{})
	require.NoError(t, err)
	return *out.KeyMetadata.Arn
}

func (e awsEmulator) disableKey(t *testing.T, keyARN string) {
	t.Helper()
	_, err := e.kmsAdmin().DisableKey(t.Context(), &kms.DisableKeyInput{KeyId: aws.String(keyARN)})
	require.NoError(t, err)
}

func (e awsEmulator) enableKey(t *testing.T, keyARN string) {
	t.Helper()
	_, err := e.kmsAdmin().EnableKey(t.Context(), &kms.EnableKeyInput{KeyId: aws.String(keyARN)})
	require.NoError(t, err)
}

func (e awsEmulator) createRole(t *testing.T, trustPolicy, keyARN string) string {
	t.Helper()
	ctx := t.Context()
	cli := iam.NewFromConfig(e.config())

	out, err := cli.CreateRole(ctx, &iam.CreateRoleInput{
		RoleName:                 aws.String(newStr("krypton-")),
		AssumeRolePolicyDocument: aws.String(trustPolicy),
	})
	require.NoError(t, err)

	_, err = cli.PutRolePolicy(ctx, &iam.PutRolePolicyInput{
		RoleName:       out.Role.RoleName,
		PolicyName:     aws.String("krypton-seal"),
		PolicyDocument: aws.String(fmt.Sprintf(roleKMSPolicyFormat, keyARN)),
	})
	require.NoError(t, err)
	return *out.Role.Arn
}

func (e awsEmulator) createCognitoIdP(t *testing.T) cognitoIdP {
	t.Helper()
	ctx := t.Context()
	cli := cognitoidentityprovider.NewFromConfig(e.config())

	pool, err := cli.CreateUserPool(ctx, &cognitoidentityprovider.CreateUserPoolInput{
		PoolName: aws.String(cognitoName),
	})
	require.NoError(t, err)
	poolID := pool.UserPool.Id

	_, err = cli.CreateUserPoolDomain(ctx, &cognitoidentityprovider.CreateUserPoolDomainInput{
		Domain:     aws.String(cognitoName),
		UserPoolId: poolID,
	})
	require.NoError(t, err)

	_, err = cli.CreateResourceServer(ctx, &cognitoidentityprovider.CreateResourceServerInput{
		UserPoolId: poolID,
		Identifier: aws.String(cognitoResourceServer),
		Name:       aws.String(cognitoResourceServer),
		Scopes: []cognitotypes.ResourceServerScopeType{{
			ScopeName:        aws.String(cognitoScopeName),
			ScopeDescription: aws.String(cognitoScopeName),
		}},
	})
	require.NoError(t, err)

	scope := cognitoResourceServer + "/" + cognitoScopeName
	client, err := cli.CreateUserPoolClient(ctx, &cognitoidentityprovider.CreateUserPoolClientInput{
		UserPoolId:                      poolID,
		ClientName:                      aws.String(cognitoName),
		GenerateSecret:                  true,
		AllowedOAuthFlows:               []cognitotypes.OAuthFlowType{cognitotypes.OAuthFlowTypeClientCredentials},
		AllowedOAuthScopes:              []string{scope},
		AllowedOAuthFlowsUserPoolClient: true,
	})
	require.NoError(t, err)

	return cognitoIdP{
		issuer: e.cognitoIssuer(t, *poolID),
		credentials: &rootkey.AwsWebIdentityCredentials{
			TokenEndpoint: e.endpoint + "/" + cognitoName + "/oauth2/token",
			ClientId:      *client.UserPoolClient.ClientId,
			ClientSecret:  *client.UserPoolClient.ClientSecret,
			Scope:         scope,
		},
	}
}

func (e awsEmulator) cognitoIssuer(t *testing.T, poolID string) string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
		e.endpoint+"/"+poolID+"/.well-known/openid-configuration", nil)
	require.NoError(t, err)
	resp, err := e.httpClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	var discovery struct {
		Issuer string `json:"issuer"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&discovery))
	return discovery.Issuer
}

func (e awsEmulator) webIdentityTrustPolicy(t *testing.T, idp cognitoIdP) string {
	t.Helper()
	out, err := iam.NewFromConfig(e.config()).CreateOpenIDConnectProvider(t.Context(),
		&iam.CreateOpenIDConnectProviderInput{
			Url:          aws.String(idp.issuer),
			ClientIDList: []string{idp.credentials.GetClientId()},
		})
	require.NoError(t, err)
	return fmt.Sprintf(webIdentityTrustPolicyFormat, *out.OpenIDConnectProviderArn)
}
