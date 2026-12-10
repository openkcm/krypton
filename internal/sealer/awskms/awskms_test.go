package awskms_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/openkcm/krypton/internal/sealer/awskms"
)

const (
	testRoleARN         = "arn:aws:iam::111122223333:role/krypton"
	externalIDMinLength = 2
	externalIDMaxLength = 1224
)

func TestConfigValidation(t *testing.T) {
	tests := []struct {
		name    string
		config  *awskms.Config
		wantErr error
	}{
		{name: "valid", config: &awskms.Config{Region: "eu-central-1"}},
		{name: "nil config", config: nil, wantErr: awskms.ErrRegionMissing},
		{name: "region missing", config: &awskms.Config{}, wantErr: awskms.ErrRegionMissing},
		{
			name: "kms and sts endpoints",
			config: &awskms.Config{
				Region:      "eu-central-1",
				KMSEndpoint: "https://kms.internal:443",
				STSEndpoint: "https://sts.internal",
			},
		},
		{
			name:    "plain http endpoint",
			config:  &awskms.Config{Region: "eu-central-1", KMSEndpoint: "http://kms.internal"},
			wantErr: awskms.ErrEndpointURLInvalid,
		},
		{
			name:    "endpoint without scheme",
			config:  &awskms.Config{Region: "eu-central-1", KMSEndpoint: "kms.internal"},
			wantErr: awskms.ErrEndpointURLInvalid,
		},
		{
			name:    "invalid sts endpoint",
			config:  &awskms.Config{Region: "eu-central-1", STSEndpoint: "https://"},
			wantErr: awskms.ErrEndpointURLInvalid,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.ErrorIs(t, tt.config.ValidateSealerConfig(), tt.wantErr)
		})
	}
}

func TestAuthValidation(t *testing.T) {
	static := func() *awskms.StaticCredentials {
		return &awskms.StaticCredentials{AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: "secret"}
	}
	staticWithExternalID := func(externalID string) *awskms.StaticCredentials {
		creds := static()
		creds.ExternalID = externalID
		return creds
	}
	webID := func() *awskms.WebIdentityCredentials {
		return &awskms.WebIdentityCredentials{
			TokenEndpoint: "https://idp.example/token",
			ClientID:      "client",
			ClientSecret:  "secret",
		}
	}

	tests := []struct {
		name    string
		auth    *awskms.Auth
		wantErr error
	}{
		{
			name:    "role missing",
			auth:    &awskms.Auth{Static: static()},
			wantErr: awskms.ErrRoleARNMissing,
		},
		{
			name: "static with role",
			auth: &awskms.Auth{RoleARN: testRoleARN, Static: static()},
		},
		{
			name: "static with role and external ID",
			auth: &awskms.Auth{RoleARN: testRoleARN, Static: staticWithExternalID("ext")},
		},
		{name: "nil auth", auth: nil, wantErr: awskms.ErrNoAuthMethod},
		{name: "no method", auth: &awskms.Auth{}, wantErr: awskms.ErrNoAuthMethod},
		{
			name:    "both methods",
			auth:    &awskms.Auth{RoleARN: testRoleARN, Static: static(), WebIdentity: webID()},
			wantErr: awskms.ErrMultipleAuthMethods,
		},
		{name: "web identity valid", auth: &awskms.Auth{RoleARN: testRoleARN, WebIdentity: webID()}},
		{
			name: "web identity scope and audience",
			auth: &awskms.Auth{RoleARN: testRoleARN, WebIdentity: &awskms.WebIdentityCredentials{
				TokenEndpoint: "https://idp.example/token",
				ClientID:      "client",
				ClientSecret:  "secret",
				Scope:         "s",
				Audience:      "a",
			}},
			wantErr: awskms.ErrScopeAudienceExclusive,
		},
		{
			name: "web identity token endpoint not https",
			auth: &awskms.Auth{RoleARN: testRoleARN, WebIdentity: &awskms.WebIdentityCredentials{
				TokenEndpoint: "http://idp.example/token",
				ClientID:      "client",
				ClientSecret:  "secret",
			}},
			wantErr: awskms.ErrTokenEndpointInvalid,
		},
		{
			name:    "access key ID missing",
			auth:    &awskms.Auth{Static: &awskms.StaticCredentials{SecretAccessKey: "secret"}},
			wantErr: awskms.ErrAccessKeyIDMissing,
		},
		{
			name:    "secret access key missing",
			auth:    &awskms.Auth{Static: &awskms.StaticCredentials{AccessKeyID: "AKIAEXAMPLE"}},
			wantErr: awskms.ErrSecretAccessKeyMissing,
		},
		{
			name:    "external ID without role",
			auth:    &awskms.Auth{Static: staticWithExternalID("ext")},
			wantErr: awskms.ErrRoleARNMissing,
		},
		{
			name: "external ID at min length",
			auth: &awskms.Auth{RoleARN: testRoleARN, Static: staticWithExternalID(strings.Repeat("a", externalIDMinLength))},
		},
		{
			name: "external ID at max length",
			auth: &awskms.Auth{RoleARN: testRoleARN, Static: staticWithExternalID(strings.Repeat("a", externalIDMaxLength))},
		},
		{
			name: "external ID with all allowed characters",
			auth: &awskms.Auth{RoleARN: testRoleARN, Static: staticWithExternalID("Ab1_+=,.@:/-")},
		},
		{
			name:    "external ID too short",
			auth:    &awskms.Auth{RoleARN: testRoleARN, Static: staticWithExternalID(strings.Repeat("a", externalIDMinLength-1))},
			wantErr: awskms.ErrExternalIDInvalid,
		},
		{
			name:    "external ID too long",
			auth:    &awskms.Auth{RoleARN: testRoleARN, Static: staticWithExternalID(strings.Repeat("a", externalIDMaxLength+1))},
			wantErr: awskms.ErrExternalIDInvalid,
		},
		{
			name:    "external ID with space",
			auth:    &awskms.Auth{RoleARN: testRoleARN, Static: staticWithExternalID("ext id")},
			wantErr: awskms.ErrExternalIDInvalid,
		},
		{
			name:    "external ID with invalid character",
			auth:    &awskms.Auth{RoleARN: testRoleARN, Static: staticWithExternalID("ext#id")},
			wantErr: awskms.ErrExternalIDInvalid,
		},
		{
			name:    "external ID with non-ASCII letter",
			auth:    &awskms.Auth{RoleARN: testRoleARN, Static: staticWithExternalID("extä")},
			wantErr: awskms.ErrExternalIDInvalid,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.ErrorIs(t, tt.auth.ValidateSealerAuth(), tt.wantErr)
		})
	}
}
