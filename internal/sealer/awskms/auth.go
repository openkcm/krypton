package awskms

import (
	"errors"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/openkcm/krypton/internal/sealer"
)

const roleSessionName = "krypton"

var (
	ErrRoleARNMissing      = errors.New("role ARN is missing")
	ErrNoAuthMethod        = errors.New("no authentication method is set")
	ErrMultipleAuthMethods = errors.New("only one authentication method may be set")
)

type Auth struct {
	RoleARN     string                  `yaml:"role_arn"`
	Static      *StaticCredentials      `yaml:"static"`
	WebIdentity *WebIdentityCredentials `yaml:"web_identity"`
}

var _ sealer.SealerAuth = (*Auth)(nil)

func (m *Auth) ValidateSealerAuth() error {
	_, err := m.method()
	return err
}

type awsAuth interface {
	validate() error
	provider(config Config) aws.CredentialsProvider
}

func (m *Auth) method() (awsAuth, error) {
	if m == nil {
		return nil, ErrNoAuthMethod
	}
	var method awsAuth
	switch {
	case m.Static != nil && m.WebIdentity != nil:
		return nil, ErrMultipleAuthMethods
	case m.Static != nil:
		method = staticAuth{roleARN: m.RoleARN, creds: *m.Static}
	case m.WebIdentity != nil:
		method = webIdentityAuth{roleARN: m.RoleARN, creds: *m.WebIdentity}
	default:
		return nil, ErrNoAuthMethod
	}
	if err := method.validate(); err != nil {
		return nil, err
	}
	if m.RoleARN == "" {
		return nil, ErrRoleARNMissing
	}
	return method, nil
}
