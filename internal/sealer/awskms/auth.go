package awskms

import "github.com/aws/aws-sdk-go-v2/aws"

const roleSessionName = "krypton"

type awsAuth interface {
	validate() error
	provider(config Config) aws.CredentialsProvider
}

func (m *Auth) method() (awsAuth, error) {
	var method awsAuth
	switch {
	case m == nil:
		return nil, ErrNoAuthMethod
	case m.Static != nil && m.WebIdentity != nil:
		return nil, ErrMultipleAuthMethods
	case m.Static != nil:
		method = staticAuth{roleARN: m.RoleARN, externalID: m.ExternalID, creds: *m.Static}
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
	if m.ExternalID != "" && !validExternalID(m.ExternalID) {
		return nil, ErrExternalIDInvalid
	}
	return method, nil
}
