package awskms

import "github.com/aws/aws-sdk-go-v2/aws"

const roleSessionName = "krypton"

type awsAuth interface {
	validate() error
	provider(config Config) aws.CredentialsProvider
}

func (a *Auth) method() (awsAuth, error) {
	var method awsAuth
	switch {
	case a == nil:
		return nil, ErrNoAuthMethod
	case a.Static != nil && a.WebIdentity != nil:
		return nil, ErrMultipleAuthMethods
	case a.Static != nil:
		method = staticAuth{roleARN: a.RoleARN, externalID: a.ExternalID, creds: *a.Static}
	case a.WebIdentity != nil:
		method = webIdentityAuth{roleARN: a.RoleARN, creds: *a.WebIdentity}
	default:
		return nil, ErrNoAuthMethod
	}
	if err := method.validate(); err != nil {
		return nil, err
	}
	if a.RoleARN == "" {
		return nil, ErrRoleARNMissing
	}
	if a.ExternalID != "" && !validExternalID(a.ExternalID) {
		return nil, ErrExternalIDInvalid
	}
	return method, nil
}
