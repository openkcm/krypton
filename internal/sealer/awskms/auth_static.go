package awskms

import (
	"errors"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

var (
	ErrAccessKeyIDMissing     = errors.New("access key ID is missing")
	ErrSecretAccessKeyMissing = errors.New("secret access key is missing")
)

type StaticCredentials struct {
	AccessKeyID     string `yaml:"access_key_id"`
	SecretAccessKey string `yaml:"secret_access_key"`
}

func (s *StaticCredentials) Validate() error {
	if s.AccessKeyID == "" {
		return ErrAccessKeyIDMissing
	}
	if s.SecretAccessKey == "" {
		return ErrSecretAccessKeyMissing
	}
	return nil
}

type staticAuth struct {
	roleARN    string
	externalID string
	creds      StaticCredentials
}

func (a staticAuth) validate() error {
	return a.creds.Validate()
}

func (a staticAuth) provider(config Config) aws.CredentialsProvider {
	base := aws.Config{
		Region:      config.Region,
		Credentials: credentials.NewStaticCredentialsProvider(a.creds.AccessKeyID, a.creds.SecretAccessKey, ""),
	}
	return stscreds.NewAssumeRoleProvider(
		sts.NewFromConfig(base, func(o *sts.Options) { o.BaseEndpoint = optionalURL(config.STSEndpoint) }),
		a.roleARN,
		func(o *stscreds.AssumeRoleOptions) {
			o.RoleSessionName = roleSessionName
			if a.externalID != "" {
				o.ExternalID = aws.String(a.externalID)
			}
		},
	)
}
