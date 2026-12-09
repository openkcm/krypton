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

func (m *StaticCredentials) Validate() error {
	if m.AccessKeyID == "" {
		return ErrAccessKeyIDMissing
	}
	if m.SecretAccessKey == "" {
		return ErrSecretAccessKeyMissing
	}
	return nil
}

type staticAuth struct {
	roleARN    string
	externalID string
	creds      StaticCredentials
}

func (m staticAuth) validate() error {
	return m.creds.Validate()
}

func (m staticAuth) provider(config Config) aws.CredentialsProvider {
	base := aws.Config{
		Region:      config.Region,
		Credentials: credentials.NewStaticCredentialsProvider(m.creds.AccessKeyID, m.creds.SecretAccessKey, ""),
	}
	return stscreds.NewAssumeRoleProvider(
		sts.NewFromConfig(base, func(o *sts.Options) { o.BaseEndpoint = optionalURL(config.STSEndpoint) }),
		m.roleARN,
		func(o *stscreds.AssumeRoleOptions) {
			o.RoleSessionName = roleSessionName
			if m.externalID != "" {
				o.ExternalID = aws.String(m.externalID)
			}
		},
	)
}
