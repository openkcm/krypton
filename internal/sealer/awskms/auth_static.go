package awskms

import (
	"errors"
	"regexp"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// AWS STS limits for the ExternalId of AssumeRole.
const (
	externalIDMinLength = 2
	externalIDMaxLength = 1224
)

var externalIDPattern = regexp.MustCompile(`^[\w+=,.@:/-]+$`)

var (
	ErrAccessKeyIDMissing     = errors.New("access key ID is missing")
	ErrSecretAccessKeyMissing = errors.New("secret access key is missing")
	ErrExternalIDInvalid      = errors.New("external ID must be 2-1224 characters of letters, digits and _+=,.@:/-")
)

type StaticCredentials struct {
	AccessKeyID     string `yaml:"access_key_id"`
	SecretAccessKey string `yaml:"secret_access_key"`
	ExternalID      string `yaml:"external_id"`
}

func (m *StaticCredentials) Validate() error {
	if m.AccessKeyID == "" {
		return ErrAccessKeyIDMissing
	}
	if m.SecretAccessKey == "" {
		return ErrSecretAccessKeyMissing
	}
	if m.ExternalID != "" && !validExternalID(m.ExternalID) {
		return ErrExternalIDInvalid
	}
	return nil
}

func validExternalID(id string) bool {
	return len(id) >= externalIDMinLength && len(id) <= externalIDMaxLength && externalIDPattern.MatchString(id)
}

type staticAuth struct {
	roleARN string
	creds   StaticCredentials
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
			if m.creds.ExternalID != "" {
				o.ExternalID = aws.String(m.creds.ExternalID)
			}
		},
	)
}
