package awskms

import (
	"errors"
	"net/url"
	"regexp"

	"github.com/openkcm/krypton/internal/sealer"
	"github.com/openkcm/krypton/internal/sealer/idp"
)

const TypeAwsKms sealer.Type = "awskms"

// AWS STS limits for the ExternalId of AssumeRole.
const (
	externalIDMinLength = 2
	externalIDMaxLength = 1224
)

var externalIDPattern = regexp.MustCompile(`^[\w+=,.@:/-]+$`)

var (
	ErrRegionMissing       = errors.New("region is missing")
	ErrRoleARNMissing      = errors.New("role ARN is missing")
	ErrExternalIDInvalid   = errors.New("external ID must be 2-1224 characters of letters, digits and _+=,.@:/-")
	ErrKeyARNMissing       = errors.New("provider key ARN is missing")
	ErrEncrypt             = errors.New("aws kms encrypt failed")
	ErrDecrypt             = errors.New("aws kms decrypt failed")
	ErrResultMissing       = errors.New("aws kms result missing from secure memory")
	ErrEndpointURLInvalid  = errors.New("endpoint URL must be an absolute https URL")
	ErrNoAuthMethod        = errors.New("no authentication method is set")
	ErrMultipleAuthMethods = errors.New("only one authentication method may be set")
)

type Config struct {
	Region      string `yaml:"region"`
	KMSEndpoint string `yaml:"kms_endpoint,omitempty"`
	STSEndpoint string `yaml:"sts_endpoint,omitempty"`
}

var _ sealer.SealerConfig = (*Config)(nil)

func (c *Config) ValidateSealerConfig() error {
	if c == nil || c.Region == "" {
		return ErrRegionMissing
	}
	for _, raw := range []string{c.KMSEndpoint, c.STSEndpoint} {
		if raw != "" && !httpsURL(raw) {
			return ErrEndpointURLInvalid
		}
	}
	return nil
}

func httpsURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

type Auth struct {
	RoleARN     string             `yaml:"role_arn"`
	ExternalID  string             `yaml:"external_id"`
	Static      *StaticCredentials `yaml:"static"`
	WebIdentity *idp.Credentials   `yaml:"web_identity"`
}

var _ sealer.SealerAuth = (*Auth)(nil)

func (m *Auth) ValidateSealerAuth() error {
	_, err := m.method()
	return err
}

func validExternalID(id string) bool {
	return len(id) >= externalIDMinLength && len(id) <= externalIDMaxLength && externalIDPattern.MatchString(id)
}
