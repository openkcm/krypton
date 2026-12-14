package awskms

import (
	"errors"
	"net/url"

	"github.com/openkcm/krypton/internal/sealer"
)

const TypeAwsKms sealer.Type = "awskms"

var (
	ErrRegionMissing      = errors.New("region is missing")
	ErrKeyARNMissing      = errors.New("provider key ARN is missing")
	ErrEncrypt            = errors.New("aws kms encrypt failed")
	ErrDecrypt            = errors.New("aws kms decrypt failed")
	ErrResultMissing      = errors.New("aws kms result missing from secure memory")
	ErrEndpointURLInvalid = errors.New("endpoint URL must be an absolute https URL")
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
