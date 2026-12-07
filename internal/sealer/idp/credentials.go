package idp

import (
	"errors"
	"net/url"
	"strings"
)

var (
	ErrTokenEndpointMissing   = errors.New("token endpoint is missing")
	ErrTokenEndpointInvalid   = errors.New("token endpoint must be an absolute https URL")
	ErrClientIDMissing        = errors.New("client ID is missing")
	ErrClientSecretMissing    = errors.New("client secret is missing")
	ErrScopeAudienceExclusive = errors.New("only one of scope or audience may be set")
)

type Credentials struct {
	TokenEndpoint string `yaml:"token_endpoint"`
	ClientID      string `yaml:"client_id"`
	ClientSecret  string `yaml:"client_secret"`
	Scope         string `yaml:"scope,omitempty"`
	Audience      string `yaml:"audience,omitempty"`
}

func (c *Credentials) Validate() error {
	if c.TokenEndpoint == "" {
		return ErrTokenEndpointMissing
	}
	if u, err := url.Parse(c.TokenEndpoint); err != nil || u.Scheme != "https" || u.Host == "" {
		return ErrTokenEndpointInvalid
	}
	if c.ClientID == "" {
		return ErrClientIDMissing
	}
	if c.ClientSecret == "" {
		return ErrClientSecretMissing
	}
	if strings.TrimSpace(c.Scope) != "" && strings.TrimSpace(c.Audience) != "" {
		return ErrScopeAudienceExclusive
	}
	return nil
}
