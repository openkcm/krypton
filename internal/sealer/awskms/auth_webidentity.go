package awskms

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

var (
	ErrTokenEndpointMissing   = errors.New("token endpoint is missing")
	ErrTokenEndpointInvalid   = errors.New("token endpoint must be an absolute https URL")
	ErrClientIDMissing        = errors.New("client ID is missing")
	ErrClientSecretMissing    = errors.New("client secret is missing")
	ErrScopeAudienceExclusive = errors.New("only one of scope or audience may be set")
)

type WebIdentityCredentials struct {
	TokenEndpoint string `yaml:"token_endpoint"`
	ClientID      string `yaml:"client_id"`
	ClientSecret  string `yaml:"client_secret"`
	Scope         string `yaml:"scope,omitempty"`
	Audience      string `yaml:"audience,omitempty"`
}

func (m *WebIdentityCredentials) Validate() error {
	if m.TokenEndpoint == "" {
		return ErrTokenEndpointMissing
	}
	if u, err := url.Parse(m.TokenEndpoint); err != nil || u.Scheme != "https" || u.Host == "" {
		return ErrTokenEndpointInvalid
	}
	if m.ClientID == "" {
		return ErrClientIDMissing
	}
	if m.ClientSecret == "" {
		return ErrClientSecretMissing
	}
	if strings.TrimSpace(m.Scope) != "" && strings.TrimSpace(m.Audience) != "" {
		return ErrScopeAudienceExclusive
	}
	return nil
}

type webIdentityAuth struct {
	roleARN string
	creds   WebIdentityCredentials
}

func (m webIdentityAuth) validate() error {
	return m.creds.Validate()
}

func (m webIdentityAuth) provider(config Config) aws.CredentialsProvider {
	stsClient := sts.NewFromConfig(aws.Config{Region: config.Region}, func(o *sts.Options) {
		o.BaseEndpoint = optionalURL(config.STSEndpoint)
	})
	retriever := identityTokenRetriever{client: newTokenClient(m.creds)}
	return stscreds.NewWebIdentityRoleProvider(stsClient, m.roleARN, retriever,
		func(o *stscreds.WebIdentityRoleOptions) {
			o.RoleSessionName = roleSessionName
		},
	)
}

type identityTokenRetriever struct {
	client *tokenClient
}

var _ stscreds.IdentityTokenRetriever = identityTokenRetriever{}

func (m identityTokenRetriever) GetIdentityToken() ([]byte, error) {
	token, err := m.client.Token(context.Background())
	if err != nil {
		return nil, err
	}
	return []byte(token), nil
}
