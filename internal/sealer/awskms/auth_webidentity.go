package awskms

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/openkcm/krypton/internal/sealer/idp"
)

type webIdentityAuth struct {
	roleARN string
	creds   idp.Credentials
}

func (m webIdentityAuth) validate() error {
	return m.creds.Validate()
}

func (m webIdentityAuth) provider(config Config) aws.CredentialsProvider {
	stsClient := sts.NewFromConfig(aws.Config{Region: config.Region}, func(o *sts.Options) {
		o.BaseEndpoint = optionalURL(config.STSEndpoint)
	})
	retriever := identityTokenRetriever{client: idp.NewClient(m.creds)}
	return stscreds.NewWebIdentityRoleProvider(stsClient, m.roleARN, retriever,
		func(o *stscreds.WebIdentityRoleOptions) {
			o.RoleSessionName = roleSessionName
		},
	)
}

type identityTokenRetriever struct {
	client *idp.Client
}

var _ stscreds.IdentityTokenRetriever = identityTokenRetriever{}

func (m identityTokenRetriever) GetIdentityToken() ([]byte, error) {
	token, err := m.client.Token(context.Background())
	if err != nil {
		return nil, err
	}
	return []byte(token), nil
}
