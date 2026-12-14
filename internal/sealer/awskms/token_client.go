package awskms

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

const tokenRequestTimeout = 10 * time.Second

var (
	ErrTokenRequest = errors.New("identity token request failed")
	ErrTokenEmpty   = errors.New("identity provider returned an empty token")
)

var oauthErrorCodes = []string{
	"invalid_request", "invalid_client", "invalid_grant",
	"unauthorized_client", "unsupported_grant_type", "invalid_scope",
}

type tokenClient struct {
	config     *clientcredentials.Config
	httpClient *http.Client
}

func newTokenClient(c WebIdentityCredentials) *tokenClient {
	config := &clientcredentials.Config{
		ClientID:     c.ClientID,
		ClientSecret: c.ClientSecret,
		TokenURL:     c.TokenEndpoint,
		Scopes:       strings.Fields(c.Scope),
	}
	if audience := strings.TrimSpace(c.Audience); audience != "" {
		config.EndpointParams = url.Values{"audience": {audience}}
	}
	return &tokenClient{
		config: config,
		httpClient: &http.Client{
			Timeout:       tokenRequestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func (m *tokenClient) Token(ctx context.Context) (string, error) {
	token, err := m.config.Token(context.WithValue(ctx, oauth2.HTTPClient, m.httpClient))
	if err != nil {
		return "", tokenError(err)
	}
	if token.AccessToken == "" {
		return "", ErrTokenEmpty
	}
	return token.AccessToken, nil
}

func tokenError(err error) error {
	var retrieveErr *oauth2.RetrieveError
	var urlErr *url.Error
	switch {
	case errors.As(err, &retrieveErr) && slices.Contains(oauthErrorCodes, retrieveErr.ErrorCode):
		return fmt.Errorf("%w: %s", ErrTokenRequest, retrieveErr.ErrorCode)
	case errors.As(err, &retrieveErr) && retrieveErr.Response != nil:
		return fmt.Errorf("%w: status %d", ErrTokenRequest, retrieveErr.Response.StatusCode)
	case errors.As(err, &urlErr) && urlErr.Timeout():
		return fmt.Errorf("%w: timed out", ErrTokenRequest)
	case errors.As(err, &urlErr):
		return fmt.Errorf("%w: endpoint unreachable", ErrTokenRequest)
	default:
		return fmt.Errorf("%w: invalid token response", ErrTokenRequest)
	}
}
