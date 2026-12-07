package idp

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

const requestTimeout = 10 * time.Second

var (
	ErrTokenRequest = errors.New("identity token request failed")
	ErrTokenEmpty   = errors.New("identity provider returned an empty token")
)

var (
	httpClient = &http.Client{
		Timeout:       requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	oauthErrorCodes = []string{
		"invalid_request", "invalid_client", "invalid_grant",
		"unauthorized_client", "unsupported_grant_type", "invalid_scope",
	}
)

type Client struct {
	config *clientcredentials.Config
}

func NewClient(c Credentials) *Client {
	config := &clientcredentials.Config{
		ClientID:     c.ClientID,
		ClientSecret: c.ClientSecret,
		TokenURL:     c.TokenEndpoint,
		Scopes:       strings.Fields(c.Scope),
	}
	if audience := strings.TrimSpace(c.Audience); audience != "" {
		config.EndpointParams = url.Values{"audience": {audience}}
	}
	return &Client{config: config}
}

func (c *Client) Token(ctx context.Context) (string, error) {
	token, err := c.config.Token(context.WithValue(ctx, oauth2.HTTPClient, httpClient))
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
	case errors.As(err, &retrieveErr):
		return fmt.Errorf("%w: status %d", ErrTokenRequest, retrieveErr.Response.StatusCode)
	case errors.As(err, &urlErr) && urlErr.Timeout():
		return fmt.Errorf("%w: timed out", ErrTokenRequest)
	case errors.As(err, &urlErr):
		return fmt.Errorf("%w: endpoint unreachable", ErrTokenRequest)
	default:
		return fmt.Errorf("%w: invalid token response", ErrTokenRequest)
	}
}
