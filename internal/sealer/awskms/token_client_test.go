package awskms

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTokenClient(t *testing.T) {
	// given
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "client_credentials", r.PostFormValue("grant_type"))
		assert.Equal(t, "sts.amazonaws.com", r.PostFormValue("audience"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"jwt","token_type":"Bearer"}`)
	}))
	defer server.Close()

	client := newTokenClient(WebIdentityCredentials{
		TokenEndpoint: server.URL,
		ClientID:      "client",
		ClientSecret:  "secret",
		Audience:      "sts.amazonaws.com",
	})

	// when
	token, err := client.Token(t.Context())

	// then
	require.NoError(t, err)
	assert.Equal(t, "jwt", token)
}
