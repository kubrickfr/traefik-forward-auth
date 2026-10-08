package provider

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/oauth2"
)

// Tests

func TestGenericOAuthName(t *testing.T) {
	p := GenericOAuth{}
	assert.Equal(t, "generic-oauth", p.Name())
}

func TestGenericOAuthSetup(t *testing.T) {
	assert := assert.New(t)
	p := GenericOAuth{}

	// Check validation
	err := p.Setup()
	if assert.Error(err) {
		assert.Equal("providers.generic-oauth.auth-url, providers.generic-oauth.token-url, providers.generic-oauth.user-url, providers.generic-oauth.client-id, providers.generic-oauth.client-secret must be set", err.Error())
	}

	// Check setup
	p = GenericOAuth{
		AuthURL:      "https://provider.com/oauth2/auth",
		TokenURL:     "https://provider.com/oauth2/token",
		UserURL:      "https://provider.com/oauth2/user",
		ClientID:     "id",
		ClientSecret: "secret",
	}
	err = p.Setup()
	assert.Nil(err)
}

func TestGenericOAuthGetLoginURL(t *testing.T) {
	assert := assert.New(t)
	p := GenericOAuth{
		AuthURL:      "https://provider.com/oauth2/auth",
		TokenURL:     "https://provider.com/oauth2/token",
		UserURL:      "https://provider.com/oauth2/user",
		ClientID:     "idtest",
		ClientSecret: "secret",
		OAuthProvider: OAuthProvider{
			Scopes: []string{"scopetest"},
		},
	}
	err := p.Setup()
	if err != nil {
		t.Fatal(err)
	}

	// Check url
	uri, err := url.Parse(p.GetLoginURL("http://example.com/_oauth", "state", true))
	assert.Nil(err)
	assert.Equal("https", uri.Scheme)
	assert.Equal("provider.com", uri.Host)
	assert.Equal("/oauth2/auth", uri.Path)

	// Check query string
	qs := uri.Query()
	expectedQs := url.Values{
		"client_id":     []string{"idtest"},
		"redirect_uri":  []string{"http://example.com/_oauth"},
		"response_type": []string{"code"},
		"scope":         []string{"scopetest"},
		"state":         []string{"state"},
	}
	assert.Equal(expectedQs, qs)
}

func TestGenericOAuthExchangeCode(t *testing.T) {
	assert := assert.New(t)

	// Setup server
	expected := url.Values{
		"client_id":     []string{"idtest"},
		"client_secret": []string{"sectest"},
		"code":          []string{"code"},
		"grant_type":    []string{"authorization_code"},
		"redirect_uri":  []string{"http://example.com/_oauth"},
	}
	server, serverURL := NewOAuthServer(t, map[string]string{
		"token": expected.Encode(),
	})
	defer server.Close()

	// Setup provider
	p := GenericOAuth{
		AuthURL:      "https://provider.com/oauth2/auth",
		TokenURL:     serverURL.String() + "/token",
		UserURL:      "https://provider.com/oauth2/user",
		ClientID:     "idtest",
		ClientSecret: "sectest",
	}
	err := p.Setup()
	if err != nil {
		t.Fatal(err)
	}

	// We force AuthStyleInParams to prevent the test failure when the
	// AuthStyleInHeader is attempted
	p.Config.Endpoint.AuthStyle = oauth2.AuthStyleInParams

	token, err := p.ExchangeCode("http://example.com/_oauth", "code")
	assert.Nil(err)
	assert.Equal("123456789", token)
}

func TestGenericOAuthGetUser(t *testing.T) {
	assert := assert.New(t)

	// Setup server
	server, serverURL := NewOAuthServer(t, nil)
	defer server.Close()

	// Setup provider
	p := GenericOAuth{
		AuthURL:      "https://provider.com/oauth2/auth",
		TokenURL:     "https://provider.com/oauth2/token",
		UserURL:      serverURL.String() + "/userinfo",
		ClientID:     "idtest",
		ClientSecret: "sectest",
	}
	err := p.Setup()
	if err != nil {
		t.Fatal(err)
	}

	// We force AuthStyleInParams to prevent the test failure when the
	// AuthStyleInHeader is attempted
	p.Config.Endpoint.AuthStyle = oauth2.AuthStyleInParams

	userinfo, err := p.GetUser("123456789")
	assert.Nil(err)

	assert.Equal(m{
		"email":          "example@example.com",
		"hd":             "example.com",
		"id":             "1",
		"verified_email": true,
	}, userinfo)
}

func TestGenericOAuthExchangeCodeFailures(t *testing.T) {
	// The oauth2 library checks the status itself, and echoes the body of an
	// error response in its error, so only a bounded body and the client
	// timeout are checked here
	assertCallFails(t, []providerFailure{
		{
			name:    "oversized body",
			handler: serveOversized("access_token"),
			wantErr: "cannot parse json",
		},
		{
			// The client timeout, not the 5-second deadline, cuts it short
			name:    "stalled",
			handler: serveStalled,
			wantErr: "Client.Timeout exceeded",
			stalled: true,
		},
	}, func(u *url.URL) error {
		p := GenericOAuth{
			AuthURL:      "https://provider.com/oauth2/auth",
			TokenURL:     u.JoinPath("/token").String(),
			UserURL:      "https://provider.com/oauth2/user",
			ClientID:     "idtest",
			ClientSecret: "sectest",
		}
		if err := p.Setup(); err != nil {
			t.Fatal(err)
		}
		p.Config.Endpoint.AuthStyle = oauth2.AuthStyleInParams

		token, err := p.ExchangeCode("http://example.com/_oauth", "code")
		assert.Empty(t, token)
		return err
	})
}

func TestGenericOAuthGetUserFailures(t *testing.T) {
	assertCallFails(t, []providerFailure{
		{
			name:    "unauthorized",
			handler: serveStatus(401, `{"error":"invalid_token","error_description":"secret-detail"}`),
			wantErr: "user info endpoint returned HTTP 401",
		},
		{
			name:    "oversized body",
			handler: serveOversized("id"),
			wantErr: "user info endpoint response exceeds 1048576 bytes",
		},
		{
			name:    "stalled",
			handler: serveStalled,
			wantErr: "Client.Timeout exceeded",
			stalled: true,
		},
	}, func(u *url.URL) error {
		p := GenericOAuth{
			AuthURL:      "https://provider.com/oauth2/auth",
			TokenURL:     "https://provider.com/oauth2/token",
			UserURL:      u.JoinPath("/userinfo").String(),
			ClientID:     "idtest",
			ClientSecret: "sectest",
			TokenStyle:   "header",
		}
		if err := p.Setup(); err != nil {
			t.Fatal(err)
		}
		_, err := p.GetUser("123456789")
		return err
	})
}
