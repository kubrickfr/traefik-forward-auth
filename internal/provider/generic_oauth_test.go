package provider

import (
	"net/http"
	"net/http/httptest"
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
			PKCE:   true,
		},
	}
	err := p.Setup()
	if err != nil {
		t.Fatal(err)
	}

	// Check url
	uri, err := url.Parse(p.GetLoginURL("http://example.com/_oauth", "state", testFlow, true))
	assert.Nil(err)
	assert.Equal("https", uri.Scheme)
	assert.Equal("provider.com", uri.Host)
	assert.Equal("/oauth2/auth", uri.Path)

	// Check query string: the challenge of the flow, but no nonce, as there is
	// no ID token to check it in
	qs := withoutFlowParams(t, uri.Query(), true, false)
	expectedQs := url.Values{
		"client_id":     []string{"idtest"},
		"redirect_uri":  []string{"http://example.com/_oauth"},
		"response_type": []string{"code"},
		"scope":         []string{"scopetest"},
		"state":         []string{"state"},
	}
	assert.Equal(expectedQs, qs)

	// Neither without PKCE nor without a verifier is there a challenge
	p.PKCE = false
	uri, err = url.Parse(p.GetLoginURL("http://example.com/_oauth", "state", testFlow, true))
	assert.Nil(err)
	assert.Equal(expectedQs, withoutFlowParams(t, uri.Query(), false, false))

	p.PKCE = true
	uri, err = url.Parse(p.GetLoginURL("http://example.com/_oauth", "state", FlowParams{}, true))
	assert.Nil(err)
	assert.Equal(expectedQs, withoutFlowParams(t, uri.Query(), false, false))
}

func TestGenericOAuthExchangeCode(t *testing.T) {
	for _, tc := range []struct {
		name     string
		pkce     bool
		flow     FlowParams
		verifier string
	}{
		{name: "pkce", pkce: true, flow: testFlow, verifier: testFlow.PKCEVerifier},
		{name: "pkce off", pkce: false, flow: testFlow},
		{name: "no verifier", pkce: true, flow: FlowParams{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert := assert.New(t)

			// Setup server
			expected := url.Values{
				"client_id":     []string{"idtest"},
				"client_secret": []string{"sectest"},
				"code":          []string{"code"},
				"grant_type":    []string{"authorization_code"},
				"redirect_uri":  []string{"http://example.com/_oauth"},
			}
			if tc.verifier != "" {
				expected.Set("code_verifier", tc.verifier)
			}
			server, serverURL := NewOAuthServer(t, map[string]string{
				"token": expected.Encode(),
			})
			defer server.Close()

			// Setup provider
			p := GenericOAuth{
				AuthURL:       "https://provider.com/oauth2/auth",
				TokenURL:      serverURL.String() + "/token",
				UserURL:       "https://provider.com/oauth2/user",
				ClientID:      "idtest",
				ClientSecret:  "sectest",
				OAuthProvider: OAuthProvider{PKCE: tc.pkce},
			}
			err := p.Setup()
			if err != nil {
				t.Fatal(err)
			}

			// We force AuthStyleInParams to prevent the test failure when the
			// AuthStyleInHeader is attempted
			p.Config.Endpoint.AuthStyle = oauth2.AuthStyleInParams

			token, err := p.ExchangeCode("http://example.com/_oauth", "code", tc.flow)
			assert.Nil(err)
			assert.Equal("123456789", token)
		})
	}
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

	userinfo, err := p.GetUser("123456789", testFlow)
	assert.Nil(err)

	assert.Equal(m{
		"email":          "example@example.com",
		"hd":             "example.com",
		"id":             "1",
		"verified_email": true,
	}, userinfo)
}

func TestGenericOAuthExchangeCodeFailures(t *testing.T) {
	assertCallFails(t, []providerFailure{
		{
			name:    "error status",
			handler: serveStatus(400, `{"error":"invalid_grant","error_description":"secret-detail"}`),
			wantErr: "token endpoint returned HTTP 400 (invalid_grant)",
		},
		{
			name:    "error status without a JSON body",
			handler: serveStatus(502, `<html>secret-detail</html>`),
			wantErr: "token endpoint returned HTTP 502",
		},
		{
			// Some servers report errors with a 2xx status
			name:    "error code with a 2xx status",
			handler: serveStatus(200, `{"error":"access_denied","error_description":"secret-detail"}`),
			wantErr: "token endpoint returned HTTP 200 (access_denied)",
		},
		{
			// Free text in the error code is dropped like the description
			name:    "error code that is not a code",
			handler: serveStatus(400, `{"error":"no such user secret-detail"}`),
			wantErr: "token endpoint returned HTTP 400",
		},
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
	}, genericOAuthExchangeCode)
}

func TestGenericOAuthExchangeCodeDoesNotFollowRedirect(t *testing.T) {
	assertRedirectNotFollowed(t, http.StatusTemporaryRedirect, "token endpoint returned HTTP 307", genericOAuthExchangeCode)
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
	}, genericOAuthGetUser("header"))
}

func TestGenericOAuthGetUserDoesNotFollowRedirect(t *testing.T) {
	// With the token in the query, following the redirect would send it to
	// the target in the Referer header
	assertRedirectNotFollowed(t, http.StatusFound, "user info endpoint returned HTTP 302", genericOAuthGetUser("query"))
}

// genericOAuthExchangeCode exchanges a code with a generic-oauth provider
// whose token endpoint is served at u
func genericOAuthExchangeCode(t *testing.T, u *url.URL) error {
	p := GenericOAuth{
		AuthURL:       "https://provider.com/oauth2/auth",
		TokenURL:      u.JoinPath("/token").String(),
		UserURL:       "https://provider.com/oauth2/user",
		ClientID:      "idtest",
		ClientSecret:  "sectest",
		OAuthProvider: OAuthProvider{PKCE: true},
	}
	if err := p.Setup(); err != nil {
		t.Fatal(err)
	}
	p.Config.Endpoint.AuthStyle = oauth2.AuthStyleInParams

	token, err := p.ExchangeCode("http://example.com/_oauth", "code", testFlow)
	assert.Empty(t, token)
	return err
}

// genericOAuthGetUser returns a call that fetches the user info from a
// generic-oauth provider whose user info endpoint is served at u, presenting
// the token in the given style
func genericOAuthGetUser(tokenStyle string) providerCall {
	return func(t *testing.T, u *url.URL) error {
		p := GenericOAuth{
			AuthURL:      "https://provider.com/oauth2/auth",
			TokenURL:     "https://provider.com/oauth2/token",
			UserURL:      u.JoinPath("/userinfo").String(),
			ClientID:     "idtest",
			ClientSecret: "sectest",
			TokenStyle:   tokenStyle,
		}
		if err := p.Setup(); err != nil {
			t.Fatal(err)
		}
		_, err := p.GetUser("123456789", testFlow)
		return err
	}
}

func TestGenericOAuthGetUserErrorOmitsQueryToken(t *testing.T) {
	const token = "secret-access-token"

	for _, tc := range []struct {
		name    string
		userURL func(t *testing.T) string
	}{
		{
			name: "stalled",
			userURL: func(t *testing.T) string {
				shortenClientTimeout(t)
				u := newProviderServer(t, func(w http.ResponseWriter, r *http.Request) {
					assert.Equal(t, token, r.URL.Query().Get("access_token"), "token should be sent in the query")
					serveStalled(w, r)
				})
				return u.JoinPath("/userinfo").String()
			},
		},
		{
			name: "refused",
			userURL: func(t *testing.T) string {
				// Nothing listens on the port of a closed server
				server := httptest.NewServer(http.NotFoundHandler())
				server.Close()
				return server.URL + "/userinfo"
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := GenericOAuth{
				AuthURL:      "https://provider.com/oauth2/auth",
				TokenURL:     "https://provider.com/oauth2/token",
				UserURL:      tc.userURL(t),
				ClientID:     "idtest",
				ClientSecret: "sectest",
				TokenStyle:   "query",
			}
			if err := p.Setup(); err != nil {
				t.Fatal(err)
			}

			_, err := p.GetUser(token, testFlow)
			if assert.Error(t, err) {
				assert.Contains(t, err.Error(), "user info request failed: ")
				assert.NotContains(t, err.Error(), token, "error should not carry the request URL")
			}
		})
	}
}
