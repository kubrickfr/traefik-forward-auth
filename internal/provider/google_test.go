package provider

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// Tests

func TestGoogleName(t *testing.T) {
	p := Google{}
	assert.Equal(t, "google", p.Name())
}

func TestGoogleSetup(t *testing.T) {
	assert := assert.New(t)
	p := Google{}

	// Check validation
	err := p.Setup()
	if assert.Error(err) {
		assert.Equal("providers.google.client-id, providers.google.client-secret must be set", err.Error())
	}

	// Check setup
	p = Google{
		ClientID:     "id",
		ClientSecret: "secret",
	}
	err = p.Setup()
	assert.Nil(err)
	assert.Equal("https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/userinfo.email", p.Scope)
	assert.Equal("", p.Prompt)

	assert.Equal(&url.URL{
		Scheme: "https",
		Host:   "accounts.google.com",
		Path:   "/o/oauth2/auth",
	}, p.LoginURL)

	assert.Equal(&url.URL{
		Scheme: "https",
		Host:   "www.googleapis.com",
		Path:   "/oauth2/v3/token",
	}, p.TokenURL)

	assert.Equal(&url.URL{
		Scheme: "https",
		Host:   "www.googleapis.com",
		Path:   "/oauth2/v2/userinfo",
	}, p.UserURL)
}

func TestGoogleGetLoginURL(t *testing.T) {
	assert := assert.New(t)
	p := Google{
		ClientID:     "idtest",
		ClientSecret: "sectest",
		Scope:        "scopetest",
		Prompt:       "consent select_account",
		PKCE:         true,
		LoginURL: &url.URL{
			Scheme: "https",
			Host:   "google.com",
			Path:   "/auth",
		},
	}

	// Check url
	uri, err := url.Parse(p.GetLoginURL("http://example.com/_oauth", "state", testFlow, true))
	assert.Nil(err)
	assert.Equal("https", uri.Scheme)
	assert.Equal("google.com", uri.Host)
	assert.Equal("/auth", uri.Path)

	// Check query string: the challenge of the flow, but no nonce, as there is
	// no ID token to check it in
	qs := withoutFlowParams(t, uri.Query(), true, false)
	expectedQs := url.Values{
		"client_id":     []string{"idtest"},
		"redirect_uri":  []string{"http://example.com/_oauth"},
		"response_type": []string{"code"},
		"scope":         []string{"scopetest"},
		"prompt":        []string{"consent select_account"},
		"state":         []string{"state"},
	}
	assert.Equal(expectedQs, qs)

	// Without allowPrompt, as when the callback retries a login that failed
	// with login_required, the prompt is left out
	uri, err = url.Parse(p.GetLoginURL("http://example.com/_oauth", "state", testFlow, false))
	assert.Nil(err)
	qs = withoutFlowParams(t, uri.Query(), true, false)
	delete(expectedQs, "prompt")
	assert.Equal(expectedQs, qs)

	// Neither without PKCE nor without a verifier is there a challenge
	p.PKCE = false
	uri, err = url.Parse(p.GetLoginURL("http://example.com/_oauth", "state", testFlow, false))
	assert.Nil(err)
	assert.Equal(expectedQs, withoutFlowParams(t, uri.Query(), false, false))

	p.PKCE = true
	uri, err = url.Parse(p.GetLoginURL("http://example.com/_oauth", "state", FlowParams{}, false))
	assert.Nil(err)
	assert.Equal(expectedQs, withoutFlowParams(t, uri.Query(), false, false))
}

func TestGoogleExchangeCode(t *testing.T) {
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
			p := Google{
				ClientID:     "idtest",
				ClientSecret: "sectest",
				Scope:        "scopetest",
				Prompt:       "consent select_account",
				PKCE:         tc.pkce,
				TokenURL: &url.URL{
					Scheme: serverURL.Scheme,
					Host:   serverURL.Host,
					Path:   "/token",
				},
			}

			token, err := p.ExchangeCode("http://example.com/_oauth", "code", tc.flow)
			assert.Nil(err)
			assert.Equal("123456789", token)
		})
	}
}

func TestGoogleGetUser(t *testing.T) {
	assert := assert.New(t)

	// Setup server
	server, serverURL := NewOAuthServer(t, nil)
	defer server.Close()

	// Setup provider
	p := Google{
		ClientID:     "idtest",
		ClientSecret: "sectest",
		Scope:        "scopetest",
		Prompt:       "consent select_account",
		UserURL: &url.URL{
			Scheme: serverURL.Scheme,
			Host:   serverURL.Host,
			Path:   "/userinfo",
		},
	}

	userinfo, err := p.GetUser("123456789", testFlow)
	assert.Nil(err)

	assert.Equal(m{
		"email":          "example@example.com",
		"hd":             "example.com",
		"id":             "1",
		"verified_email": true,
	}, userinfo)
}

func TestGoogleExchangeCodeFailures(t *testing.T) {
	assertCallFails(t, []providerFailure{
		{
			name:    "error status",
			handler: serveStatus(500, `{"error":"invalid_grant","error_description":"secret-detail"}`),
			wantErr: "token endpoint returned HTTP 500",
		},
		{
			name:    "missing token",
			handler: serveStatus(200, `{"token_type":"Bearer"}`),
			wantErr: "token endpoint response has no access_token",
		},
		{
			name:    "oversized body",
			handler: serveOversized("access_token"),
			wantErr: "token endpoint response exceeds 1048576 bytes",
		},
		{
			name:    "stalled",
			handler: serveStalled,
			wantErr: "Client.Timeout exceeded",
			stalled: true,
		},
	}, googleExchangeCode)
}

func TestGoogleExchangeCodeDoesNotFollowRedirect(t *testing.T) {
	assertRedirectNotFollowed(t, http.StatusTemporaryRedirect, "token endpoint returned HTTP 307", googleExchangeCode)
}

func TestGoogleGetUserFailures(t *testing.T) {
	assertCallFails(t, []providerFailure{
		{
			name:    "unauthorized",
			handler: serveStatus(401, `{"error":{"code":401,"message":"secret-detail"}}`),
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
	}, googleGetUser)
}

func TestGoogleGetUserDoesNotFollowRedirect(t *testing.T) {
	assertRedirectNotFollowed(t, http.StatusFound, "user info endpoint returned HTTP 302", googleGetUser)
}

func TestGoogleGetUserEndlessBody(t *testing.T) {
	// The short timeout only limits the damage if the read is not bounded:
	// the call must stop at the size limit, long before the timeout would
	shortenClientTimeout(t)
	u := newProviderServer(t, serveEndless("id"))

	start := time.Now()
	err := googleGetUser(t, u)
	elapsed := time.Since(start)

	assert.ErrorContains(t, err, "user info endpoint response exceeds 1048576 bytes")
	assert.Less(t, elapsed, time.Second, "call should stop reading at the size limit")
}

// googleExchangeCode exchanges a code with a Google provider whose token
// endpoint is served at u
func googleExchangeCode(t *testing.T, u *url.URL) error {
	p := Google{
		ClientID:     "idtest",
		ClientSecret: "sectest",
		PKCE:         true,
		TokenURL:     u.JoinPath("/token"),
	}
	token, err := p.ExchangeCode("http://example.com/_oauth", "code", testFlow)
	assert.Empty(t, token)
	return err
}

// googleGetUser fetches the user info from a Google provider whose user info
// endpoint is served at u
func googleGetUser(t *testing.T, u *url.URL) error {
	p := Google{PKCE: true, UserURL: u.JoinPath("/userinfo")}
	_, err := p.GetUser("123456789", testFlow)
	return err
}
