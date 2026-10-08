package provider

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"golang.org/x/oauth2"
)

// Google provider
type Google struct {
	ClientID     string `mapstructure:"client-id"`
	ClientSecret string `mapstructure:"client-secret"`
	// Scope defines list of requested scopes. Space separated.
	Scope string
	// Prompt defines list of OpenID prompt options. Space separated.
	Prompt string `mapstructure:"prompt"`
	// PKCE sends a PKCE challenge, RFC 7636, with every authorization request
	// and its verifier with the token request, see FlowParams. It is on by
	// default through the viper default config.go sets; the zero value, which
	// a struct literal gets, and only tests build providers that way, is off.
	PKCE bool `mapstructure:"pkce"`

	LoginURL *url.URL
	TokenURL *url.URL
	UserURL  *url.URL
}

// Name returns the name of the provider
func (g *Google) Name() string {
	return "google"
}

// Setup performs validation and setup
func (g *Google) Setup() error {
	if g.ClientID == "" || g.ClientSecret == "" {
		return errors.New("providers.google.client-id, providers.google.client-secret must be set")
	}

	// Set static values
	g.Scope = "https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/userinfo.email"
	g.LoginURL = &url.URL{
		Scheme: "https",
		Host:   "accounts.google.com",
		Path:   "/o/oauth2/auth",
	}
	g.TokenURL = &url.URL{
		Scheme: "https",
		Host:   "www.googleapis.com",
		Path:   "/oauth2/v3/token",
	}
	g.UserURL = &url.URL{
		Scheme: "https",
		Host:   "www.googleapis.com",
		Path:   "/oauth2/v2/userinfo",
	}

	return nil
}

// GetLoginURL provides the login url for the given redirect uri and state.
// The configured prompt is only sent when allowPrompt is set: the callback
// retries a login that failed with login_required and the like without it,
// and sending it regardless would fail the retry the same way, in a loop.
//
// No nonce is sent: the user is read from the user info endpoint with the
// access token, not from an ID token, so there is nothing to check it in, and
// the flow binds the login through PKCE only.
func (g *Google) GetLoginURL(redirectURI, state string, flow FlowParams, allowPrompt bool) string {
	q := url.Values{}
	q.Set("client_id", g.ClientID)
	q.Set("response_type", "code")
	q.Set("scope", g.Scope)
	if g.Prompt != "" && allowPrompt {
		q.Set("prompt", g.Prompt)
	}
	q.Set("redirect_uri", redirectURI)
	q.Set("state", state)
	if g.PKCE && flow.PKCEVerifier != "" {
		q.Set("code_challenge", oauth2.S256ChallengeFromVerifier(flow.PKCEVerifier))
		q.Set("code_challenge_method", "S256")
	}

	var u url.URL
	u = *g.LoginURL
	u.RawQuery = q.Encode()

	return u.String()
}

// ExchangeCode exchanges the given redirect uri and code for a token
func (g *Google) ExchangeCode(redirectURI, code string, flow FlowParams) (string, error) {
	form := url.Values{}
	form.Set("client_id", g.ClientID)
	form.Set("client_secret", g.ClientSecret)
	form.Set("grant_type", "authorization_code")
	form.Set("redirect_uri", redirectURI)
	form.Set("code", code)
	if g.PKCE && flow.PKCEVerifier != "" {
		form.Set("code_verifier", flow.PKCEVerifier)
	}

	res, err := httpClient.PostForm(g.TokenURL.String(), form)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()

	var token token
	if err := decodeResponse(res, "token endpoint", &token); err != nil {
		return "", err
	}
	if token.Token == "" {
		return "", errors.New("token endpoint response has no access_token")
	}

	return token.Token, nil
}

// GetUser uses the given token and returns a userID located at the json path
func (g *Google) GetUser(token string, _ FlowParams) (any, error) {
	req, err := http.NewRequest("GET", g.UserURL.String(), nil)
	if err != nil {
		return "", err
	}

	req.Header.Add("Authorization", fmt.Sprintf("Bearer %s", token))
	res, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()

	var userinfo any
	if err := decodeResponse(res, "user info endpoint", &userinfo); err != nil {
		return "", err
	}
	return userinfo, nil
}
