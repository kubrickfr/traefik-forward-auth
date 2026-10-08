package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"golang.org/x/oauth2"
)

// GenericOAuth provider
type GenericOAuth struct {
	AuthURL      string `mapstructure:"auth-url"`
	TokenURL     string `mapstructure:"token-url"`
	UserURL      string `mapstructure:"user-url"`
	ClientID     string `mapstructure:"client-id"`
	ClientSecret string `mapstructure:"client-secret"`
	// TokenStyle defines how token is presented when querying the User URL.
	// 	Allowed values: "header", "query"
	TokenStyle string `mapstructure:"token-style"`

	OAuthProvider `mapstructure:",squash"`
}

// Name returns the name of the provider
func (o *GenericOAuth) Name() string {
	return "generic-oauth"
}

// Setup performs validation and setup
func (o *GenericOAuth) Setup() error {
	// Check params
	if o.AuthURL == "" || o.TokenURL == "" || o.UserURL == "" || o.ClientID == "" || o.ClientSecret == "" {
		return errors.New("providers.generic-oauth.auth-url, providers.generic-oauth.token-url, providers.generic-oauth.user-url, providers.generic-oauth.client-id, providers.generic-oauth.client-secret must be set")
	}

	// Create oauth2 config
	o.Config = &oauth2.Config{
		ClientID:     o.ClientID,
		ClientSecret: o.ClientSecret,
		Endpoint: oauth2.Endpoint{
			AuthURL:  o.AuthURL,
			TokenURL: o.TokenURL,
		},
		Scopes: o.Scopes,
	}

	o.ctx = context.Background()

	return nil
}

// GetLoginURL provides the login url for the given redirect uri and state
func (o *GenericOAuth) GetLoginURL(redirectURI, state string, flow FlowParams, allowPrompt bool) string {
	return o.OAuthGetLoginURL(redirectURI, state, flow, allowPrompt)
}

// ExchangeCode exchanges the given redirect uri and code for a token
func (o *GenericOAuth) ExchangeCode(redirectURI, code string, flow FlowParams) (string, error) {
	token, err := o.OAuthExchangeCode(redirectURI, code, flow)
	if err != nil {
		return "", err
	}

	return token.AccessToken, nil
}

// GetUser uses the given token and returns a UserID. There is no ID token,
// and so no nonce to check: the flow binds the login through PKCE only.
func (o *GenericOAuth) GetUser(token string, _ FlowParams) (any, error) {
	req, err := http.NewRequest("GET", o.UserURL, nil)
	if err != nil {
		return "", err
	}

	if o.TokenStyle == "header" {
		req.Header.Add("Authorization", fmt.Sprintf("Bearer %s", token))
	} else if o.TokenStyle == "query" {
		q := req.URL.Query()
		q.Add("access_token", token)
		req.URL.RawQuery = q.Encode()
	}

	res, err := httpClient.Do(req)
	if err != nil {
		// The *url.Error from Do quotes the request URL, which carries the
		// access token when TokenStyle is "query", and the callback logs this
		// error. Keep only the cause; the URL is the configured one anyway.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return "", fmt.Errorf("user info request failed: %w", err)
	}
	defer res.Body.Close()

	var userinfo any
	if err := decodeResponse(res, "user info endpoint", &userinfo); err != nil {
		return "", err
	}
	return userinfo, nil
}
