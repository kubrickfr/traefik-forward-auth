package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
	// "net/url"

	"golang.org/x/oauth2"
)

// httpClient makes every request to a provider's token and user info
// endpoints. The auth callback makes two of them in sequence, and the server's
// 30-second write timeout cannot cut them short: once it expires the response
// fails, but the handler keeps waiting on the provider. Without a timeout here
// a stalled provider would hold the callback goroutine forever. 10 seconds per
// call keeps both calls inside the write timeout. It is a variable so that
// tests can shorten the timeout.
var httpClient = &http.Client{Timeout: 10 * time.Second}

// maxResponseSize bounds the body read from a provider response. Token and
// user info responses are a few kilobytes at most.
const maxResponseSize = 1 << 20

// decodeResponse decodes the JSON body of a provider response into v. It fails
// on a non-2xx status without reading the body, which may carry tokens or error
// details that would end up in the logs, and on a body larger than
// maxResponseSize rather than decoding a truncated one. what names the endpoint
// in errors.
func decodeResponse(res *http.Response, what string, v any) error {
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("%s returned HTTP %d", what, res.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponseSize+1))
	if err != nil {
		return fmt.Errorf("reading %s response: %w", what, err)
	}
	if len(body) > maxResponseSize {
		return fmt.Errorf("%s response exceeds %d bytes", what, maxResponseSize)
	}

	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("decoding %s response: %w", what, err)
	}
	return nil
}

// Providers contains all the implemented providers
type Providers struct {
	Google       Google       `mapstructure:"google"`
	OIDC         OIDC         `mapstructure:"oidc"`
	GenericOAuth GenericOAuth `mapstructure:"generic-oauth"`
}

// Provider is used to authenticate users
type Provider interface {
	Name() string
	GetLoginURL(redirectURI, state string, allowPrompt bool) string
	ExchangeCode(redirectURI, code string) (string, error)
	GetUser(token string) (any, error)
	Setup() error
}

type token struct {
	Token string `json:"access_token"`
}

// OAuthProvider is a provider using the oauth2 library
type OAuthProvider struct {
	Scopes   []string `mapstructure:"scopes"`
	Prompt   string   `mapstructure:"prompt"`
	Resource string   `mapstructure:"resource"`

	Config *oauth2.Config
	ctx    context.Context
}

// ConfigCopy returns a copy of the oauth2 config with the given redirectURI
// which ensures the underlying config is not modified
func (p *OAuthProvider) ConfigCopy(redirectURI string) oauth2.Config {
	config := *p.Config
	config.RedirectURL = redirectURI
	return config
}

// OAuthGetLoginURL provides a base "GetLoginURL" for proiders using OAauth2
func (p *OAuthProvider) OAuthGetLoginURL(redirectURI, state string, allowPrompt bool) string {
	config := p.ConfigCopy(redirectURI)

	var options []oauth2.AuthCodeOption
	if p.Prompt != "" && allowPrompt {
		options = append(options, oauth2.SetAuthURLParam("prompt", p.Prompt))
	}
	if p.Resource != "" {
		options = append(options, oauth2.SetAuthURLParam("resource", p.Resource))
	}

	return config.AuthCodeURL(state, options...)
}

// OAuthExchangeCode provides a base "ExchangeCode" for proiders using OAauth2
func (p *OAuthProvider) OAuthExchangeCode(redirectURI, code string) (*oauth2.Token, error) {
	config := p.ConfigCopy(redirectURI)

	ctx, cancel := context.WithDeadline(p.ctx, time.Now().Add(5*time.Second))
	defer cancel()

	// The deadline is the tighter bound, but going through httpClient rather
	// than http.DefaultClient keeps every provider call on the same client.
	// The oauth2 library checks the status and bounds the body itself.
	ctx = context.WithValue(ctx, oauth2.HTTPClient, httpClient)

	return config.Exchange(ctx, code)
}
