package provider

import (
	"context"
	"time"
	// "net/url"

	"golang.org/x/oauth2"
)

// Providers contains all the implemented providers
type Providers struct {
	Google       Google       `mapstructure:"google"`
	OIDC         OIDC         `mapstructure:"oidc"`
	GenericOAuth GenericOAuth `mapstructure:"generic-oauth"`
}

// Provider is used to authenticate users
type Provider interface {
	Name() string
	GetLoginURL(redirectURI, state string, secrets FlowSecrets, allowPrompt bool) string
	ExchangeCode(redirectURI, code string, secrets FlowSecrets) (string, error)
	GetUser(token string, secrets FlowSecrets) (any, error)
	Setup() error
}

// FlowSecrets holds the per-login secrets that bind an authorization request to
// the callback that completes it. The caller must derive them from something
// only the browser that started the flow holds, and must derive the same values
// again when that browser comes back to the callback.
type FlowSecrets struct {
	// CodeVerifier is the PKCE code verifier (RFC 7636). Its S256 challenge is
	// sent on the authorize request and the verifier itself on the token
	// exchange, so a code obtained through any other authorize request cannot
	// be redeemed here.
	CodeVerifier string
	// Nonce is the OpenID Connect nonce. It is sent on the authorize request
	// and must be asserted against the "nonce" claim of the returned ID token.
	// Providers that read a userinfo endpoint rather than an ID token have
	// nothing to assert it against and ignore it.
	Nonce string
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

// OAuthGetLoginURL provides a base "GetLoginURL" for proiders using OAauth2.
// Any extra options are appended to the ones common to every provider.
func (p *OAuthProvider) OAuthGetLoginURL(redirectURI, state string, secrets FlowSecrets, allowPrompt bool, extra ...oauth2.AuthCodeOption) string {
	config := p.ConfigCopy(redirectURI)

	options := append([]oauth2.AuthCodeOption{oauth2.S256ChallengeOption(secrets.CodeVerifier)}, extra...)
	if p.Prompt != "" && allowPrompt {
		options = append(options, oauth2.SetAuthURLParam("prompt", p.Prompt))
	}
	if p.Resource != "" {
		options = append(options, oauth2.SetAuthURLParam("resource", p.Resource))
	}

	return config.AuthCodeURL(state, options...)
}

// OAuthExchangeCode provides a base "ExchangeCode" for proiders using OAauth2
func (p *OAuthProvider) OAuthExchangeCode(redirectURI, code string, secrets FlowSecrets) (*oauth2.Token, error) {
	config := p.ConfigCopy(redirectURI)

	ctx, cancel := context.WithDeadline(p.ctx, time.Now().Add(5*time.Second))
	defer cancel()

	return config.Exchange(ctx, code, oauth2.VerifierOption(secrets.CodeVerifier))
}
