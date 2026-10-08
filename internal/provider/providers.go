package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"golang.org/x/oauth2"
)

// CallTimeout bounds each request to a provider's token and user info
// endpoints. The auth callback makes two of them in sequence, and the server's
// 30-second write timeout cannot cut them short: once it expires the response
// fails, but the handler keeps waiting on the provider. Without a timeout here
// a stalled provider would hold the callback goroutine forever. 10 seconds per
// call keeps both calls inside the write timeout, which the server's tests
// check against this value.
const CallTimeout = 10 * time.Second

// httpClient makes every request to a provider's token and user info
// endpoints, giving up after CallTimeout. It does not follow redirects, see
// newHTTPClient. It is a variable so that tests can shorten the timeout.
var httpClient = newHTTPClient(CallTimeout)

// newHTTPClient returns a client for provider calls that gives up after
// timeout and does not follow redirects. The endpoints are fixed by
// configuration and have no reason to redirect, and following one would hand
// credentials to whichever host the provider names: a 307 or 308 from the
// token endpoint replays the POST body, authorization code and client secret
// included, and any redirect sends the original URL, with the access token
// under token-style "query", in the Referer header. The 3xx response is
// returned as is instead, and fails as a non-2xx status.
func newHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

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
//
// The flow passed to GetLoginURL, ExchangeCode and GetUser is that of one login
// flow: the caller derives it when it starts the flow, and again, identically,
// when the provider sends the user back to the callback.
type Provider interface {
	Name() string
	GetLoginURL(redirectURI, state string, flow FlowParams, allowPrompt bool) string
	ExchangeCode(redirectURI, code string, flow FlowParams) (string, error)
	GetUser(token string, flow FlowParams) (any, error)
	Setup() error
}

// FlowParams holds the values that bind one login flow to the browser that
// started it, so that an authorization code or ID token issued for another
// flow is refused, even when replayed with the valid state and CSRF cookie of
// a flow of the attacker's own. An empty field leaves out what it is for.
type FlowParams struct {
	// PKCEVerifier is the PKCE code verifier of the flow, RFC 7636: its S256
	// challenge goes with the authorization request, and the verifier itself
	// with the token request, so that the provider redeems the code only for
	// the client that requested it. Providers send it only when their "pkce"
	// option is set. It is a secret of the flow and must never be logged.
	PKCEVerifier string
	// Nonce is the OpenID Connect nonce of the flow, which the OIDC provider
	// sends with the authorization request and requires the ID token to carry
	// back, whatever its "pkce" option; empty, it requires the ID token to
	// carry none. It is not a secret, the login URL carries it in the clear.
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
	// PKCE sends a PKCE challenge, RFC 7636, with every authorization request
	// and its verifier with the token request, see FlowParams. It is on by
	// default through the viper default config.go sets; the zero value, which
	// a struct literal gets, and only tests build providers that way, is off.
	// A provider that does not support PKCE ignores both, as RFC 6749 has it
	// do with unknown parameters, but then does not bind the code either; turn
	// this off only for a provider that rejects them. The OIDC provider binds
	// the ID token with the nonce either way.
	PKCE bool `mapstructure:"pkce"`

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
// It adds the PKCE challenge of the flow when PKCE is on, then the extra
// options of the provider.
func (p *OAuthProvider) OAuthGetLoginURL(redirectURI, state string, flow FlowParams, allowPrompt bool, extra ...oauth2.AuthCodeOption) string {
	config := p.ConfigCopy(redirectURI)

	var options []oauth2.AuthCodeOption
	if p.Prompt != "" && allowPrompt {
		options = append(options, oauth2.SetAuthURLParam("prompt", p.Prompt))
	}
	if p.Resource != "" {
		options = append(options, oauth2.SetAuthURLParam("resource", p.Resource))
	}
	if p.PKCE && flow.PKCEVerifier != "" {
		options = append(options, oauth2.S256ChallengeOption(flow.PKCEVerifier))
	}
	options = append(options, extra...)

	return config.AuthCodeURL(state, options...)
}

// OAuthExchangeCode provides a base "ExchangeCode" for proiders using OAauth2.
// It sends the PKCE verifier of the flow when PKCE is on.
func (p *OAuthProvider) OAuthExchangeCode(redirectURI, code string, flow FlowParams) (*oauth2.Token, error) {
	config := p.ConfigCopy(redirectURI)

	var options []oauth2.AuthCodeOption
	if p.PKCE && flow.PKCEVerifier != "" {
		options = append(options, oauth2.VerifierOption(flow.PKCEVerifier))
	}

	ctx, cancel := context.WithDeadline(p.ctx, time.Now().Add(5*time.Second))
	defer cancel()

	// Going through httpClient rather than http.DefaultClient applies its
	// no-redirect policy to the OIDC and generic-oauth token exchanges too, so
	// that a redirect cannot replay the code and client secret to another
	// host. Of its timeout and the deadline above, the deadline is the tighter
	// bound. The oauth2 library checks the status and bounds the body itself.
	ctx = context.WithValue(ctx, oauth2.HTTPClient, httpClient)

	token, err := config.Exchange(ctx, code, options...)
	if err != nil {
		return nil, sanitizeRetrieveError(err)
	}
	return token, nil
}

// sanitizeRetrieveError replaces the error the oauth2 library returns for a
// failed token response, which the callback logs, with one that keeps only the
// HTTP status and the RFC 6749 error code. The library's own message includes
// the error description, or else the raw response body, either of which may
// carry tokens or details about the user. Other errors pass through.
func sanitizeRetrieveError(err error) error {
	var re *oauth2.RetrieveError
	if !errors.As(err, &re) {
		return err
	}

	msg := "token endpoint returned an error"
	if re.Response != nil {
		msg = fmt.Sprintf("token endpoint returned HTTP %d", re.Response.StatusCode)
	}
	if isErrorCode(re.ErrorCode) {
		msg += fmt.Sprintf(" (%s)", re.ErrorCode)
	}
	return errors.New(msg)
}

// isErrorCode reports whether s looks like an OAuth error code such as
// "invalid_grant". RFC 6749 allows any printable ASCII in the error parameter,
// but every registered code is a short identifier, and a provider that puts
// free text there is treated like one that sends a description.
func isErrorCode(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}
