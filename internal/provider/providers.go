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

	// Going through httpClient rather than http.DefaultClient applies its
	// no-redirect policy to the OIDC and generic-oauth token exchanges too, so
	// that a redirect cannot replay the code and client secret to another
	// host. Of its timeout and the deadline above, the deadline is the tighter
	// bound. The oauth2 library checks the status and bounds the body itself.
	ctx = context.WithValue(ctx, oauth2.HTTPClient, httpClient)

	token, err := config.Exchange(ctx, code)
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
