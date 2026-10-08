package tfa

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/traPtitech/traefik-forward-auth/internal/provider"
	"github.com/traPtitech/traefik-forward-auth/internal/token"
)

// Request Validation

func GetRedirectURI(r *http.Request) string {
	redirect := r.URL.Query().Get("redirect")
	if redirect != "" {
		return redirect
	}
	forwardedURI := r.Header.Get("X-Forwarded-Uri")
	if forwardedURI != "" {
		u, err := url.ParseRequestURI(forwardedURI)
		if err == nil {
			redirect = u.Query().Get("redirect")
			if redirect != "" {
				return redirect
			}
		}
	}
	return "/"
}

// ValidateLoginRedirect validates the redirect of the login and logout actions
// and returns the absolute URL to send the user to.
//
// The redirect must stay on the origin the request was made to, as given by
// X-Forwarded-Proto and X-Forwarded-Host, and must take one of two shapes:
//   - an absolute path, such as "/foo?bar=1", which is resolved against it;
//   - an absolute URL on it, whose scheme and host, port included, match
//     exactly, and which carries no userinfo.
//
// Anything else is rejected, fragments included. The result is rebuilt from
// the request origin and the path and query of the redirect, rather than by
// serialising what was parsed, so that an input the parser read differently,
// such as the opaque "https:evil.com" that browsers resolve to
// "https://evil.com/", cannot reach the Location header. Since the result
// always names the host, a path starting with "//" stays a path on it.
func ValidateLoginRedirect(r *http.Request, redirect string) (*url.URL, error) {
	proto := r.Header.Get("X-Forwarded-Proto")
	host := r.Header.Get("X-Forwarded-Host")
	if proto != "http" && proto != "https" {
		return nil, fmt.Errorf("unsupported request scheme %q", proto)
	}
	if host == "" {
		// Without a host, an absolute path such as "/evil.com" would come out
		// as "https:///evil.com", which browsers resolve to evil.com.
		return nil, errors.New("request host is missing")
	}

	// Browsers read a leading "/\" as "//". The result being absolute, it could
	// not leave the host either, but nothing legitimate starts that way.
	switch {
	case redirect == "":
		return nil, errors.New("redirect is empty")
	case strings.HasPrefix(redirect, `/\`):
		return nil, errors.New(`path must not start with "/\"`)
	case strings.Contains(redirect, "#"):
		return nil, errors.New("fragment not allowed")
	}

	// Unlike Parse, ParseRequestURI reads a leading "//" as part of the path
	// rather than as the start of an authority.
	u, err := url.ParseRequestURI(redirect)
	if err != nil {
		// Report the cause only, the url.Error would echo the input back
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return nil, fmt.Errorf("must be an absolute path or an absolute URL: %w", err)
	}

	if !strings.HasPrefix(redirect, "/") {
		switch {
		case u.Opaque != "":
			return nil, errors.New("URL without an authority not allowed, expected scheme://host/path")
		case u.User != nil:
			return nil, errors.New("userinfo not allowed")
		case u.Scheme != proto:
			return nil, fmt.Errorf("scheme mismatch, expected %q", proto)
		case u.Host != host:
			return nil, fmt.Errorf("host mismatch, expected %q", host)
		}
	}

	return &url.URL{
		Scheme:   proto,
		Host:     host,
		Path:     u.Path,
		RawPath:  u.RawPath,
		RawQuery: u.RawQuery,
	}, nil
}

// ValidateRedirect validates that the given redirect is valid and permitted for
// the given request
func ValidateRedirect(r *http.Request, redirect string) (*url.URL, error) {
	redirectURL, err := url.Parse(redirect)

	if err != nil {
		return nil, errors.New("unable to parse redirect")
	}

	if redirectURL.Scheme != "http" && redirectURL.Scheme != "https" {
		return nil, errors.New("invalid redirect URL scheme")
	}

	// If we're using an auth domain?
	if use, base, _ := useAuthDomain(r); use {
		// If we are using an auth domain, the redirect must be the cookie domain
		// itself or one of its subdomains, on any port
		if !CookieDomainMatch(base, redirectURL.Hostname()) {
			return nil, errors.New("redirect host does not match any expected hosts (should match cookie domain when using auth host)")
		}
	} else {
		// If not, we should only ever redirect to the same domain
		if redirectURL.Host != r.Header.Get("X-Forwarded-Host") {
			return nil, errors.New("redirect host does not match request host (must match when not using auth host)")
		}
	}

	return redirectURL, nil
}

// Utility methods

// Get the request base from forwarded request
func redirectBase(r *http.Request) string {
	return fmt.Sprintf("%s://%s", r.Header.Get("X-Forwarded-Proto"), r.Host)
}

// Return url
func currentUrl(r *http.Request) string {
	return fmt.Sprintf("%s%s", redirectBase(r), r.URL.Path)
}

// Get oauth redirect uri
func redirectUri(r *http.Request) string {
	if use, _, authHost := useAuthDomain(r); use {
		p := r.Header.Get("X-Forwarded-Proto")
		return fmt.Sprintf("%s://%s%s", p, authHost, config.CallbackPath)
	}

	return fmt.Sprintf("%s%s", redirectBase(r), config.CallbackPath)
}

// Should we use auth host + what it is
func useAuthDomain(r *http.Request) (use bool, cookieHost string, authHost string) {
	if len(config.AuthHost) == 0 {
		return
	}

	// Does the request match a given cookie domain?
	reqMatch, reqCookieHost := config.matchCookieDomains(r.Host)
	if !reqMatch {
		return
	}

	// Do any of the auth hosts match a cookie domain?
	for _, authHost := range config.AuthHost {
		authMatch, authCookieHost := config.matchCookieDomains(authHost)
		if authMatch && reqCookieHost == authCookieHost {
			return true, authCookieHost, authHost
		}
	}

	return
}

// Cookie methods

// MakeCookie creates an auth cookie
func MakeCookie(r *http.Request, object any) (*http.Cookie, error) {
	expires := cookieExpiry()
	value, err := token.SignToken(object, expires.Unix(), config.secretBytes)
	if err != nil {
		return nil, err
	}

	return &http.Cookie{ // #nosec G124 -- Secure follows the insecure-cookie option; HttpOnly and SameSite=Lax are set
		Name:     authCookieName(r),
		Value:    value,
		Path:     "/",
		Domain:   authCookieDomain(r),
		HttpOnly: true,
		Secure:   !config.InsecureCookie,
		SameSite: http.SameSiteLaxMode,
		Expires:  expires,
	}, nil
}

// ClearCookie clears the auth cookie
func ClearCookie(r *http.Request) *http.Cookie {
	return &http.Cookie{ // #nosec G124 -- Secure follows the insecure-cookie option; HttpOnly and SameSite=Lax are set
		Name:     authCookieName(r),
		Value:    "",
		Path:     "/",
		Domain:   authCookieDomain(r),
		HttpOnly: true,
		Secure:   !config.InsecureCookie,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Local().Add(time.Hour * -1),
	}
}

// clearLegacyCookie returns expired cookies for every auth cookie an older
// version could have set for the request under a name or scope that
// ClearCookie does not clear, or nil when a cookie domain matches, since the
// cookie issued then has not changed.
//
// Browsers keep cookies of different names, or of one name but different
// scopes, apart, so ClearCookie alone leaves those valid until their lifetime
// runs out. They are named config.CookieName, without the __Host- prefix, and
// were either scoped with Domain set to the request host, before cookies
// became host-only, or host-only, before the prefix. ClearCookie clears the
// latter itself where the prefix does not apply.
//
// net/http drops a Domain attribute it deems invalid, an IPv6 literal for
// instance, so for such a host the former went out host-only, and is left out
// rather than sent as a duplicate of the latter. This only ever deletes, and
// exists only for the transition.
func clearLegacyCookie(r *http.Request) []*http.Cookie {
	if authCookieDomain(r) != "" {
		return nil
	}
	legacy := func(domain string) *http.Cookie {
		c := ClearCookie(r) // #nosec G124 -- Secure follows the insecure-cookie option; HttpOnly and SameSite=Lax are set
		c.Name = config.CookieName
		c.Domain = domain
		return c
	}

	var cookies []*http.Cookie
	if c := legacy(stripPort(r.Host)); c.Valid() == nil {
		cookies = append(cookies, c)
	}
	if authCookieName(r) != config.CookieName {
		cookies = append(cookies, legacy(""))
	}
	return cookies
}

// csrfNonceLen is the number of characters of the state token, see
// stateToken, that a CSRF cookie name ends with
const csrfNonceLen = 6

// csrfCookiePrefix returns the part of the names of the CSRF cookies for the
// request that comes before the state token
func csrfCookiePrefix(r *http.Request) string {
	return hostPrefixed(config.CSRFCookieName, csrfCookieDomain(r)) + "_"
}

// csrfCookieName returns the name of the CSRF cookie for the request of the
// login flow with the given state token, or state, which starts with it
func csrfCookieName(r *http.Request, token string) string {
	return csrfCookiePrefix(r) + token[:csrfNonceLen]
}

// isCSRFCookie reports whether the given cookie name is one that
// csrfCookieName could have produced for the request. Where the __Host-
// prefix applies, a cookie planted under the plain name is not one.
func isCSRFCookie(r *http.Request, name string) bool {
	prefix := csrfCookiePrefix(r)
	return strings.HasPrefix(name, prefix) && len(name) == len(prefix)+csrfNonceLen
}

// MakeCSRFCookie makes a csrf cookie (used during login only)
//
// The cookie holds the nonce of the login flow, and is named after its state
// token, which the state starts with, so that the callback can find it, see
// stateToken.
//
// Note, CSRF cookies live shorter than auth cookies, a fixed 1h.
// That's because some CSRF cookies may belong to auth flows that don't complete
// and thus may not get cleared by ClearCookie.
//
// Note also, SameSite has to stay "lax": the provider sends the user back to
// the callback path with a top level cross-site GET, and the cookie has to be
// sent with it for the flow to complete.
func MakeCSRFCookie(r *http.Request, nonce string) *http.Cookie {
	return &http.Cookie{ // #nosec G124 -- Secure follows the insecure-cookie option; HttpOnly and SameSite=Lax are set
		Name:     csrfCookieName(r, stateToken(nonce)),
		Value:    nonce,
		Path:     "/",
		Domain:   csrfCookieDomain(r),
		HttpOnly: true,
		Secure:   !config.InsecureCookie,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Local().Add(time.Hour * 1),
	}
}

// ClearCSRFCookie makes an expired csrf cookie to clear csrf cookie
func ClearCSRFCookie(r *http.Request, c *http.Cookie) *http.Cookie {
	return &http.Cookie{ // #nosec G124 -- Secure follows the insecure-cookie option; HttpOnly and SameSite=Lax are set
		Name:     c.Name,
		Value:    "",
		Path:     "/",
		Domain:   csrfCookieDomain(r),
		HttpOnly: true,
		Secure:   !config.InsecureCookie,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Local().Add(time.Hour * -1),
	}
}

// FindCSRFCookie extracts the CSRF cookie from the request based on state.
func FindCSRFCookie(r *http.Request, state string) (c *http.Cookie, err error) {
	// Check for CSRF cookie
	return r.Cookie(csrfCookieName(r, state))
}

// ValidateCSRFCookie validates the csrf cookie against state: the state must
// start with the state token of the nonce the cookie holds, followed by ":",
// as MakeState makes it
func ValidateCSRFCookie(c *http.Cookie, state string) (valid bool, provider string, redirect string, err error) {
	if len(c.Value) != 32 {
		return false, "", "", errors.New("invalid CSRF cookie value")
	}

	// Check the separator after the state token, which also bounds the slicing
	// below for a state ValidateState did not check
	if len(state) <= 32 || state[32] != ':' {
		return false, "", "", errors.New(`invalid CSRF state format: expected ":" after the state token`)
	}

	// Check nonce match
	if stateToken(c.Value) != state[:32] {
		return false, "", "", errors.New("CSRF cookie does not match state")
	}

	// Extract provider
	params := state[33:]
	split := strings.Index(params, ":")
	if split == -1 {
		return false, "", "", errors.New("invalid CSRF state format")
	}

	// Valid, return provider and redirect
	return true, params[:split], params[split+1:], nil
}

// MakeState generates the state value of the login flow with the given nonce.
// It starts with the state token of the nonce, not the nonce itself, see
// stateToken.
func MakeState(returnUrl string, p provider.Provider, nonce string) string {
	return fmt.Sprintf("%s:%s:%s", stateToken(nonce), p.Name(), returnUrl)
}

// stateToken returns the token that stands for the given nonce in the state
// of its login flow, and in the name of its CSRF cookie: the first 32
// characters of the hex encoded SHA-256 of the nonce.
//
// The state travels in URLs, to the provider and back, and so ends up in
// browser histories, Referer headers, and the logs of the provider, of every
// proxy on the way and of this gateway, whereas the nonce is meant to be known
// only to the browser that started the flow, which holds it in the CSRF
// cookie. The state therefore carries this token, from which the nonce cannot
// be recovered, and the callback checks the cookie against the state by
// hashing the nonce the cookie holds.
//
// The PKCE verifier and the OIDC nonce of the flow are derived from the
// nonce, see DeriveFlowParams. Were the state to carry it, anyone who captured
// a callback URL, its authorization code unredeemed, could set the matching
// CSRF cookie in a browser of their own, replay the callback there, and have
// the server derive the verifier and the nonce of the victim's flow for them,
// which would defeat both.
func stateToken(nonce string) string {
	sum := sha256.Sum256([]byte(nonce))
	return hex.EncodeToString(sum[:])[:32]
}

// DeriveFlowParams derives the values that bind the login flow with the given
// nonce to the browser that started it, see provider.FlowParams, keyed by
// secret, the one auth cookies are signed with:
//   - the PKCE verifier is the HMAC-SHA256 of "pkce:" and the nonce, base64url
//     encoded without padding: 43 characters of the unreserved set, the
//     encoding of 32 octets that RFC 7636 section 4.1 recommends;
//   - the OIDC nonce is the HMAC-SHA256 of "nonce:" and the nonce, hex encoded.
//
// The gateway keeps no state between the redirect to the provider and the
// callback, so it derives both from the nonce on each side instead of storing
// them: authRedirect from the nonce it mints, and the callback from the one
// the CSRF cookie holds, once ValidateCSRFCookie has matched it to the state.
// Only the browser that started the flow holds that nonce, see stateToken,
// and only the gateway, and its replicas, which share the secret, can derive
// anything from it.
//
// The labels keep the two apart: the OIDC nonce goes to the provider in the
// clear, and must say nothing about the verifier. Neither input can be taken
// for the signing input of an auth cookie either, which, made of base64url
// and a dot, never holds a colon.
func DeriveFlowParams(secret []byte, nonce string) provider.FlowParams {
	return provider.FlowParams{
		PKCEVerifier: base64.RawURLEncoding.EncodeToString(flowMAC(secret, "pkce:", nonce)),
		Nonce:        hex.EncodeToString(flowMAC(secret, "nonce:", nonce)),
	}
}

// flowMAC returns the HMAC-SHA256 of label and nonce, keyed by secret
func flowMAC(secret []byte, label, nonce string) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(label + nonce))
	return mac.Sum(nil)
}

// ValidateState checks whether the state is of right length.
func ValidateState(state string) error {
	if len(state) < 34 {
		return errors.New("invalid CSRF state value")
	}
	return nil
}

// Nonce generates a random nonce
func Nonce() (string, error) {
	nonce := make([]byte, 16)
	_, err := rand.Read(nonce)
	if err != nil {
		return "", err
	}

	return fmt.Sprintf("%x", nonce), nil
}

// Cookie domain
//
// Returns an empty string when no configured cookie domain matches, so that
// the cookie is left host-only. Setting Domain to the bare request host
// instead would turn it into a domain cookie, sent to every subdomain of the
// requested host as well.
func cookieDomain(requestHost string) string {
	match, domain := config.matchCookieDomains(requestHost)
	if !match {
		return ""
	}
	return domain
}

// CSRF cookie domain
//
// In auth host mode the login starts on the requested host and completes on
// the auth host, so the CSRF cookie is scoped to the cookie domain they share.
// Otherwise the whole flow stays on the requested host, and an empty string
// leaves the cookie host-only, for the same reason as in cookieDomain.
func csrfCookieDomain(r *http.Request) string {
	if use, domain, _ := useAuthDomain(r); use {
		return domain
	}
	return ""
}

// authCookieDomain returns the Domain attribute of the auth cookie for the
// request, see cookieDomain
func authCookieDomain(r *http.Request) string {
	return cookieDomain(r.Host)
}

// authCookieName returns the name of the auth cookie for the request
func authCookieName(r *http.Request) string {
	return hostPrefixed(config.CookieName, authCookieDomain(r))
}

// hostCookiePrefix is the cookie name prefix that browsers reserve for
// cookies set by the very host they are sent to, see hostPrefixed
const hostCookiePrefix = "__Host-"

// hostPrefixed returns the given cookie name with the "__Host-" prefix if a
// cookie with the given Domain attribute can carry it, and as is otherwise.
//
// A sibling host under the same registrable domain can set a cookie with a
// Domain attribute that covers the protected host, and a plain-http origin
// can set one for that host directly, so either can plant a cookie under the
// name we use, which the browser then sends to the protected host. A planted
// CSRF cookie makes for a login CSRF, a planted auth cookie for a session
// fixation. RFC 6265bis section 4.1.3 has browsers refuse to store a cookie
// whose name starts with "__Host-" unless it is Secure, has no Domain
// attribute and has Path=/, which only the exact host, over a secure channel,
// can set.
//
// Every cookie here has Path=/, so the prefix applies unless "insecure-cookie"
// turns Secure off, or the cookie has a Domain attribute, which it needs
// whenever it has to reach every host under a cookie domain.
func hostPrefixed(name, domain string) string {
	if !config.InsecureCookie && domain == "" {
		return hostCookiePrefix + name
	}
	return name
}

// stripPort returns host without its port, coping with IPv6 literals
func stripPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	if len(host) > 1 && host[0] == '[' && host[len(host)-1] == ']' {
		return host[1 : len(host)-1]
	}
	return host
}

// Return matching cookie domain if exists
func (c *Config) matchCookieDomains(domain string) (bool, string) {
	// Remove port
	p := strings.Split(domain, ":")

	for _, d := range c.CookieDomains {
		if CookieDomainMatch(d, p[0]) {
			return true, d
		}
	}

	return false, p[0]
}

// Get cookie expiry
func cookieExpiry() time.Time {
	return time.Now().Local().Add(config.lifetimeDuration)
}

// CookieDomain holds cookie domain info
type CookieDomain = string

// CookieDomainMatch checks if the given host matches this CookieDomain
func CookieDomainMatch(cd CookieDomain, host string) bool {
	// Exact domain match?
	if host == cd {
		return true
	}

	// Subdomain match?
	subDomain := fmt.Sprintf(".%s", cd)
	if len(host) >= len(subDomain) && host[len(host)-len(subDomain):] == subDomain {
		return true
	}

	return false
}
