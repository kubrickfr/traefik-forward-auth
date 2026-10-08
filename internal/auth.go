package tfa

import (
	"crypto/rand"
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

	return &http.Cookie{
		Name:     config.CookieName,
		Value:    value,
		Path:     "/",
		Domain:   cookieDomain(r.Host),
		HttpOnly: true,
		Secure:   !config.InsecureCookie,
		SameSite: http.SameSiteLaxMode,
		Expires:  expires,
	}, nil
}

// ClearCookie clears the auth cookie
func ClearCookie(r *http.Request) *http.Cookie {
	return &http.Cookie{
		Name:     config.CookieName,
		Value:    "",
		Path:     "/",
		Domain:   cookieDomain(r.Host),
		HttpOnly: true,
		Secure:   !config.InsecureCookie,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Local().Add(time.Hour * -1),
	}
}

// clearLegacyCookie clears the auth cookie that was issued before cookies
// became host-only when no cookie domain matches, or returns nil if a cookie
// domain matches.
//
// Such cookies were scoped with Domain set to the request host. Browsers keep
// a domain cookie apart from a host-only one of the same name, so ClearCookie
// alone leaves the old cookie valid until its lifetime runs out. This only
// ever deletes, and exists only for the transition from those domain-scoped
// cookies; when a cookie domain matches, the cookie set has not changed.
func clearLegacyCookie(r *http.Request) *http.Cookie {
	if cookieDomain(r.Host) != "" {
		return nil
	}
	c := ClearCookie(r)
	c.Domain = stripPort(r.Host)
	return c
}

func buildCSRFCookieName(nonce string) string {
	return config.CSRFCookieName + "_" + nonce[:6]
}

// isCSRFCookie reports whether the given cookie name is one that
// buildCSRFCookieName could have produced
func isCSRFCookie(name string) bool {
	prefix := config.CSRFCookieName + "_"
	return strings.HasPrefix(name, prefix) && len(name) == len(prefix)+6
}

// MakeCSRFCookie makes a csrf cookie (used during login only)
//
// Note, CSRF cookies live shorter than auth cookies, a fixed 1h.
// That's because some CSRF cookies may belong to auth flows that don't complete
// and thus may not get cleared by ClearCookie.
//
// Note also, SameSite has to stay "lax": the provider sends the user back to
// the callback path with a top level cross-site GET, and the cookie has to be
// sent with it for the flow to complete.
func MakeCSRFCookie(r *http.Request, nonce string) *http.Cookie {
	return &http.Cookie{
		Name:     buildCSRFCookieName(nonce),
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
	return &http.Cookie{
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
	return r.Cookie(buildCSRFCookieName(state))
}

// ValidateCSRFCookie validates the csrf cookie against state
func ValidateCSRFCookie(c *http.Cookie, state string) (valid bool, provider string, redirect string, err error) {
	if len(c.Value) != 32 {
		return false, "", "", errors.New("invalid CSRF cookie value")
	}

	// Check nonce match
	if c.Value != state[:32] {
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

// MakeState generates a state value
func MakeState(returnUrl string, p provider.Provider, nonce string) string {
	return fmt.Sprintf("%s:%s:%s", nonce, p.Name(), returnUrl)
}

// ValidateState checks whether the state is of right length.
func ValidateState(state string) error {
	if len(state) < 34 {
		return errors.New("invalid CSRF state value")
	}
	return nil
}

// Nonce generates a random nonce
func Nonce() (error, string) {
	nonce := make([]byte, 16)
	_, err := rand.Read(nonce)
	if err != nil {
		return err, ""
	}

	return nil, fmt.Sprintf("%x", nonce)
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
