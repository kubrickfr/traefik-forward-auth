package tfa

import (
	"cmp"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/traPtitech/traefik-forward-auth/internal/token"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/traPtitech/traefik-forward-auth/internal/provider"
)

/**
 * Tests
 */

func TestGetRedirectURI(t *testing.T) {
	cases := []struct {
		name    string
		path    string
		headers map[string]string
		want    string
	}{
		{
			name: "no redirect param",
			path: "/",
			want: "/",
		},
		{
			name: "has redirect param",
			path: "/?redirect=/foo",
			want: "/foo",
		},
		{
			name: "has redirect param from forwarded uri header",
			path: "/",
			headers: map[string]string{
				"X-Forwarded-Uri": "/?redirect=/bar",
			},
			want: "/bar",
		},
	}
	for _, cc := range cases {
		t.Run(cc.name, func(t *testing.T) {
			req, err := http.NewRequest("GET", cc.path, nil)
			require.NoError(t, err)
			for k, v := range cc.headers {
				req.Header.Add(k, v)
			}
			got := GetRedirectURI(req)
			assert.Equal(t, cc.want, got)
		})
	}
}

func TestValidateLoginRedirect(t *testing.T) {
	newRequest := func(proto, host string) *http.Request {
		r := httptest.NewRequest("GET", "/_oauth/logout", nil)
		if proto != "" {
			r.Header.Set("X-Forwarded-Proto", proto)
		}
		if host != "" {
			r.Header.Set("X-Forwarded-Host", host)
		}
		return r
	}

	cases := []struct {
		name     string
		proto    string // X-Forwarded-Proto, "https" when empty
		noHost   bool   // omit X-Forwarded-Host, otherwise "app.example.com"
		redirect string
		want     string // the URL an accepted redirect resolves to
		wantErr  string // the reason a rejected redirect is refused
	}{
		// Accepted, always rebuilt on the request origin
		{name: "path with query", redirect: "/ok?x=1", want: "https://app.example.com/ok?x=1"},
		{name: "root", redirect: "/", want: "https://app.example.com/"},
		{name: "absolute url on the request origin", redirect: "https://app.example.com/ok?x=1", want: "https://app.example.com/ok?x=1"},
		{name: "path keeps its encoding", redirect: "/a%20b", want: "https://app.example.com/a%20b"},
		{name: "path keeps an encoded slash", redirect: "/a%2Fb", want: "https://app.example.com/a%2Fb"},
		{name: "leading double slash stays a path", redirect: "//evil.com/x", want: "https://app.example.com//evil.com/x"},
		{name: "path takes the request scheme", proto: "http", redirect: "/x", want: "http://app.example.com/x"},

		// Rejected
		{name: "opaque url", redirect: "https:evil.com", wantErr: "without an authority"},
		{name: "opaque url with backslashes", redirect: `https:\\evil.com`, wantErr: "without an authority"},
		{name: "javascript url", redirect: "javascript:alert(1)", wantErr: "without an authority"},
		{name: "other host", redirect: "https://evil.com/", wantErr: "host mismatch"},
		{name: "userinfo", redirect: "https://app.example.com@evil.com/", wantErr: "userinfo"},
		{name: "request host as a prefix", redirect: "https://app.example.com.evil.com/", wantErr: "host mismatch"},
		{name: "port mismatch", redirect: "https://app.example.com:8443/x", wantErr: "host mismatch"},
		{name: "scheme mismatch", redirect: "http://app.example.com/x", wantErr: "scheme mismatch"},
		{name: "scheme mismatch with the request", proto: "http", redirect: "https://app.example.com/x", wantErr: "scheme mismatch"},
		{name: "other scheme", redirect: "ftp://app.example.com/x", wantErr: "scheme mismatch"},
		{name: "empty authority", redirect: "https:///evil.com", wantErr: "host mismatch"},
		{name: "rootless path after scheme", redirect: "https:/evil.com", wantErr: "host mismatch"},
		{name: "leading slash backslash", redirect: `/\evil.com`, wantErr: "must not start"},
		{name: "fragment", redirect: "/x#y", wantErr: "fragment"},
		{name: "relative path", redirect: "x/y", wantErr: "absolute path or an absolute URL"},
		{name: "bare host", redirect: "evil.com", wantErr: "absolute path or an absolute URL"},
		{name: "control character", redirect: "/\t/evil.com", wantErr: "absolute path or an absolute URL"},
		{name: "empty", redirect: "", wantErr: "empty"},
		{name: "request with an unsupported scheme", proto: "ws", redirect: "/x", wantErr: "unsupported request scheme"},
		{name: "request without forwarded host", noHost: true, redirect: "/x", wantErr: "request host is missing"},
	}
	for _, cc := range cases {
		t.Run(cc.name, func(t *testing.T) {
			proto, host := cmp.Or(cc.proto, "https"), "app.example.com"
			if cc.noHost {
				host = ""
			}

			got, err := ValidateLoginRedirect(newRequest(proto, host), cc.redirect)
			if cc.wantErr != "" {
				assert.ErrorContains(t, err, cc.wantErr)
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, cc.want, got.String())
		})
	}
}

func TestAuthValidateRedirect(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	newRedirectRequest := func(urlStr string) *http.Request {
		u, err := url.Parse(urlStr)
		assert.Nil(err)

		r, _ := http.NewRequest("GET", urlStr, nil)
		r.Header.Add("X-Forwarded-Proto", u.Scheme)
		r.Header.Add("X-Forwarded-Host", u.Host)
		r.Header.Add("X-Forwarded-Uri", u.RequestURI())

		return r
	}

	errStr := "redirect host does not match request host (must match when not using auth host)"

	_, err := ValidateRedirect(
		newRedirectRequest("http://app.example.com/_oauth?state=123"),
		"http://app.example.com.bad.com",
	)
	if assert.Error(err) {
		assert.Equal(errStr, err.Error(), "Should not allow redirect to subdomain")
	}

	_, err = ValidateRedirect(
		newRedirectRequest("http://app.example.com/_oauth?state=123"),
		"http://app.example.combad.com",
	)
	if assert.Error(err) {
		assert.Equal(errStr, err.Error(), "Should not allow redirect to overlapping domain")
	}

	_, err = ValidateRedirect(
		newRedirectRequest("http://app.example.com/_oauth?state=123"),
		"http://example.com",
	)
	if assert.Error(err) {
		assert.Equal(errStr, err.Error(), "Should not allow redirect from subdomain")
	}

	_, err = ValidateRedirect(
		newRedirectRequest("http://app.example.com/_oauth?state=123"),
		"http://app.example.com/profile",
	)
	assert.Nil(err, "Should allow same domain")

	//
	// With Auth Host
	//
	config.AuthHost = []string{"auth.example.com"}
	config.CookieDomains = []CookieDomain{"example.com"}
	errStr = "redirect host does not match any expected hosts (should match cookie domain when using auth host)"

	_, err = ValidateRedirect(
		newRedirectRequest("http://app.example.com/_oauth?state=123"),
		"http://app.example.com.bad.com",
	)
	if assert.Error(err) {
		assert.Equal(errStr, err.Error(), "Should not allow redirect to subdomain")
	}

	_, err = ValidateRedirect(
		newRedirectRequest("http://app.example.com/_oauth?state=123"),
		"http://app.example.combad.com",
	)
	if assert.Error(err) {
		assert.Equal(errStr, err.Error(), "Should not allow redirect to overlapping domain")
	}

	_, err = ValidateRedirect(
		newRedirectRequest("http://app.example.com/_oauth?state=123"),
		"http://evilexample.com/profile",
	)
	if assert.Error(err) {
		assert.Equal(errStr, err.Error(), "Should not allow redirect to domain merely ending with the cookie domain")
	}

	_, err = ValidateRedirect(
		newRedirectRequest("http://auth.example.com/_oauth?state=123"),
		"http://app.example.com/profile",
	)
	assert.Nil(err, "Should allow between subdomains when using auth host")

	_, err = ValidateRedirect(
		newRedirectRequest("http://auth.example.com/_oauth?state=123"),
		"http://app.example.com:8443/profile",
	)
	assert.Nil(err, "Should allow a subdomain on another port when using auth host")

	_, err = ValidateRedirect(
		newRedirectRequest("http://auth.example.com/_oauth?state=123"),
		"http://evilexample.com:8443/profile",
	)
	if assert.Error(err) {
		assert.Equal(errStr, err.Error(), "Should not allow a port to hide a domain merely ending with the cookie domain")
	}

	_, err = ValidateRedirect(
		newRedirectRequest("http://auth.example.com/_oauth?state=123"),
		"http://auth.example.com/profile",
	)
	assert.Nil(err, "Should allow same domain when using auth host")

	_, err = ValidateRedirect(
		newRedirectRequest("http://auth.example.com/_oauth?state=123"),
		"http://example.com/profile",
	)
	assert.Nil(err, "Should allow from subdomain when using auth host")
}

func TestRedirectUri(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	r := httptest.NewRequest("GET", "http://app.example.com/hello", nil)
	r.Header.Add("X-Forwarded-Proto", "http")

	//
	// No Auth Host
	//
	uri, err := url.Parse(redirectUri(r))
	assert.Nil(err)
	assert.Equal("http", uri.Scheme)
	assert.Equal("app.example.com", uri.Host)
	assert.Equal("/_oauth", uri.Path)

	//
	// With Auth URL but no matching cookie domain
	// - will not use auth host
	//
	config.AuthHost = []string{"auth.example.com"}

	uri, err = url.Parse(redirectUri(r))
	assert.Nil(err)
	assert.Equal("http", uri.Scheme)
	assert.Equal("app.example.com", uri.Host)
	assert.Equal("/_oauth", uri.Path)

	//
	// With correct Auth URL + cookie domain
	//
	config.AuthHost = []string{"auth.example.com"}
	config.CookieDomains = []CookieDomain{"example.com"}

	// Check url
	uri, err = url.Parse(redirectUri(r))
	assert.Nil(err)
	assert.Equal("http", uri.Scheme)
	assert.Equal("auth.example.com", uri.Host)
	assert.Equal("/_oauth", uri.Path)

	//
	// With Auth URL + cookie domain, but from different domain
	// - will not use auth host
	//
	r = httptest.NewRequest("GET", "https://another.com/hello", nil)
	r.Header.Add("X-Forwarded-Proto", "https")

	config.AuthHost = []string{"auth.example.com"}
	config.CookieDomains = []CookieDomain{"example.com"}

	// Check url
	uri, err = url.Parse(redirectUri(r))
	assert.Nil(err)
	assert.Equal("https", uri.Scheme)
	assert.Equal("another.com", uri.Host)
	assert.Equal("/_oauth", uri.Path)
}

func TestAuthMakeCookie(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	r, _ := http.NewRequest("GET", "http://app.example.com", nil)
	r.Header.Add("X-Forwarded-Host", "app.example.com")

	c, err := MakeCookie(r, "test@example.com")
	assert.NoError(err)
	assert.Equal("__Host-_forward_auth", c.Name, "a secure host-only cookie should carry the __Host- prefix")
	parts := strings.Split(c.Value, ".")
	assert.Len(parts, 3, "cookie should be 3 parts")
	_, err = token.VerifyToken(c.Value, config.secretBytes)
	assert.Nil(err, "should generate valid cookie")
	assert.Equal("/", c.Path)
	assert.Equal("", c.Domain, "cookie should be host-only when no cookie domain matches")
	assert.True(c.Secure)
	assert.Equal(http.SameSiteLaxMode, c.SameSite)

	expires := time.Now().Local().Add(config.lifetimeDuration)
	assert.WithinDuration(expires, c.Expires, 10*time.Second)

	// With a matching cookie domain
	config.CookieDomains = []CookieDomain{"example.com"}
	c, err = MakeCookie(r, "test@example.com")
	assert.NoError(err)
	assert.Equal("_forward_auth", c.Name, "a domain cookie cannot carry the __Host- prefix")
	assert.Equal("example.com", c.Domain, "cookie should be scoped to the matching cookie domain")
	config.CookieDomains = nil

	config.CookieName = "testname"
	config.InsecureCookie = true
	c, err = MakeCookie(r, "test@example.com")
	assert.NoError(err)
	assert.Equal("testname", c.Name)
	assert.False(c.Secure)
}

// assertHostPrefixRules checks that a cookie named with the __Host- prefix
// goes out the way browsers require, or they refuse to store it: Secure, with
// Path=/ and without a Domain attribute
func assertHostPrefixRules(t *testing.T, c *http.Cookie) {
	t.Helper()
	if !strings.HasPrefix(c.Name, hostCookiePrefix) {
		return
	}
	header := c.String()
	assert.Contains(t, header, "; Secure", "a __Host- cookie must be Secure")
	assert.Contains(t, header, "; Path=/;", "a __Host- cookie must have Path=/")
	assert.NotContains(t, header, "Domain=", "a __Host- cookie must not have a Domain attribute")
}

func TestAuthCookieName(t *testing.T) {
	example := []CookieDomain{"example.com"}
	cases := []struct {
		name          string
		host          string
		insecure      bool
		cookieName    string
		cookieDomains []CookieDomain
		wantName      string
		wantDomain    string
	}{
		{name: "overlay mode", host: "app.example.com", wantName: "__Host-_forward_auth"},
		{name: "overlay mode, with a port", host: "app.example.com:8443", wantName: "__Host-_forward_auth"},
		{name: "insecure cookie", host: "app.example.com", insecure: true, wantName: "_forward_auth"},
		{name: "matching cookie domain", host: "app.example.com", cookieDomains: example, wantName: "_forward_auth", wantDomain: "example.com"},
		{name: "matching cookie domain, with a port", host: "app.example.com:8443", cookieDomains: example, wantName: "_forward_auth", wantDomain: "example.com"},
		{name: "cookie domain not matching", host: "other.org", cookieDomains: example, wantName: "__Host-_forward_auth"},
		{name: "custom name", host: "app.example.com", cookieName: "custom", wantName: "__Host-custom"},
		{name: "custom name, insecure cookie", host: "app.example.com", cookieName: "custom", insecure: true, wantName: "custom"},
		// An IPv6 literal never matches a cookie domain
		{name: "IPv6 literal", host: "[2001:db8::1]:443", cookieDomains: example, wantName: "__Host-_forward_auth"},
		// Nor does a fully qualified name with its trailing dot
		{name: "trailing dot", host: "app.example.com.", cookieDomains: example, wantName: "__Host-_forward_auth"},
	}
	for _, cc := range cases {
		t.Run(cc.name, func(t *testing.T) {
			assert := assert.New(t)
			initTestConfig()
			config.InsecureCookie = cc.insecure
			config.CookieDomains = cc.cookieDomains
			if cc.cookieName != "" {
				config.CookieName = cc.cookieName
			}

			r := httptest.NewRequest("GET", "http://example.com/", nil)
			r.Host = cc.host

			made, err := MakeCookie(r, "test@example.com")
			require.NoError(t, err)
			for _, c := range []*http.Cookie{made, ClearCookie(r)} {
				assert.Equal(cc.wantName, c.Name)
				assert.Equal(cc.wantDomain, c.Domain)
				assert.Equal("/", c.Path)
				assert.Equal(!cc.insecure, c.Secure)
				assertHostPrefixRules(t, c)
			}
		})
	}
}

func TestAuthCookieRoundTrip(t *testing.T) {
	cases := []struct {
		name          string
		insecure      bool
		cookieDomains []CookieDomain
	}{
		{name: "overlay mode"},
		{name: "insecure cookie", insecure: true},
		{name: "matching cookie domain", cookieDomains: []CookieDomain{"example.com"}},
	}
	for _, cc := range cases {
		t.Run(cc.name, func(t *testing.T) {
			initTestConfig()
			config.InsecureCookie = cc.insecure
			config.CookieDomains = cc.cookieDomains

			// What MakeCookie issues for a host is what GetUserinfoFromCookie
			// reads back on it
			r := httptest.NewRequest("GET", "http://app.example.com/", nil)
			c, err := MakeCookie(r, m{"email": "test@example.com"})
			require.NoError(t, err)
			r.AddCookie(c)

			userinfo := GetUserinfoFromCookie(r)
			require.NotNil(t, userinfo, "cookie %s should be read back", c.Name)
			email, _ := token.GetPathStr(userinfo, "email")
			assert.Equal(t, "test@example.com", email)
		})
	}
}

func TestAuthMakeCSRFCookie(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	r, _ := http.NewRequest("GET", "http://app.example.com", nil)
	r.Header.Add("X-Forwarded-Host", "app.example.com")

	// No cookie domain or auth url. The cookie is named after the state token
	// of the nonce, the start of its SHA-256, e1b85b27..., and holds the nonce.
	c := MakeCSRFCookie(r, "12345678901234567890123456789012")
	assert.Equal("__Host-_forward_auth_csrf_e1b85b", c.Name, "a secure host-only csrf cookie should carry the __Host- prefix")
	assert.Equal("12345678901234567890123456789012", c.Value, "csrf cookie should hold the nonce")
	assert.Equal("", c.Domain, "csrf cookie should be host-only without auth host")
	// Must stay "lax" so that the cookie survives the cross-site redirect back
	// from the provider
	assert.Equal(http.SameSiteLaxMode, c.SameSite)

	// With cookie domain but no auth url
	config.CookieDomains = []CookieDomain{"example.com"}
	c = MakeCSRFCookie(r, "12222278901234567890123456789012")
	assert.Equal("__Host-_forward_auth_csrf_cf416f", c.Name)
	assert.Equal("", c.Domain, "csrf cookie should be host-only without auth host")

	// With cookie domain and auth url
	config.AuthHost = []string{"auth.example.com"}
	config.CookieDomains = []CookieDomain{"example.com"}
	c = MakeCSRFCookie(r, "12333378901234567890123456789012")
	assert.Equal("_forward_auth_csrf_850828", c.Name, "a domain csrf cookie cannot carry the __Host- prefix")
	assert.Equal("example.com", c.Domain, "csrf cookie should be scoped to the cookie domain with auth host")
}

func TestCSRFCookieName(t *testing.T) {
	// The state starts with the state token of the nonce, e1b85b27..., which
	// the cookie is named after
	const nonce = "12345678901234567890123456789012"
	state := MakeState("http://app.example.com/", &provider.Google{}, nonce)
	authHost := []string{"auth.example.com"}
	example := []CookieDomain{"example.com"}

	cases := []struct {
		name           string
		host           string
		insecure       bool
		csrfCookieName string
		authHost       []string
		cookieDomains  []CookieDomain
		wantName       string
		wantDomain     string
	}{
		{name: "overlay mode", host: "app.example.com", wantName: "__Host-_forward_auth_csrf_e1b85b"},
		{name: "insecure cookie", host: "app.example.com", insecure: true, wantName: "_forward_auth_csrf_e1b85b"},
		{name: "cookie domain without auth host", host: "app.example.com", cookieDomains: example, wantName: "__Host-_forward_auth_csrf_e1b85b"},
		{name: "auth host mode", host: "app.example.com", authHost: authHost, cookieDomains: example, wantName: "_forward_auth_csrf_e1b85b", wantDomain: "example.com"},
		// The callback looks the cookie up on the auth host, under the same name
		{name: "auth host mode, on the auth host", host: "auth.example.com", authHost: authHost, cookieDomains: example, wantName: "_forward_auth_csrf_e1b85b", wantDomain: "example.com"},
		{name: "auth host mode, other domain", host: "other.org", authHost: authHost, cookieDomains: example, wantName: "__Host-_forward_auth_csrf_e1b85b"},
		{name: "custom name", host: "app.example.com", csrfCookieName: "c", wantName: "__Host-c_e1b85b"},
		{name: "IPv6 literal", host: "[2001:db8::1]:443", authHost: authHost, cookieDomains: example, wantName: "__Host-_forward_auth_csrf_e1b85b"},
	}
	for _, cc := range cases {
		t.Run(cc.name, func(t *testing.T) {
			assert := assert.New(t)
			initTestConfig()
			config.InsecureCookie = cc.insecure
			config.AuthHost = cc.authHost
			config.CookieDomains = cc.cookieDomains
			if cc.csrfCookieName != "" {
				config.CSRFCookieName = cc.csrfCookieName
			}

			r := httptest.NewRequest("GET", "http://example.com/_oauth", nil)
			r.Host = cc.host

			made := MakeCSRFCookie(r, nonce)
			for _, c := range []*http.Cookie{made, ClearCSRFCookie(r, made)} {
				assert.Equal(cc.wantName, c.Name)
				assert.Equal(cc.wantDomain, c.Domain)
				assert.Equal("/", c.Path)
				assert.Equal(!cc.insecure, c.Secure)
				assertHostPrefixRules(t, c)
			}

			// The callback finds what the redirect made, and the purge counts it
			r.AddCookie(made)
			found, err := FindCSRFCookie(r, state)
			if assert.NoError(err) {
				assert.Equal(nonce, found.Value)
			}
			assert.True(isCSRFCookie(r, made.Name))
		})
	}

	// Where the prefix applies, a csrf cookie planted under the plain name is
	// neither found nor counted, and a longer suffix is not one of ours either
	initTestConfig()
	r := httptest.NewRequest("GET", "http://app.example.com/_oauth", nil)
	plain := config.CSRFCookieName + "_" + stateToken(nonce)[:6]
	assert.False(t, isCSRFCookie(r, plain), "a plain-named csrf cookie should not be counted")
	assert.False(t, isCSRFCookie(r, csrfCookiePrefix(r)+stateToken(nonce)[:7]), "a 7-character suffix should not be counted")
	r.AddCookie(&http.Cookie{Name: plain, Value: nonce})
	_, err := FindCSRFCookie(r, state)
	assert.ErrorIs(t, err, http.ErrNoCookie, "a plain-named csrf cookie should not be found")
}

func TestAuthClearCSRFCookie(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	r, _ := http.NewRequest("GET", "http://example.com", nil)

	// No cookie domain or auth url
	c := ClearCSRFCookie(r, &http.Cookie{Name: "someCsrfCookie"})
	assert.Equal("someCsrfCookie", c.Name)
	assert.Equal("", c.Domain, "csrf cookie should be cleared host-only without auth host")
	assert.Equal(http.SameSiteLaxMode, c.SameSite)
	if c.Value != "" {
		t.Error("ClearCSRFCookie should create cookie with empty value")
	}

	// With cookie domain and auth url
	config.AuthHost = []string{"auth.example.com"}
	config.CookieDomains = []CookieDomain{"example.com"}
	c = ClearCSRFCookie(r, &http.Cookie{Name: "someCsrfCookie"})
	assert.Equal("example.com", c.Domain, "csrf cookie should be cleared on the cookie domain with auth host")

	// Clearing must keep the name and scope of what MakeCSRFCookie made, with
	// or without auth host, or it clears nothing
	for _, authHost := range [][]string{nil, {"auth.example.com"}} {
		config.AuthHost = authHost
		made := MakeCSRFCookie(r, "12345678901234567890123456789012")
		c = ClearCSRFCookie(r, made)
		assert.Equal(made.Name, c.Name, "auth host: %v", authHost)
		assert.Equal(made.Domain, c.Domain, "auth host: %v", authHost)
	}
}

func TestAuthClearCookie(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	r, _ := http.NewRequest("GET", "http://app.example.com", nil)
	r.Header.Add("X-Forwarded-Host", "app.example.com")

	c := ClearCookie(r)
	assert.Equal("__Host-_forward_auth", c.Name)
	assert.Equal("", c.Value)
	assert.Equal("/", c.Path)
	assert.Equal(http.SameSiteLaxMode, c.SameSite)
	assert.True(c.Expires.Before(time.Now()), "cleared cookie should have expired")

	// Clearing must use the same name and scope as MakeCookie, or it clears
	// nothing
	made, err := MakeCookie(r, "test@example.com")
	assert.NoError(err)
	assert.Equal(made.Name, c.Name)
	assert.Equal(made.Domain, c.Domain)

	config.CookieDomains = []CookieDomain{"example.com"}
	made, err = MakeCookie(r, "test@example.com")
	assert.NoError(err)
	assert.Equal(made.Name, ClearCookie(r).Name)
	assert.Equal(made.Domain, ClearCookie(r).Domain)
}

func TestAuthClearLegacyCookie(t *testing.T) {
	type scope struct{ name, domain string }
	const plain = "_forward_auth"

	cases := []struct {
		name          string
		host          string
		insecure      bool
		cookieDomains []CookieDomain
		want          []scope
	}{
		// Before host-only cookies, scoped to the request host without its
		// port, and before the __Host- prefix, host-only
		{name: "overlay mode", host: "app.example.com", want: []scope{{plain, "app.example.com"}, {plain, ""}}},
		{name: "overlay mode, with a port", host: "app.example.com:8443", want: []scope{{plain, "app.example.com"}, {plain, ""}}},
		// The plain host-only cookie is still the current one
		{name: "insecure cookie", host: "app.example.com:8443", insecure: true, want: []scope{{plain, "app.example.com"}}},
		// net/http drops an IPv6 Domain attribute, so older versions set the
		// cookie host-only there
		{name: "IPv6 literal", host: "[::1]:4181", want: []scope{{plain, ""}}},
		{name: "IPv6 literal without a port", host: "[::1]", want: []scope{{plain, ""}}},
		{name: "IPv6 literal, insecure cookie", host: "[::1]:4181", insecure: true},
		// Nothing to clear when a cookie domain matches, the cookie issued
		// then has not changed
		{name: "matching cookie domain", host: "app.example.com", cookieDomains: []CookieDomain{"example.com"}},
	}
	for _, cc := range cases {
		t.Run(cc.name, func(t *testing.T) {
			assert := assert.New(t)
			initTestConfig()
			config.InsecureCookie = cc.insecure
			config.CookieDomains = cc.cookieDomains

			r := httptest.NewRequest("GET", "http://example.com/", nil)
			r.Host = cc.host

			current := ClearCookie(r)
			var got []scope
			for _, c := range clearLegacyCookie(r) {
				assert.Equal("", c.Value)
				assert.True(c.Expires.Before(time.Now()), "legacy cookie should be cleared")
				assert.NoError(c.Valid(), "legacy cookie should go out as is")
				assert.False(c.Name == current.Name && c.Domain == current.Domain,
					"legacy cookie should differ from the one ClearCookie clears")
				got = append(got, scope{c.Name, c.Domain})
			}
			assert.ElementsMatch(cc.want, got)
		})
	}
}

func TestAuthValidateCSRFCookie(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	const nonce = "12345678901234567890123456789012"
	c := &http.Cookie{}
	state := ""

	// Should require 32 char string
	state = ""
	c.Value = ""
	valid, _, _, err := ValidateCSRFCookie(c, state)
	assert.False(valid)
	if assert.Error(err) {
		assert.Equal("invalid CSRF cookie value", err.Error())
	}
	c.Value = "123456789012345678901234567890123"
	valid, _, _, err = ValidateCSRFCookie(c, state)
	assert.False(valid)
	if assert.Error(err) {
		assert.Equal("invalid CSRF cookie value", err.Error())
	}

	// Should require the separator right after the state token, rather than
	// skip whatever character is there
	c.Value = nonce
	for _, state := range []string{
		stateToken(nonce) + "Xp99:url123",
		stateToken(nonce) + "p99:url123",
		stateToken(nonce),
		stateToken(nonce)[:31],
		"",
	} {
		valid, _, _, err = ValidateCSRFCookie(c, state)
		assert.False(valid, "state: %q", state)
		if assert.Error(err, "state: %q", state) {
			assert.Equal(`invalid CSRF state format: expected ":" after the state token`, err.Error())
		}
	}

	// Should require provider
	state = stateToken(nonce) + ":99"
	c.Value = nonce
	valid, _, _, err = ValidateCSRFCookie(c, state)
	assert.False(valid)
	if assert.Error(err) {
		assert.Equal("invalid CSRF state format", err.Error())
	}

	// Should allow valid state
	state = stateToken(nonce) + ":p99:url123"
	c.Value = nonce
	valid, provider, redirect, err := ValidateCSRFCookie(c, state)
	assert.True(valid, "valid request should return valid")
	assert.Nil(err, "valid request should not return an error")
	assert.Equal("p99", provider, "valid request should return correct provider")
	assert.Equal("url123", redirect, "valid request should return correct redirect")

	// Should reject a cookie that holds the start of the state itself, which
	// anyone who saw the state could make: only the nonce it hashes from is
	// accepted
	c.Value = state[:32]
	valid, _, _, err = ValidateCSRFCookie(c, state)
	assert.False(valid, "a cookie copied from the state should not be accepted")
	if assert.Error(err) {
		assert.Equal("CSRF cookie does not match state", err.Error())
	}

	// Likewise a state that starts with the nonce, as states used to
	c.Value = nonce
	valid, _, _, err = ValidateCSRFCookie(c, nonce+":p99:url123")
	assert.False(valid, "a state carrying the nonce itself should not be accepted")
	if assert.Error(err) {
		assert.Equal("CSRF cookie does not match state", err.Error())
	}
}

func TestValidateState(t *testing.T) {
	assert := assert.New(t)

	// Should require valid state
	state := "12345678901234567890123456789012:"
	err := ValidateState(state)
	if assert.Error(err) {
		assert.Equal("invalid CSRF state value", err.Error())
	}
	// Should pass this state
	state = "12345678901234567890123456789012:p99:url123"
	err = ValidateState(state)
	assert.Nil(err, "valid request should not return an error")
}

func TestMakeState(t *testing.T) {
	assert := assert.New(t)

	redirect := "http://example.com/hello"

	// The state starts with the state token of the nonce, the start of its
	// SHA-256, 78377b52..., never the nonce itself
	const token = "78377b525757b494427f89014f97d799"

	// Test with google
	p := provider.Google{}
	state := MakeState(redirect, &p, "nonce")
	assert.Equal(token+":google:http://example.com/hello", state)

	// Test with OIDC
	p2 := provider.OIDC{}
	state = MakeState(redirect, &p2, "nonce")
	assert.Equal(token+":oidc:http://example.com/hello", state)

	// Test with Generic OAuth
	p3 := provider.GenericOAuth{}
	state = MakeState(redirect, &p3, "nonce")
	assert.Equal(token+":generic-oauth:http://example.com/hello", state)

	// What MakeState makes, ValidateState and ValidateCSRFCookie accept with
	// the cookie MakeCSRFCookie makes for the same nonce
	r := httptest.NewRequest("GET", "http://example.com/", nil)
	_, nonce := Nonce()
	state = MakeState(redirect, &p, nonce)
	assert.NotContains(state, nonce, "the state should not carry the nonce")
	assert.NoError(ValidateState(state))
	c := MakeCSRFCookie(r, nonce)
	valid, providerName, gotRedirect, err := ValidateCSRFCookie(c, state)
	assert.NoError(err)
	assert.True(valid)
	assert.Equal("google", providerName)
	assert.Equal(redirect, gotRedirect)
	r.AddCookie(c)
	found, err := FindCSRFCookie(r, state)
	if assert.NoError(err) {
		assert.Equal(nonce, found.Value)
	}
}

func TestStateToken(t *testing.T) {
	assert := assert.New(t)

	_, nonce := Nonce()
	token := stateToken(nonce)
	assert.Regexp(`^[0-9a-f]{32}$`, token, "state token should be 32 hex characters")
	assert.Equal(token, stateToken(nonce), "state token should be deterministic")
	assert.NotEqual(nonce, token, "state token should differ from the nonce")

	_, other := Nonce()
	assert.NotEqual(token, stateToken(other), "state token should depend on the nonce")

	// Pinned, since replicas must agree on it for a login started on one to
	// complete on another
	assert.Equal("e1b85b27d6bcb05846c18e6a48f118e8", stateToken("12345678901234567890123456789012"))
}

func TestDeriveFlowParams(t *testing.T) {
	assert := assert.New(t)

	secret := []byte("test-secret-at-least-32-bytes-long")
	const nonce = "12345678901234567890123456789012"

	flow := DeriveFlowParams(secret, nonce)

	// RFC 7636 section 4.1: 43 to 128 characters of the unreserved set, and
	// 32 random octets, base64url encoded, make 43
	assert.Regexp(`^[A-Za-z0-9_-]{43}$`, flow.PKCEVerifier)
	assert.Regexp(`^[0-9a-f]{64}$`, flow.Nonce)

	// The same on every call, as the callback derives it again
	assert.Equal(flow, DeriveFlowParams(secret, nonce), "derivation should be deterministic")
	assert.Equal(flow, DeriveFlowParams(append([]byte(nil), secret...), nonce), "derivation should depend on the secret's value only")

	// Each depends on the nonce and on the secret
	other := DeriveFlowParams(secret, "abcdefabcdefabcdefabcdefabcdefab")
	assert.NotEqual(flow.PKCEVerifier, other.PKCEVerifier, "a different nonce should change the verifier")
	assert.NotEqual(flow.Nonce, other.Nonce, "a different nonce should change the OIDC nonce")
	other = DeriveFlowParams([]byte("another-secret-at-least-32-bytes-long"), nonce)
	assert.NotEqual(flow.PKCEVerifier, other.PKCEVerifier, "a different secret should change the verifier")
	assert.NotEqual(flow.Nonce, other.Nonce, "a different secret should change the OIDC nonce")

	// The two are kept apart, and neither is the nonce they derive from. The
	// verifier, decoded, is not the MAC the OIDC nonce encodes either.
	assert.NotEqual(flow.PKCEVerifier, flow.Nonce)
	assert.NotEqual(nonce, flow.PKCEVerifier)
	assert.NotEqual(nonce, flow.Nonce)
	assert.NotContains(flow.Nonce, nonce)
	assert.NotContains(flow.PKCEVerifier, nonce)
	raw, err := base64.RawURLEncoding.DecodeString(flow.PKCEVerifier)
	require.NoError(t, err)
	assert.NotEqual(flow.Nonce, hex.EncodeToString(raw), "the verifier and the OIDC nonce should use different labels")

	// Pinned, since replicas must agree on it for a login started on one to
	// complete on another: HMAC-SHA256 of "pkce:" and of "nonce:" followed by
	// the nonce, keyed by the secret
	assert.Equal("HRTMI2Q54E9vodcNHjnK_Vv-pKdqhT6Aas4bqc3ILTA", flow.PKCEVerifier)
	assert.Equal("fb20a1bc0f1e9a238a23807911ae765883d48d5b29b021aba247999bc82c9e09", flow.Nonce)
}

func TestAuthNonce(t *testing.T) {
	assert := assert.New(t)
	err, nonce1 := Nonce()
	assert.Nil(err, "error generating nonce")
	assert.Len(nonce1, 32, "length should be 32 chars")

	err, nonce2 := Nonce()
	assert.Nil(err, "error generating nonce")
	assert.Len(nonce2, 32, "length should be 32 chars")

	assert.NotEqual(nonce1, nonce2, "nonce should not be equal")
}

func TestAuthCookieDomainMatch(t *testing.T) {
	assert := assert.New(t)
	cd := "example.com"

	// Exact should match
	assert.True(CookieDomainMatch(cd, "example.com"), "exact domain should match")

	// Subdomain should match
	assert.True(CookieDomainMatch(cd, "test.example.com"), "subdomain should match")
	assert.True(CookieDomainMatch(cd, "twolevels.test.example.com"), "subdomain should match")
	assert.True(CookieDomainMatch(cd, "many.many.levels.test.example.com"), "subdomain should match")

	// Derived domain should not match
	assert.False(CookieDomainMatch(cd, "testexample.com"), "derived domain should not match")

	// Other domain should not match
	assert.False(CookieDomainMatch(cd, "test.com"), "other domain should not match")
}
