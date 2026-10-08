package tfa

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"github.com/samber/lo"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/go-jose/go-jose/v4"
	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/traPtitech/traefik-forward-auth/internal/provider"
	"github.com/traPtitech/traefik-forward-auth/internal/token"
	"golang.org/x/oauth2"
)

/**
 * Setup
 */

type m = map[string]any

func initTestConfig() *Config {
	tmpConfigFile := prepareTmpFile("*.yaml", `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret
trusted-ip-addresses:
  - 127.0.0.2
`)
	config = lo.Must(NewConfig(tmpConfigFile))
	log = NewDefaultLogger(config)
	return config
}

/**
 * Tests
 */

func TestServerRootHandler(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	// X-Forwarded headers should be read into request
	req := httptest.NewRequest("POST", "http://should-use-x-forwarded.com/should?ignore=me", nil)
	req.Header.Add("X-Forwarded-Method", "GET")
	req.Header.Add("X-Forwarded-Proto", "https")
	req.Header.Add("X-Forwarded-Host", "example.com")
	req.Header.Add("X-Forwarded-Uri", "/foo?q=bar")
	NewServer().RootHandler(httptest.NewRecorder(), req)

	assert.Equal("GET", req.Method, "x-forwarded-method should be read into request")
	assert.Equal("example.com", req.Host, "x-forwarded-host should be read into request")
	assert.Equal("/foo", req.URL.Path, "x-forwarded-uri should be read into request")
	assert.Equal("/foo?q=bar", req.URL.RequestURI(), "x-forwarded-uri should be read into request")

	// Other X-Forwarded headers should be read in into request and original URL
	// should be preserved if X-Forwarded-Uri not present
	req = httptest.NewRequest("POST", "http://should-use-x-forwarded.com/should-not?ignore=me", nil)
	req.Header.Add("X-Forwarded-Method", "GET")
	req.Header.Add("X-Forwarded-Proto", "https")
	req.Header.Add("X-Forwarded-Host", "example.com")
	NewServer().RootHandler(httptest.NewRecorder(), req)

	assert.Equal("GET", req.Method, "x-forwarded-method should be read into request")
	assert.Equal("example.com", req.Host, "x-forwarded-host should be read into request")
	assert.Equal("/should-not", req.URL.Path, "request url should be preserved if x-forwarded-uri not present")
	assert.Equal("/should-not?ignore=me", req.URL.RequestURI(), "request url should be preserved if x-forwarded-uri not present")
}

func TestHasDotSegment(t *testing.T) {
	// Readings as backendPathViews lists them, already decoded: decoding
	// further is its job, see TestBackendPathViews
	tests := []struct {
		path string
		want bool
	}{
		{"", false},
		{"/public/index.html", false},
		{"/public/a;b=c/d", false},
		{"/public/...", false},
		{"/public/..foo", false},
		{"/public//admin", false},
		{"/100%/report", false},
		{"/public/../admin", true},
		{"/public/./admin", true},
		{"/admin/..", true},
		{"/public/..;/admin", true},
		{"/public/..;jsessionid=1/admin", true},
		{"/public/.;/admin", true},
		{`/public/..\admin`, true},
		{"/public/%2e%2e/admin", false},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, hasDotSegment(tt.path), "hasDotSegment(%q)", tt.path)
	}
}

func TestServerRootHandlerRejectsDotSegments(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()
	config.Rules["public"] = &Rule{
		Action:    "allow",
		RouteRule: "PathPrefix(`/public`)",
		Priority:  100,
		AuthRule:  "True()",
	}

	// newHTTPRequest re-encodes the target, so set X-Forwarded-Uri verbatim
	statusFor := func(uri string) int {
		req := newHTTPRequest("GET", "http://example.com/")
		req.Header.Set("X-Forwarded-Uri", uri)
		res, _ := doHttpRequest(req, nil)
		return res.StatusCode
	}

	for _, uri := range []string{
		"/public/index.html",
		"/public/foo%20bar",
		"/public/a;b=c/d",
		"/public/x?redirect=../y",
		// Absolute-form request targets still parse
		"http://example.com/public/x",
	} {
		assert.Equal(200, statusFor(uri), "%q should be allowed", uri)
	}

	for _, uri := range []string{
		"/private/page",
		// A path, not the host "admin" followed by "/public"
		"//admin/public",
	} {
		code := statusFor(uri)
		assert.True(300 <= code && code < 400, "%q should be redirected to login, got %d", uri, code)
	}

	for _, uri := range []string{
		"/public%2F..%2Fadmin",
		"/public%2f..%2fadmin",
		"/public/%2e%2e/admin",
		"/public/%2E%2E/admin",
		"/public/..;/admin",
		"/public/../admin",
		"/public/%2e/admin",
		"/public/..%5Cadmin",
		"/public/%252e%252e/admin",
		"/public/..?x=1",
		"/%zz",
		// Not a request target. url.Parse took it for an empty path, which
		// matched no rule, not even the default PathPrefix(`/`), and got a
		// 404; Traefik always sends a path starting with "/"
		"?x=1",
		// Routed, this would match no allow rule and be redirected, so a
		// 400 shows the check runs first
		"/private/../public/x",
	} {
		assert.Equal(400, statusFor(uri), "%q should be rejected", uri)
	}
}

func TestServerRootHandlerHealthzUnaffected(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	// The default health rule only matches without X-Forwarded-Host
	req := newHTTPRequest("GET", "http://example.com/healthz")
	req.Header.Del("X-Forwarded-Host")
	res, _ := doHttpRequest(req, nil)
	assert.Equal(200, res.StatusCode, "/healthz with forwarded headers but no host should be allowed")

	w := httptest.NewRecorder()
	NewServer().RootHandler(w, httptest.NewRequest("GET", "/healthz", nil))
	assert.Equal(200, w.Code, "/healthz without forwarded headers should be allowed")

	req = newHTTPRequest("GET", "http://example.com/")
	req.Header.Set("X-Forwarded-Uri", "/healthz/../x")
	req.Header.Del("X-Forwarded-Host")
	res, _ = doHttpRequest(req, nil)
	assert.Equal(400, res.StatusCode, "/healthz/../x should be rejected")
}

func TestServerRootHandlerLogsRejection(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	var hook *test.Hook
	log, hook = test.NewNullLogger()

	// %0a decodes to a newline inside URL.Path
	req := newHTTPRequest("GET", "http://example.com/")
	req.Header.Set("X-Forwarded-Uri", "/public/%0a/../x")
	res, _ := doHttpRequest(req, nil)
	assert.Equal(400, res.StatusCode)

	entries := lo.Filter(hook.AllEntries(), func(e *logrus.Entry, _ int) bool {
		return e.Level == logrus.WarnLevel && e.Data["handler"] == "Root"
	})
	require.Len(t, entries, 1)
	path, ok := entries[0].Data["path"].(string)
	require.True(t, ok, "path field should be a string")
	assert.NotContains(path, "\n")
	assert.Equal("/public//../x", path)
}

func TestRoutingView(t *testing.T) {
	assert := assert.New(t)

	tests := []struct {
		uri, wantPath, wantEscapedPath string
	}{
		{"/a%2Fb%5Cc/d", "/a/b/c/d", "/a/b/c/d"},
		// Kept literal, as the muxer keeps their escapes
		{"/wiki/Foo_(bar)!'*[x]", "/wiki/Foo_(bar)!'*[x]", "/wiki/Foo_(bar)!'*[x]"},
		{"/wiki/Foo_%28bar%29", "/wiki/Foo_(bar)", "/wiki/Foo_(bar)"},
		// Escaped again, and not mistaken for an escaped "("
		{"/foo%20bar/100%25/%2528", "/foo bar/100%/%28", "/foo%20bar/100%25/%2528"},
	}
	for _, tt := range tests {
		u, err := url.ParseRequestURI(tt.uri + "?q=1")
		require.NoError(t, err)
		r := httptest.NewRequest("GET", "/", nil)
		r.URL = u

		view := routingView(r, r.URL.Path)
		assert.Equal(tt.wantPath, view.URL.Path, "path of %q", tt.uri)
		assert.Equal(tt.wantEscapedPath, view.URL.EscapedPath(), "escaped path of %q", tt.uri)
		assert.Equal("q=1", view.URL.RawQuery, "query of %q", tt.uri)
		assert.Equal(tt.uri, r.URL.EscapedPath(), "%q should be left as it is in r", tt.uri)
	}
}

func TestServerRootHandlerRejectsDecodedRuleMismatch(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()
	config.Rules["api"] = &Rule{
		Action:    "allow",
		RouteRule: "PathPrefix(`/api`)",
		Priority:  100,
		AuthRule:  "True()",
	}
	config.Rules["api-admin"] = &Rule{
		Action:    "auth",
		RouteRule: "PathPrefix(`/api/admin`)",
		Priority:  200,
		AuthRule:  "True()",
	}

	var hook *test.Hook
	log, hook = test.NewNullLogger()

	statusFor := func(uri string) int {
		req := newHTTPRequest("GET", "http://example.com/")
		req.Header.Set("X-Forwarded-Uri", uri)
		res, _ := doHttpRequest(req, nil)
		return res.StatusCode
	}

	assert.Equal(200, statusFor("/api/x"), "/api/x should be allowed")

	for _, uri := range []string{
		"/api/admin/x",
		// The muxer decodes a lower-case %2f, so both views agree
		"/api%2fadmin/x",
	} {
		code := statusFor(uri)
		assert.True(300 <= code && code < 400, "%q should be redirected to login, got %d", uri, code)
	}

	// The gateway routes these on PathPrefix(`/api`), while a backend that
	// decodes the path serves /api/admin/x
	for _, uri := range []string{
		"/api%2Fadmin/x",
		"/api%5Cadmin/x",
		"/api%2Fadmin%0a/x",
	} {
		assert.Equal(400, statusFor(uri), "%q should be rejected", uri)
	}

	entries := lo.Filter(hook.AllEntries(), func(e *logrus.Entry, _ int) bool {
		return e.Level == logrus.WarnLevel && e.Data["handler"] == "Root"
	})
	require.Len(t, entries, 3)
	assert.Equal("/api%2Fadmin/x", entries[0].Data["path"])
	assert.Equal("/api/admin/x", entries[0].Data["decoded_path"])
	assert.Equal("/api%5Cadmin/x", entries[1].Data["path"])
	assert.Equal("/api/admin/x", entries[1].Data["decoded_path"])
	assert.Equal("/api%2Fadmin%0a/x", entries[2].Data["path"])
	assert.Equal("/api/admin/x", entries[2].Data["decoded_path"], "newlines should be stripped")
}

func TestServerRootHandlerAllowsConsistentEncodedSlash(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()
	config.Rules["public"] = &Rule{
		Action:    "allow",
		RouteRule: "PathPrefix(`/public`)",
		Priority:  100,
		AuthRule:  "True()",
	}

	statusFor := func(uri string) int {
		req := newHTTPRequest("GET", "http://example.com/")
		req.Header.Set("X-Forwarded-Uri", uri)
		res, _ := doHttpRequest(req, nil)
		return res.StatusCode
	}

	// Both views select the allow rule
	assert.Equal(200, statusFor("/public%2Fx"), "/public%%2Fx should be allowed")

	// Both views select the default auth rule
	code := statusFor("/projects/group%2Fname")
	assert.True(300 <= code && code < 400, "/projects/group%%2Fname should be redirected to login, got %d", code)
}

func TestServerRootHandlerDecodedViewKeepsSubDelims(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()
	config.Rules["wiki"] = &Rule{
		Action:    "allow",
		RouteRule: "Path(`/wiki/foo_(bar)`)",
		Priority:  100,
		AuthRule:  "True()",
	}

	statusFor := func(uri string) int {
		req := newHTTPRequest("GET", "http://example.com/")
		req.Header.Set("X-Forwarded-Uri", uri)
		res, _ := doHttpRequest(req, nil)
		return res.StatusCode
	}

	// Both views route on "/wiki/foo_(bar)"
	assert.Equal(200, statusFor("/wiki/foo_(bar)"), "literal parentheses should be allowed")

	// The gateway keeps %28 and %29 and falls to the default auth rule, while
	// a backend that decodes the path serves /wiki/foo_(bar)
	assert.Equal(400, statusFor("/wiki/foo_%28bar%29"), "escaped parentheses should be rejected")
}

func TestBackendPathViews(t *testing.T) {
	type reading struct{ steps, path string }
	readingsOf := func(uri string) ([]reading, bool) {
		u, err := url.ParseRequestURI(uri)
		require.NoError(t, err)
		r := httptest.NewRequest("GET", "/", nil)
		r.URL = u

		got, ok := backendPathViews(r)
		readings := make([]reading, 0, len(got))
		for _, rd := range got {
			assert.NotContains(t, rd.path, `\`, "readings read \"\\\" as \"/\"")
			readings = append(readings, reading{rd.steps, rd.path})
		}
		return readings, ok
	}

	tests := []struct {
		uri  string
		want []reading
	}{
		{"/a/b", []reading{{"decode", "/a/b"}}},
		{"/a%252Fb;p/c", []reading{
			{"decode", "/a%2Fb;p/c"},
			{"cut-params,decode", "/a%2Fb/c"},
			{"decode,decode", "/a/b;p/c"},
			{"cut-params,decode,decode", "/a/b/c"},
		}},
		// Cutting before decoding, as Tomcat does, takes the %2F with it
		{"/a;x%2F/b", []reading{
			{"decode", "/a;x//b"},
			{"cut-params,decode", "/a/b"},
			{"decode,cut-params", "/a//b"},
			{"decode,merge-slashes", "/a;x/b"},
		}},
		// A stray "%" does not stop the rest being decoded
		{"/a%252Fb%25zz", []reading{
			{"decode", "/a%2Fb%zz"},
			{"decode,decode", "/a/b%zz"},
		}},
		// "\" read as "/" when decoding, the trailing slash kept
		{"/a%2F/b%5C/c/", []reading{
			{"decode", "/a//b//c/"},
			{"decode,merge-slashes", "/a/b/c/"},
		}},
		// Truncated once decoded, at any depth
		{"/a%3Fb/c", []reading{
			{"decode", "/a?b/c"},
			{"decode,truncate", "/a"},
		}},
		{"/a%253Fb/c", []reading{
			{"decode", "/a%3Fb/c"},
			{"decode,decode", "/a?b/c"},
			{"decode,decode,truncate", "/a"},
		}},
		{"/a%23b%00c", []reading{
			{"decode", "/a#b\x00c"},
			{"decode,truncate", "/a"},
		}},
		// Lowercased once decoded, the escapes of the path as forwarded
		// never are
		{"/A%2Fb", []reading{
			{"decode", "/A/b"},
			{"decode,lowercase", "/a/b"},
		}},
		// An escape still to be decoded keeps its case
		{"/A%252Fb", []reading{
			{"decode", "/A%2Fb"},
			{"decode,lowercase", "/a%2Fb"},
			{"decode,decode", "/A/b"},
			{"decode,lowercase,decode", "/a/b"},
		}},
		// Reached by cutting at either level, and by truncating then
		// cutting, "/a" is listed once
		{"/a;x%3F", []reading{
			{"decode", "/a;x?"},
			{"cut-params,decode", "/a"},
			{"decode,truncate", "/a;x"},
		}},
	}
	for _, tt := range tests {
		got, ok := readingsOf(tt.uri)
		assert.True(t, ok, "%q should be within the bound", tt.uri)
		assert.Equal(t, tt.want, got, "readings of %q", tt.uri)
	}

	// "/" encoded n times over needs n decodings
	encodedSlash := func(n int) string { return "%" + strings.Repeat("25", n-1) + "2F" }
	got, ok := readingsOf("/x/" + encodedSlash(1+maxExtraDecodes))
	assert.True(t, ok, "a path that stops changing at the bound should be read")
	assert.Contains(t, got, reading{strings.Repeat("decode,", maxExtraDecodes) + "decode", "/x//"})
	_, ok = readingsOf("/x/" + encodedSlash(2+maxExtraDecodes))
	assert.False(t, ok, "a path that still changes past the bound should not be read")

	// How many readings realistic paths have
	for _, tt := range []struct {
		uri  string
		want int
	}{
		{"/a/b", 1},
		{"/projects/group%2Fname", 1},
		{"/api/v4/projects/group%2Fname/repository/files/src%2Fmain.go/raw", 1},
		{"/files/report%20(final).pdf", 1},
		{"/caf%C3%A9/menu", 1},
		{"/Account/Login", 2},
		{"/users;jsessionid=ABC/profile", 3},
		{"/a%252Fb;p/c", 4},
	} {
		got, ok := readingsOf(tt.uri)
		assert.True(t, ok, "%q should be read", tt.uri)
		assert.Len(t, got, tt.want, "readings of %q", tt.uri)
	}

	// Escapes nested to several depths multiply the readings
	got, ok = readingsOf(nearCapPath)
	assert.True(t, ok, "%q should be read", nearCapPath)
	assert.Greater(t, len(got), maxPathViews/2, "readings of %q", nearCapPath)
	_, ok = readingsOf(adversarialPath)
	assert.False(t, ok, "%q should have too many readings", adversarialPath)
	// Under the cap at every level, but not in all
	_, ok = readingsOf(spreadPath)
	assert.False(t, ok, "%q should have too many readings", spreadPath)

	// Too long to be read at all
	_, ok = readingsOf("/" + strings.Repeat("a", maxForwardedURILen))
	assert.False(t, ok, "a path longer than maxForwardedURILen should not be read")
}

// encodeDeep percent-encodes every byte of s, then encodes the "%" of each
// escape depth-1 times more, so that s takes depth decodings to come back.
func encodeDeep(s string, depth int) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, "%%%s%02X", strings.Repeat("25", depth-1), s[i])
	}
	return b.String()
}

// deepPath builds a path with a segment for each depth from 1 to maxDepth,
// holding each of seps encoded to that depth.
func deepPath(maxDepth int, seps ...string) string {
	var b strings.Builder
	for depth := 1; depth <= maxDepth; depth++ {
		b.WriteString("/a")
		for i, sep := range seps {
			b.WriteString(encodeDeep(sep, depth))
			b.WriteByte(byte('b' + i))
		}
	}
	return b.String()
}

// Reading counts measured without the cap
var (
	// 14 readings, 24 bytes
	nearCapPath = deepPath(3, ";")
	// 600 readings, 205 bytes
	adversarialPath = deepPath(1+maxExtraDecodes, ";", "?", "//", "E")
	// 8, 12 and 8 readings after one, two and three decodings, 28 in all
	spreadPath = deepPath(3, ";") + "/c" + encodeDeep("//", 1) + "b"
)

func TestServerRootHandlerRejectsDeeperReadings(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()
	config.Rules["api"] = &Rule{
		Action:    "allow",
		RouteRule: "PathPrefix(`/api`)",
		Priority:  100,
		AuthRule:  "True()",
	}
	config.Rules["api-admin"] = &Rule{
		Action:    "auth",
		RouteRule: "PathPrefix(`/api/admin`)",
		Priority:  200,
		AuthRule:  "True()",
	}

	var hook *test.Hook
	log, hook = test.NewNullLogger()

	statusFor := func(uri string) int {
		req := newHTTPRequest("GET", "http://example.com/")
		req.Header.Set("X-Forwarded-Uri", uri)
		res, _ := doHttpRequest(req, nil)
		return res.StatusCode
	}

	// Under PathPrefix(`/api`) however the path is read
	assert.Equal(200, statusFor("/api;v=1/x"), "/api;v=1/x should be allowed")

	// Under PathPrefix(`/api/admin`) however the path is read
	code := statusFor("/api/admin;v=1/x")
	assert.True(300 <= code && code < 400, "/api/admin;v=1/x should be redirected to login, got %d", code)

	// Each is routed on PathPrefix(`/api`), while some reading of it is
	// /api/admin/x
	for _, uri := range []string{
		"/api%252Fadmin/x",
		"/api%25252Fadmin/x",
		"/api;v=1/admin/x",
		"/api%3Bv=1/admin/x",
		"/api%253Bv=1/admin/x",
		"/api;x%2F/admin/x",
		"/api%252Fadmin/x%25zz",
		// "/api//admin/x", which Tomcat and Spring merge
		"/api%2F/admin/x",
		"/api/%2Fadmin/x",
		"/api%5C/admin/x",
	} {
		assert.Equal(400, statusFor(uri), "%q should be rejected", uri)
	}

	// The log says which reading disagreed
	entries := lo.Filter(hook.AllEntries(), func(e *logrus.Entry, _ int) bool {
		return e.Level == logrus.WarnLevel && e.Data["handler"] == "Root"
	})
	require.Len(t, entries, 10)
	assert.Equal("/api;x%2F/admin/x", entries[5].Data["path"])
	assert.Equal("cut-params,decode", entries[5].Data["view"])
	assert.Equal("/api/admin/x", entries[5].Data["decoded_path"])
}

func TestServerRootHandlerPathParamsAndDeepEncoding(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()
	config.Rules["public"] = &Rule{
		Action:    "allow",
		RouteRule: "PathPrefix(`/public`)",
		Priority:  100,
		AuthRule:  "True()",
	}

	statusFor := func(uri string) int {
		req := newHTTPRequest("GET", "http://example.com/")
		req.Header.Set("X-Forwarded-Uri", uri)
		res, _ := doHttpRequest(req, nil)
		return res.StatusCode
	}

	encodedSlash := func(n int) string { return "%" + strings.Repeat("25", n-1) + "2F" }

	for _, uri := range []string{
		"/public;v=1/x",
		"/public//x",
		// A literal "%" in the end, which never decodes to a separator
		"/public/x%2525",
		"/public/" + encodedSlash(1+maxExtraDecodes),
	} {
		assert.Equal(200, statusFor(uri), "%q should be allowed", uri)
	}

	for _, uri := range []string{
		// Triple encoding
		"/public/%25252e%25252e/admin",
		"/public/" + encodedSlash(2+maxExtraDecodes),
	} {
		assert.Equal(400, statusFor(uri), "%q should be rejected", uri)
	}
}

func TestServerRootHandlerRejectsMergedSlashes(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()
	config.Rules["not-admin"] = &Rule{
		Action:    "allow",
		RouteRule: "!PathPrefix(`/admin`)",
		Priority:  100,
		AuthRule:  "True()",
	}

	statusFor := func(uri string) int {
		req := newHTTPRequest("GET", "http://example.com/")
		req.Header.Set("X-Forwarded-Uri", uri)
		res, _ := doHttpRequest(req, nil)
		return res.StatusCode
	}

	assert.Equal(200, statusFor("/public/x"), "/public/x should be allowed")
	code := statusFor("/admin/x")
	assert.True(300 <= code && code < 400, "/admin/x should be redirected to login, got %d", code)

	// Not under /admin to the gateway, but /admin/x once slashes are merged
	for _, uri := range []string{
		"/%2Fadmin/x",
		"/%5Cadmin/x",
		"/;/admin/x",
	} {
		assert.Equal(400, statusFor(uri), "%q should be rejected", uri)
	}
}

func TestServerRootHandlerRejectsTruncatedReadings(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()
	config.Rules["png"] = &Rule{
		Action:    "allow",
		RouteRule: "PathRegexp(`\\.png$`)",
		Priority:  100,
		AuthRule:  "True()",
	}

	statusFor := func(uri string) int {
		req := newHTTPRequest("GET", "http://example.com/")
		req.Header.Set("X-Forwarded-Uri", uri)
		res, _ := doHttpRequest(req, nil)
		return res.StatusCode
	}

	assert.Equal(200, statusFor("/img/x.png"), "/img/x.png should be allowed")

	// Allowed as a .png by the gateway, while a backend that takes the
	// decoded "?", "#" or NUL for the end of the path serves /admin/secret
	for _, uri := range []string{
		"/admin/secret%3F.png",
		"/admin/secret%23.png",
		"/admin/secret%00.png",
		"/admin/secret%253F.png",
	} {
		assert.Equal(400, statusFor(uri), "%q should be rejected", uri)
	}

	// A false positive, on purpose: truncated, it reads "/img/a", which
	// selects the default auth rule
	assert.Equal(400, statusFor("/img/a%3Fb.png"), "/img/a%%3Fb.png should be rejected")
}

func TestServerRootHandlerRejectsCaseVariants(t *testing.T) {
	assert := assert.New(t)

	statusFor := func(uri string) int {
		req := newHTTPRequest("GET", "http://example.com/")
		req.Header.Set("X-Forwarded-Uri", uri)
		res, _ := doHttpRequest(req, nil)
		return res.StatusCode
	}

	initTestConfig()
	config.Rules["all"] = &Rule{
		Action:    "allow",
		RouteRule: "PathPrefix(`/`)",
		Priority:  100,
		AuthRule:  "True()",
	}
	config.Rules["admin"] = &Rule{
		Action:    "auth",
		RouteRule: "PathPrefix(`/admin`)",
		Priority:  200,
		AuthRule:  "True()",
	}

	assert.Equal(200, statusFor("/pub/X"), "/pub/X should be allowed")
	code := statusFor("/admin/x")
	assert.True(300 <= code && code < 400, "/admin/x should be redirected to login, got %d", code)

	// Allowed by PathPrefix(`/`), while a case-insensitive backend serves
	// /admin/x
	for _, uri := range []string{"/ADMIN/x", "/Admin/x"} {
		assert.Equal(400, statusFor(uri), "%q should be rejected", uri)
	}

	// Under PathPrefix(`/public`) in either case
	initTestConfig()
	config.Rules["public"] = &Rule{
		Action:    "allow",
		RouteRule: "PathPrefix(`/public`)",
		Priority:  100,
		AuthRule:  "True()",
	}
	assert.Equal(200, statusFor("/public/UPPER.PNG"), "/public/UPPER.PNG should be allowed")
}

func TestServerRootHandlerCapitalisedRules(t *testing.T) {
	assert := assert.New(t)

	statusFor := func(uri string) int {
		req := newHTTPRequest("GET", "http://example.com/")
		req.Header.Set("X-Forwarded-Uri", uri)
		res, _ := doHttpRequest(req, nil)
		return res.StatusCode
	}

	// The cost of the lowercase reading: a request matching a rule written
	// with capitals is refused, as "/account/login" selects the default rule
	initTestConfig()
	config.Rules["login"] = &Rule{
		Action:    "allow",
		RouteRule: "PathPrefix(`/Account/Login`)",
		Priority:  100,
		AuthRule:  "True()",
	}
	assert.Equal(400, statusFor("/Account/Login"), "/Account/Login should be rejected")

	// A rule that matches regardless of case selects the same rule for both
	initTestConfig()
	config.Rules["login"] = &Rule{
		Action:    "allow",
		RouteRule: "PathRegexp(`(?i)^/account/login`)",
		Priority:  100,
		AuthRule:  "True()",
	}
	for _, uri := range []string{"/Account/Login", "/account/login", "/ACCOUNT/LOGIN"} {
		assert.Equal(200, statusFor(uri), "%q should be allowed", uri)
	}
}

func TestServerRootHandlerBoundsPathWork(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()
	config.Rules["public"] = &Rule{
		Action:    "allow",
		RouteRule: "PathPrefix(`/public`)",
		Priority:  100,
		AuthRule:  "True()",
	}

	var hook *test.Hook
	log, hook = test.NewNullLogger()

	statusFor := func(uri string) int {
		req := newHTTPRequest("GET", "http://example.com/")
		req.Header.Set("X-Forwarded-Uri", uri)
		res, _ := doHttpRequest(req, nil)
		return res.StatusCode
	}

	// Exactly maxForwardedURILen bytes of "a/" segments
	longest := "/public/" + strings.Repeat("a/", (maxForwardedURILen-len("/public/"))/2)
	require.Len(t, longest, maxForwardedURILen)
	assert.Equal(200, statusFor(longest), "a path of maxForwardedURILen bytes should be allowed")
	assert.Equal(200, statusFor("/public"+nearCapPath), "a path just under the cap on readings should be allowed")

	assert.Equal(400, statusFor(longest+"a"), "a path longer than maxForwardedURILen should be rejected")
	assert.Equal(400, statusFor("/public/x?q="+strings.Repeat("a", maxForwardedURILen)),
		"a URI longer than maxForwardedURILen should be rejected, however short its path")
	assert.Equal(400, statusFor("/public"+adversarialPath), "a path with too many readings should be rejected")

	// The path is bounded too when the request comes without X-Forwarded-Uri
	w := httptest.NewRecorder()
	NewServer().RootHandler(w, httptest.NewRequest("GET", longest+"a", nil))
	assert.Equal(400, w.Code, "a direct request with a path longer than maxForwardedURILen should be rejected")

	entries := lo.Filter(hook.AllEntries(), func(e *logrus.Entry, _ int) bool {
		return e.Level == logrus.WarnLevel && e.Data["handler"] == "Root"
	})
	require.Len(t, entries, 4)
	assert.Equal("Rejecting request whose URI is too long", entries[0].Message)
	assert.Equal(maxForwardedURILen+1, entries[0].Data["uri_length"])
	assert.Equal("Rejecting request whose URI is too long", entries[1].Message)
	assert.Equal("Rejecting request whose path has too many readings", entries[2].Message)
	assert.Equal("Rejecting request whose path is too long", entries[3].Message)
	assert.Equal(maxForwardedURILen+1, entries[3].Data["path_length"])
}

func TestServerRootHandlerDeliberateFalsePositives(t *testing.T) {
	statusFor := func(uri string) int {
		req := newHTTPRequest("GET", "http://example.com/")
		req.Header.Set("X-Forwarded-Uri", uri)
		res, _ := doHttpRequest(req, nil)
		return res.StatusCode
	}

	// Each is refused although no backend reading of it is more open than
	// the rule it selects as forwarded; see backendPathViews
	tests := []struct {
		name, rule, uri string
	}{
		// Redirected to login before slashes were merged
		{"merged slashes", "PathPrefix(`/public`)", "//public/x"},
		// "/login" once the parameter is cut
		{"path parameter", "Path(`/login`)", "/login;jsessionid=ABC"},
		// "/img/C" once truncated at the "#"
		{"escaped hash", "PathRegexp(`\\.png$`)", "/img/C%23.png"},
		// "/public/.." once truncated at the NUL
		{"escaped NUL", "PathPrefix(`/public`)", "/public/..%00/admin"},
	}
	for _, tt := range tests {
		initTestConfig()
		config.Rules["allow"] = &Rule{
			Action:    "allow",
			RouteRule: tt.rule,
			Priority:  100,
			AuthRule:  "True()",
		}
		assert.Equal(t, 400, statusFor(tt.uri), "%s: %q under allow %s", tt.name, tt.uri, tt.rule)
	}
}

func BenchmarkBackendPathViews(b *testing.B) {
	for _, bb := range []struct{ name, uri string }{
		{"benign", "/api/v4/projects/group%2Fname/issues"},
		{"near-cap", nearCapPath},
		{"over-cap", adversarialPath},
		{"longest", "/" + strings.Repeat("a/", maxForwardedURILen/2-1) + "a"},
		{"longest-near-cap", nearCapPath + strings.Repeat("z", maxForwardedURILen-len(nearCapPath))},
		{"longest-over-cap", adversarialPath + strings.Repeat("z", maxForwardedURILen-len(adversarialPath))},
	} {
		u, err := url.ParseRequestURI(bb.uri)
		require.NoError(b, err)
		r := httptest.NewRequest("GET", "/", nil)
		r.URL = u
		b.Run(bb.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				backendPathViews(r)
			}
		})
	}
}

func TestServerAuthHandlerInvalid(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	var hook *test.Hook
	log, hook = test.NewNullLogger()

	// Should redirect vanilla request to login url
	req := newHTTPRequest("GET", "http://example.com/foo")
	res, _ := doHttpRequest(req, nil)
	assert.Equal(303, res.StatusCode, "vanilla request should be redirected")

	fwd, _ := res.Location()
	assert.Equal("https", fwd.Scheme, "vanilla request should be redirected to google")
	assert.Equal("accounts.google.com", fwd.Host, "vanilla request should be redirected to google")
	assert.Equal("/o/oauth2/auth", fwd.Path, "vanilla request should be redirected to google")

	// Check state string
	qs := fwd.Query()
	state, exists := qs["state"]
	require.True(t, exists)
	require.Len(t, state, 1)
	parts := strings.SplitN(state[0], ":", 3)
	require.Len(t, parts, 3)
	assert.Equal("google", parts[1])
	assert.Equal("http://example.com/foo", parts[2])

	// The state stands for the nonce in the csrf cookie, without carrying it
	csrf := csrfCookieFrom(t, req, res)
	assert.NotContains(state[0], csrf.Value, "the state should not carry the nonce")
	assert.True(strings.HasPrefix(state[0], stateToken(csrf.Value)+":"), "the state should start with the state token of the nonce")

	// The login is bound to the nonce with PKCE. Google gets no OIDC nonce, as
	// its user is not read from an ID token.
	flow := DeriveFlowParams(config.secretBytes, csrf.Value)
	assert.Equal(oauth2.S256ChallengeFromVerifier(flow.PKCEVerifier), qs.Get("code_challenge"),
		"the login URL should carry the PKCE challenge derived from the nonce")
	assert.Equal("S256", qs.Get("code_challenge_method"))
	assert.NotContains(qs, "nonce", "the Google login URL should carry no OIDC nonce")
	assert.NotContains(fwd.String(), flow.PKCEVerifier, "the login URL should not carry the PKCE verifier")

	// Should warn as using http without insecure cookie
	logs := hook.AllEntries()
	assert.Len(logs, 1)
	assert.Equal("You are using \"secure\" cookies for a request that was not "+
		"received via https. You should either redirect to https or pass the "+
		"\"insecure-cookie\" config option to permit cookies via http.", logs[0].Message)
	assert.Equal(logrus.WarnLevel, logs[0].Level)

	// Should catch invalid cookie
	req = newHTTPRequest("GET", "http://example.com/foo")
	c, err := MakeCookie(req, "test@example.com")
	assert.NoError(err)
	parts = strings.Split(c.Value, ".")
	c.Value = fmt.Sprintf("%s.%s.bad", parts[0], parts[1])

	res, _ = doHttpRequest(req, c)
	assert.Equal(303, res.StatusCode, "invalid cookie should not accepted")

	// Should validate email
	req = newHTTPRequest("GET", "http://example.com/foo")
	c, err = MakeCookie(req, "test@example.com")
	assert.NoError(err)
	config.Rules["default"].AuthRule = "Regexp(`email`, `^.+@test.com$`)"

	res, _ = doHttpRequest(req, c)
	assert.Equal(401, res.StatusCode, "invalid email should not be authorised")
}

func TestServerAuthHandlerPostSeeOther(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	// An unauthenticated POST must be sent to the provider with a 303, which
	// the browser follows with a GET, not a 307, which would have it replay the
	// POST and its body to the authorization endpoint
	req := newHTTPRequest("POST", "https://app.example.com/form")
	res, _ := doHttpRequest(req, nil)
	assert.Equal(303, res.StatusCode, "unauthenticated POST should be redirected with a 303")

	fwd, err := res.Location()
	require.NoError(t, err)
	assert.Equal("accounts.google.com", fwd.Host, "unauthenticated POST should be redirected to google")
}

func TestServerAuthHandlerExpired(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	config.lifetimeDuration = time.Second * time.Duration(-1)
	config.Rules["default"].AuthRule = "Regexp(`email`, `^.+@test.com$`)"

	// Should redirect expired cookie
	req := newHTTPRequest("GET", "http://example.com/foo")
	c, err := MakeCookie(req, "test@example.com")
	assert.NoError(err)
	res, _ := doHttpRequest(req, c)
	require.Equal(t, 303, res.StatusCode, "request with expired cookie should be redirected")

	// Check for CSRF cookie
	var cookie *http.Cookie
	for _, c := range res.Cookies() {
		if isCSRFCookie(req, c.Name) {
			cookie = c
		}
	}
	assert.NotNil(cookie)

	// Check redirection location
	fwd, _ := res.Location()
	assert.Equal("https", fwd.Scheme, "request with expired cookie should be redirected to google")
	assert.Equal("accounts.google.com", fwd.Host, "request with expired cookie should be redirected to google")
	assert.Equal("/o/oauth2/auth", fwd.Path, "request with expired cookie should be redirected to google")
}

func TestServerAuthHandlerCSRFCookiePurge(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	// Up to the threshold, existing csrf cookies should be left alone
	req := newHTTPRequest("GET", "http://example.com/foo")
	addCSRFCookies(req, maxCSRFCookies)
	res, _ := doHttpRequest(req, nil)
	require.Equal(t, 303, res.StatusCode, "request without auth cookie should be redirected")

	cleared, set := splitCSRFCookies(req, res)
	assert.Len(cleared, 0, "csrf cookies should not be purged at the threshold")
	assert.Len(set, 1, "a new csrf cookie should be set")

	// Past the threshold, only the oldest csrf cookies, the first ones in the
	// Cookie header, should be cleared, the newest maxCSRFCookies kept, and
	// nothing else touched
	req = newHTTPRequest("GET", "http://example.com/foo")
	addCSRFCookies(req, maxCSRFCookies+2)
	req.AddCookie(&http.Cookie{Name: "unrelated", Value: "1"})
	req.AddCookie(&http.Cookie{Name: "x" + config.CSRFCookieName + "_stale", Value: "1"})
	res, _ = doHttpRequest(req, nil)
	require.Equal(t, 303, res.StatusCode, "request without auth cookie should be redirected")

	names := func(cs []*http.Cookie) []string {
		return lo.Map(cs, func(c *http.Cookie, _ int) string { return c.Name })
	}
	sent := lo.Filter(req.Cookies(), func(c *http.Cookie, _ int) bool { return isCSRFCookie(req, c.Name) })
	cleared, set = splitCSRFCookies(req, res)
	assert.Equal(names(sent[:2]), names(cleared), "the two oldest csrf cookies should be purged past the threshold")
	for _, name := range names(sent[2:]) {
		assert.NotContains(names(res.Cookies()), name, "the newest csrf cookies should be kept")
	}
	assert.Len(set, 1, "a new csrf cookie should still be set")
	assert.Len(res.Cookies(), len(cleared)+len(set), "only csrf cookies should be modified")

	// A csrf cookie planted under the plain name is neither counted towards
	// the threshold nor cleared
	req = newHTTPRequest("GET", "http://example.com/foo")
	addCSRFCookies(req, maxCSRFCookies)
	planted := &http.Cookie{Name: config.CSRFCookieName + "_abcdef", Value: "01234567890123456789012345678901"}
	req.AddCookie(planted)
	res, _ = doHttpRequest(req, nil)
	require.True(t, res.StatusCode >= 300 && res.StatusCode < 400,
		"request without auth cookie should be redirected, got %d", res.StatusCode)

	cleared, set = splitCSRFCookies(req, res)
	assert.Len(cleared, 0, "a plain-named csrf cookie should not count towards the threshold")
	assert.Len(set, 1, "a new csrf cookie should be set")
	for _, c := range res.Cookies() {
		assert.NotEqual(planted.Name, c.Name, "a plain-named csrf cookie should not be cleared")
	}
}

func TestServerAuthHandlerValid(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	// Should allow valid request email
	req := newHTTPRequest("GET", "http://example.com/foo")
	c, err := MakeCookie(req, m{"email": "test@example.com"})
	assert.NoError(err)

	res, _ := doHttpRequest(req, c)
	assert.Equal(200, res.StatusCode, "valid request should be allowed")

	// Should pass through user
	users := res.Header["X-Forwarded-User"]
	assert.Len(users, 1, "valid request should have X-Forwarded-User header")
	assert.Equal([]string{"test@example.com"}, users, "X-Forwarded-User header should match user")
}

func TestServerAuthHandlerRejectsUnprefixedAuthCookie(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	// Session fixation: a sibling host, or a plain-http origin, plants a
	// cookie of its own session under the plain name, which the browser then
	// sends to the protected host. Where the auth cookie is host-only, only
	// the __Host- prefixed name, which they cannot set, is accepted.
	value, err := token.SignToken(m{"email": "test@example.com"}, cookieExpiry().Unix(), config.secretBytes)
	require.NoError(t, err)

	req := newHTTPRequest("GET", "https://app.example.com/foo")
	res, _ := doHttpRequest(req, &http.Cookie{Name: config.CookieName, Value: value})
	assert.True(res.StatusCode >= 300 && res.StatusCode < 400,
		"a plain-named auth cookie should not authenticate, got %d", res.StatusCode)
	fwd, err := res.Location()
	if assert.NoError(err) {
		assert.Equal("accounts.google.com", fwd.Host, "request should be redirected to log in")
	}

	req = newHTTPRequest("GET", "https://app.example.com/foo")
	res, _ = doHttpRequest(req, &http.Cookie{Name: authCookieName(req), Value: value})
	assert.Equal(200, res.StatusCode, "the same token under the prefixed name should authenticate")
	assert.Equal([]string{"test@example.com"}, res.Header["X-Forwarded-User"])
}

func TestServerSoftAuthHandler(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	config.Rules["api"] = &Rule{
		Action:    "soft-auth",
		RouteRule: "PathPrefix(`/api/`)",
		Priority:  100,
		AuthRule:  "True()",
	}

	// Soft-auth deliberately lets unauthenticated requests reach the upstream
	// service. Only the identity headers are blanked, so that they cannot be
	// impersonated by the caller.
	req := newHTTPRequest("GET", "http://example.com/api/v2/thing")
	res, _ := doHttpRequest(req, nil)
	assert.Equal(200, res.StatusCode, "soft-auth should pass unauthenticated requests through")
	assert.Equal([]string{""}, res.Header["X-Forwarded-User"],
		"soft-auth should blank the user header for unauthenticated requests")

	// A valid cookie still populates the header.
	req = newHTTPRequest("GET", "http://example.com/api/v2/thing")
	c, err := MakeCookie(req, m{"email": "test@example.com"})
	assert.NoError(err)

	res, _ = doHttpRequest(req, c)
	assert.Equal(200, res.StatusCode, "soft-auth should allow authenticated requests")
	assert.Equal([]string{"test@example.com"}, res.Header["X-Forwarded-User"],
		"soft-auth should pass the user through when authenticated")
}

func TestServerAuthNoRedirectHandler(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	config.Rules["api"] = &Rule{
		Action:    "auth-no-redirect",
		RouteRule: "PathPrefix(`/api/`)",
		Priority:  100,
		AuthRule:  "True()",
	}

	// Unauthenticated requests must be denied outright, never redirected and
	// never passed through.
	req := newHTTPRequest("GET", "http://example.com/api/v2/thing")
	res, _ := doHttpRequest(req, nil)
	assert.Equal(401, res.StatusCode, "unauthenticated request should be denied, not redirected")
	assert.Empty(res.Header.Get("Location"), "denied request should not carry a redirect")

	// The default rule still redirects, so the two modes coexist.
	req = newHTTPRequest("GET", "http://example.com/page")
	res, _ = doHttpRequest(req, nil)
	assert.Equal(303, res.StatusCode, "routes outside the rule should still redirect")

	// A valid cookie is accepted exactly as it is under "auth".
	req = newHTTPRequest("GET", "http://example.com/api/v2/thing")
	c, err := MakeCookie(req, m{"email": "test@example.com"})
	assert.NoError(err)

	res, _ = doHttpRequest(req, c)
	assert.Equal(200, res.StatusCode, "valid request should be allowed")
	assert.Equal([]string{"test@example.com"}, res.Header["X-Forwarded-User"],
		"valid request should pass the user through")

	// An authenticated user who fails the auth-rule is denied, not redirected.
	config.Rules["api"].AuthRule = "Regexp(`email`, `^.+@test.com$`)"

	req = newHTTPRequest("GET", "http://example.com/api/v2/thing")
	c, err = MakeCookie(req, m{"email": "test@example.com"})
	assert.NoError(err)

	res, _ = doHttpRequest(req, c)
	assert.Equal(401, res.StatusCode, "request failing the auth rule should be denied")
	assert.Empty(res.Header.Get("Location"), "denied request should not carry a redirect")
}

func TestServerAuthNoRedirectPreservesCSRFCookie(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	config.Rules["api"] = &Rule{
		Action:    "auth-no-redirect",
		RouteRule: "PathPrefix(`/api/`)",
		Priority:  100,
		AuthRule:  "True()",
	}

	// A background request hitting an "auth" route mid-login, once enough CSRF
	// cookies of abandoned flows have accumulated since the login started,
	// clears the CSRF cookie of the in-flight login (authRedirect purges the
	// oldest CSRF cookies past maxCSRFCookies). "auth-no-redirect" must never
	// do that, or it would break an interactive login happening in another tab
	// of the same browser.
	nonce, _ := Nonce()
	inFlight := MakeCSRFCookie(newHTTPRequest("GET", "http://example.com/"), nonce)

	req := newHTTPRequest("GET", "http://example.com/api/v2/thing")
	addCSRFCookies(req, maxCSRFCookies)
	res, _ := doHttpRequest(req, inFlight)

	assert.Equal(401, res.StatusCode, "unauthenticated request should be denied")
	for _, c := range res.Cookies() {
		assert.NotContains(c.Name, config.CSRFCookieName,
			"auth-no-redirect must not touch CSRF cookies of an in-flight login")
	}

	// Contrast: the redirecting "auth" mode does clear it, the oldest CSRF
	// cookie once maxCSRFCookies more have accumulated after it.
	config.Rules["api"].Action = "auth"

	req = newHTTPRequest("GET", "http://example.com/api/v2/thing")
	req.AddCookie(&http.Cookie{Name: inFlight.Name, Value: inFlight.Value})
	addCSRFCookies(req, maxCSRFCookies)
	res, _ = doHttpRequest(req, nil)

	assert.Equal(303, res.StatusCode, "auth mode should redirect")
	var cleared bool
	for _, c := range res.Cookies() {
		if c.Name == inFlight.Name && c.Value == "" {
			cleared = true
		}
	}
	assert.True(cleared, "auth mode clears the in-flight CSRF cookie; this is what auth-no-redirect avoids")
}

func TestServerAuthHandlerMissingInfoField(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()
	config.Rules["default"].AuthRule = "Regexp(`email`, `^.+@example.com$`)"

	// A token issued before a field was added to "info-fields" does not carry
	// it. Positive predicates referencing it, In and Regexp, fail closed;
	// negated ones evaluate true instead, see
	// TestServerAuthHandlerMissingInfoFieldNegatedRule
	req := newHTTPRequest("GET", "http://example.com/foo")
	c, err := MakeCookie(req, m{"name": "test"})
	assert.NoError(err)

	res, _ := doHttpRequest(req, c)
	assert.Equal(401, res.StatusCode, "token missing a referenced field should not be authorised")
}

func TestServerAuthHandlerMissingInfoFieldNegatedRule(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()
	config.Rules["default"].AuthRule = "!In(`email`, `banned@example.com`)"

	// Known and documented: a predicate reports an absent field as no match,
	// so negating it matches, and a token that does not carry the field passes
	// a negated rule. A deny-list written as a negated predicate only holds for
	// tokens that carry the field it names.
	req := newHTTPRequest("GET", "http://example.com/foo")
	c, err := MakeCookie(req, m{"name": "test"})
	assert.NoError(err)

	res, _ := doHttpRequest(req, c)
	assert.Equal(200, res.StatusCode, "negated rule over a missing field evaluates true")
}

func TestServerAuthHandlerMultipleCookies_validSecond(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	// When the first cookie is invalid but the second is valid,
	// the request should still be allowed (auth host mode with overlapping domains)
	req := newHTTPRequest("GET", "http://example.com/foo")
	validCookie, err := MakeCookie(req, m{"email": "test@example.com"})
	assert.NoError(err)

	invalidCookie := &http.Cookie{Name: authCookieName(req), Value: "invalid.token.value"}

	// Add invalid cookie first, then valid cookie
	req.Header.Add("Cookie", invalidCookie.String())
	req.Header.Add("Cookie", validCookie.String())

	res, _ := doHttpRequest(req, nil)
	assert.Equal(200, res.StatusCode, "request with valid second cookie should be allowed")

	users := res.Header["X-Forwarded-User"]
	assert.Len(users, 1, "valid request should have X-Forwarded-User header")
	assert.Equal([]string{"test@example.com"}, users, "X-Forwarded-User header should match user")
}

func TestServerAuthHandlerMultipleCookies_allInvalid(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	// When all cookies are invalid, the request should be rejected
	req := newHTTPRequest("GET", "http://example.com/foo")

	invalidCookie1 := &http.Cookie{Name: authCookieName(req), Value: "invalid.token.one"}
	invalidCookie2 := &http.Cookie{Name: authCookieName(req), Value: "invalid.token.two"}

	req.Header.Add("Cookie", invalidCookie1.String())
	req.Header.Add("Cookie", invalidCookie2.String())

	res, _ := doHttpRequest(req, nil)
	assert.Equal(303, res.StatusCode, "request with all invalid cookies should be redirected")
}

func TestGetCookiesByName(t *testing.T) {
	assert := assert.New(t)

	req := httptest.NewRequest("GET", "http://example.com", nil)
	req.Header.Add("Cookie", (&http.Cookie{Name: "target", Value: "first"}).String())
	req.Header.Add("Cookie", (&http.Cookie{Name: "other", Value: "ignore"}).String())
	req.Header.Add("Cookie", (&http.Cookie{Name: "target", Value: "second"}).String())

	cookies := getCookiesByName(req, "target")
	assert.Len(cookies, 2, "should return all cookies matching the name")
	assert.Equal("first", cookies[0].Value)
	assert.Equal("second", cookies[1].Value)

	// No match
	cookies = getCookiesByName(req, "nonexistent")
	assert.Len(cookies, 0, "should return empty slice for no match")
}

func TestServerAuthHandlerTrustedIP_trusted(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	// Should allow valid request email
	req := newHTTPRequest("GET", "http://example.com/foo")
	req.Header.Set("X-Forwarded-For", "127.0.0.2")

	res, _ := doHttpRequest(req, nil)
	assert.Equal(200, res.StatusCode, "trusted ip should be allowed")
}

func TestServerAuthHandlerTrustedIP_trustedIPv6(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()
	config.TrustedIPAddresses = []string{"2001:db8::1"}
	require.NoError(t, config.parseTrustedNetworks())

	// A single trusted IPv6 address should be allowed, and only that address
	req := newHTTPRequest("GET", "http://example.com/foo")
	req.Header.Set("X-Forwarded-For", "2001:db8::1")
	res, _ := doHttpRequest(req, nil)
	assert.Equal(200, res.StatusCode, "trusted ipv6 address should be allowed")

	req = newHTTPRequest("GET", "http://example.com/foo")
	req.Header.Set("X-Forwarded-For", "2001:db8::2")
	res, _ = doHttpRequest(req, nil)
	assert.Equal(303, res.StatusCode, "untrusted ipv6 address should not be allowed")
}

func TestServerAuthHandlerTrustedIP_notTrusted(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	// Should allow valid request email
	req := newHTTPRequest("GET", "http://example.com/foo")
	req.Header.Set("X-Forwarded-For", "127.0.0.1")

	res, _ := doHttpRequest(req, nil)
	assert.Equal(303, res.StatusCode, "untrusted ip should not be allowed")
}

func TestServerAuthHandlerTrustedIP_repeatedHeaderTrustedFirst(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	var hook *test.Hook
	log, hook = test.NewNullLogger()

	// The right-most address across all header lines is the one checked, not
	// the right-most of the first line, which the client may have written
	req := newHTTPRequest("GET", "http://example.com/foo")
	req.Header.Del("X-Forwarded-For")
	req.Header.Add("X-Forwarded-For", "10.0.0.1, 127.0.0.2")
	req.Header.Add("X-Forwarded-For", "10.0.0.3, 127.0.0.1")

	res, _ := doHttpRequest(req, nil)
	assert.Equal(303, res.StatusCode, "trusted ip on an earlier header line should not be allowed")

	// The logged source should show every header line, not the first only
	require.NotEmpty(t, hook.AllEntries())
	assert.Equal("10.0.0.1, 127.0.0.2, 10.0.0.3, 127.0.0.1", hook.LastEntry().Data["source_ip"])
}

func TestServerAuthHandlerTrustedIP_repeatedHeaderTrustedLast(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	// The right-most address across all header lines is the one checked
	req := newHTTPRequest("GET", "http://example.com/foo")
	req.Header.Del("X-Forwarded-For")
	req.Header.Add("X-Forwarded-For", "10.0.0.3, 127.0.0.1")
	req.Header.Add("X-Forwarded-For", "10.0.0.1, 127.0.0.2")

	res, _ := doHttpRequest(req, nil)
	assert.Equal(200, res.StatusCode, "trusted ip at the end of the last header line should be allowed")
}

func TestServerAuthHandlerTrustedIP_trustedNotLast(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	// Only the right-most address is checked, wherever else a trusted one is
	req := newHTTPRequest("GET", "http://example.com/foo")
	req.Header.Set("X-Forwarded-For", "10.0.0.1, 127.0.0.2, 127.0.0.1")

	res, _ := doHttpRequest(req, nil)
	assert.Equal(303, res.StatusCode, "trusted ip before the right-most one should not be allowed")
}

func TestServerAuthHandlerTrustedIP_invalidAddress(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	// Should allow valid request email
	req := newHTTPRequest("GET", "http://example.com/foo")
	req.Header.Set("X-Forwarded-For", "127.0")

	res, _ := doHttpRequest(req, nil)
	assert.Equal(303, res.StatusCode, "invalid ip should not be allowed")
}

func TestServerAuthRedirectClearsOnlyCSRFCookies(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	// Once the purge threshold is passed, only cookies named like our own CSRF
	// cookies should be cleared, not unrelated cookies that happen to contain
	// the configured name, nor ones that merely share its prefix, nor ones
	// planted under the name without the __Host- prefix
	// The foreign cookies come first, so that counted as csrf cookies they
	// would be the oldest, and cleared.
	req := newHTTPRequest("GET", "http://example.com/foo")
	foreign := []*http.Cookie{
		{Name: "third_party" + config.CSRFCookieName, Value: "keep"},
		{Name: config.CSRFCookieName + "_session", Value: "keep"},
		{Name: config.CSRFCookieName + "_abcdef", Value: "keep"},
	}
	for _, c := range foreign {
		req.AddCookie(c)
	}
	stale := make([]*http.Cookie, maxCSRFCookies+1)
	for i := range stale {
		nonce := fmt.Sprintf("%06d%026d", i, 0)
		stale[i] = &http.Cookie{Name: csrfCookieName(req, nonce), Value: "stale"}
		req.AddCookie(stale[i])
	}

	res, _ := doHttpRequest(req, nil)
	require.Equal(t, 303, res.StatusCode, "request without auth cookie should be redirected")

	cleared, _ := splitCSRFCookies(req, res)
	clearedNames := lo.Map(cleared, func(c *http.Cookie, _ int) string { return c.Name })
	assert.Equal([]string{stale[0].Name}, clearedNames, "only the oldest csrf cookie should be cleared")
	touched := lo.Map(res.Cookies(), func(c *http.Cookie, _ int) string { return c.Name })
	for _, c := range foreign {
		assert.NotContains(touched, c.Name, "unrelated cookie should not be touched")
	}
}

func TestServerAuthCallback(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)
	initTestConfig()

	// Setup OAuth server, which redeems the code only for the PKCE verifier
	// derived from the nonce of the flow
	nonce := "12345678901234567890123456789012"
	server, serverURL := NewOAuthServer(t, DeriveFlowParams(config.secretBytes, nonce).PKCEVerifier)
	defer server.Close()
	config.Providers.Google.TokenURL = &url.URL{
		Scheme: serverURL.Scheme,
		Host:   serverURL.Host,
		Path:   "/token",
	}
	config.Providers.Google.UserURL = &url.URL{
		Scheme: serverURL.Scheme,
		Host:   serverURL.Host,
		Path:   "/userinfo",
	}

	// Should pass auth response request to callback
	req := newHTTPRequest("GET", "http://example.com/_oauth")
	res, _ := doHttpRequest(req, nil)
	assert.Equal(401, res.StatusCode, "auth callback without cookie shouldn't be authorised")

	// Should catch invalid csrf cookie
	state := MakeState("http://example.com", &config.Providers.Google, nonce)
	req = newHTTPRequest("GET", "http://example.com/_oauth?state="+url.QueryEscape(state))
	c := MakeCSRFCookie(req, "nononononononononononononononono")
	c.Name = csrfCookieName(req, state)
	res, _ = doHttpRequest(req, c)
	assert.Equal(401, res.StatusCode, "auth callback with invalid cookie shouldn't be authorised")

	// Should catch a csrf cookie that holds the start of the state, rather
	// than the nonce it was made from
	req = newHTTPRequest("GET", "http://example.com/_oauth?state="+url.QueryEscape(state))
	res, _ = doHttpRequest(req, &http.Cookie{Name: csrfCookieName(req, state), Value: state[:32]})
	assert.Equal(401, res.StatusCode, "auth callback with a csrf cookie copied from the state shouldn't be authorised")

	// Should catch invalid provider cookie
	req = newHTTPRequest("GET", "http://example.com/_oauth?state="+stateToken(nonce)+":invalid:http://example.com")
	c = MakeCSRFCookie(req, nonce)
	res, _ = doHttpRequest(req, c)
	assert.Equal(401, res.StatusCode, "auth callback with invalid provider shouldn't be authorised")

	// Should redirect valid request. Google sends no ID token, so there is no
	// OIDC nonce to check, and the PKCE verifier alone binds the code.
	req = newHTTPRequest("GET", "http://example.com/_oauth?state="+url.QueryEscape(state))
	c = MakeCSRFCookie(req, nonce)
	res, _ = doHttpRequest(req, c)
	require.Equal(303, res.StatusCode, "valid auth callback should be allowed")

	fwd, _ := res.Location()
	assert.Equal("http", fwd.Scheme, "valid request should be redirected to return url")
	assert.Equal("example.com", fwd.Host, "valid request should be redirected to return url")
	assert.Equal("", fwd.Path, "valid request should be redirected to return url")

	// The csrf cookie should be cleared, and the auth cookie set host-only
	// under the __Host- prefixed name
	var clearedCSRF, auth *http.Cookie
	for _, rc := range res.Cookies() {
		switch rc.Name {
		case c.Name:
			clearedCSRF = rc
		case "__Host-_forward_auth":
			auth = rc
		}
	}
	if assert.NotNil(clearedCSRF, "csrf cookie should be cleared") {
		assert.Equal("", clearedCSRF.Value)
		assert.Equal("", clearedCSRF.Domain)
	}
	if assert.NotNil(auth, "auth cookie should be set") {
		assert.NotEmpty(auth.Value)
		assert.Equal("", auth.Domain)
		assert.True(auth.Secure)
	}
}

func TestServerAuthCallbackRejectsUnprefixedCSRFCookie(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	// Setup OAuth server
	nonce := "12345678901234567890123456789012"
	server, serverURL := NewOAuthServer(t, DeriveFlowParams(config.secretBytes, nonce).PKCEVerifier)
	defer server.Close()
	config.Providers.Google.TokenURL = &url.URL{
		Scheme: serverURL.Scheme,
		Host:   serverURL.Host,
		Path:   "/token",
	}
	config.Providers.Google.UserURL = &url.URL{
		Scheme: serverURL.Scheme,
		Host:   serverURL.Host,
		Path:   "/userinfo",
	}

	// Login CSRF: a sibling host plants a csrf cookie matching the state of a
	// login of its own, then sends the user to the callback with that state.
	// Where the csrf cookie is host-only, only the __Host- prefixed name, which
	// it cannot set, is accepted.
	state := MakeState("http://example.com", &config.Providers.Google, nonce)
	req := newHTTPRequest("GET", "http://example.com/_oauth?state="+url.QueryEscape(state))
	planted := &http.Cookie{Name: config.CSRFCookieName + "_" + stateToken(nonce)[:6], Value: nonce}
	res, _ := doHttpRequest(req, planted)
	assert.Equal(401, res.StatusCode, "auth callback with a plain-named csrf cookie shouldn't be authorised")
	for _, c := range res.Cookies() {
		assert.NotEqual(authCookieName(req), c.Name, "no auth cookie should be set")
	}

	// The same cookie under the prefixed name completes the login
	req = newHTTPRequest("GET", "http://example.com/_oauth?state="+url.QueryEscape(state))
	res, _ = doHttpRequest(req, &http.Cookie{Name: csrfCookieName(req, stateToken(nonce)), Value: nonce})
	assert.True(res.StatusCode >= 300 && res.StatusCode < 400,
		"auth callback with the prefixed csrf cookie should be allowed, got %d", res.StatusCode)
}

func TestServerCSRFRoundTrip(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)
	initTestConfig()

	// An unauthenticated request is redirected to the provider, with a csrf
	// cookie that only this host can have set
	req := newHTTPRequest("GET", "https://app.example.com/foo")
	res, _ := doHttpRequest(req, nil)
	require.True(res.StatusCode >= 300 && res.StatusCode < 400,
		"unauthenticated request should be redirected, got %d", res.StatusCode)

	var csrf *http.Cookie
	for _, c := range res.Cookies() {
		if isCSRFCookie(req, c.Name) {
			csrf = c
		}
	}
	require.NotNil(csrf, "a csrf cookie should be set")
	assert.True(strings.HasPrefix(csrf.Name, "__Host-"), "csrf cookie %s should carry the __Host- prefix", csrf.Name)
	assert.Equal("", csrf.Domain)
	assert.True(csrf.Secure)

	fwd, err := res.Location()
	require.NoError(err)
	state := fwd.Query().Get("state")
	require.NotEmpty(state)

	// The provider redeems the code only for the verifier of the challenge it
	// was sent, which the callback derives again from the csrf cookie
	verifier := DeriveFlowParams(config.secretBytes, csrf.Value).PKCEVerifier
	require.Equal(oauth2.S256ChallengeFromVerifier(verifier), fwd.Query().Get("code_challenge"))
	server, serverURL := NewOAuthServer(t, verifier)
	defer server.Close()
	config.Providers.Google.TokenURL = &url.URL{
		Scheme: serverURL.Scheme,
		Host:   serverURL.Host,
		Path:   "/token",
	}
	config.Providers.Google.UserURL = &url.URL{
		Scheme: serverURL.Scheme,
		Host:   serverURL.Host,
		Path:   "/userinfo",
	}

	// The provider sends the user back to the callback with the state, and the
	// browser sends the csrf cookie along
	req = newHTTPRequest("GET", "https://app.example.com/_oauth?code=123&state="+url.QueryEscape(state))
	res, _ = doHttpRequest(req, &http.Cookie{Name: csrf.Name, Value: csrf.Value})
	require.True(res.StatusCode >= 300 && res.StatusCode < 400,
		"auth callback should redirect, got %d", res.StatusCode)

	fwd, err = res.Location()
	require.NoError(err)
	assert.Equal("https://app.example.com/foo", fwd.String(), "callback should redirect to the original url")

	var clearedCSRF, auth *http.Cookie
	for _, c := range res.Cookies() {
		switch c.Name {
		case csrf.Name:
			clearedCSRF = c
		case "__Host-_forward_auth":
			auth = c
		}
	}
	if assert.NotNil(clearedCSRF, "csrf cookie should be cleared") {
		assert.Equal("", clearedCSRF.Value)
		assert.True(clearedCSRF.Expires.Before(time.Now()), "csrf cookie should have expired")
	}
	require.NotNil(auth, "auth cookie should be set under the __Host- prefixed name")
	assert.Equal("", auth.Domain)
	assert.True(auth.Secure)

	// The auth cookie authenticates the next request
	req = newHTTPRequest("GET", "https://app.example.com/foo")
	res, _ = doHttpRequest(req, &http.Cookie{Name: auth.Name, Value: auth.Value})
	assert.Equal(200, res.StatusCode, "the auth cookie should authenticate")
	assert.Equal([]string{"example@example.com"}, res.Header["X-Forwarded-User"])
}

func TestServerAuthCallbackExchangeFailure(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	// Setup OAuth server
	server, serverURL := NewFailingOAuthServer(t)
	defer server.Close()
	config.Providers.Google.TokenURL = &url.URL{
		Scheme: serverURL.Scheme,
		Host:   serverURL.Host,
		Path:   "/token",
	}
	config.Providers.Google.UserURL = &url.URL{
		Scheme: serverURL.Scheme,
		Host:   serverURL.Host,
		Path:   "/userinfo",
	}

	// Should handle failed code exchange
	req, c := newCallbackRequest("http://example.com/_oauth", "12345678901234567890123456789012", "http://example.com")
	res, _ := doHttpRequest(req, c)
	assert.Equal(503, res.StatusCode, "auth callback should handle failed code exchange")
}

func TestServerAuthCallbackUserFailure(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	// Setup OAuth server
	server, serverURL := NewOAuthServer(t, DeriveFlowParams(config.secretBytes, "12345678901234567890123456789012").PKCEVerifier)
	defer server.Close()
	config.Providers.Google.TokenURL = &url.URL{
		Scheme: serverURL.Scheme,
		Host:   serverURL.Host,
		Path:   "/token",
	}
	serverFail, serverFailURL := NewFailingOAuthServer(t)
	defer serverFail.Close()
	config.Providers.Google.UserURL = &url.URL{
		Scheme: serverFailURL.Scheme,
		Host:   serverFailURL.Host,
		Path:   "/userinfo",
	}

	// Should handle failed user request
	req, c := newCallbackRequest("http://example.com/_oauth", "12345678901234567890123456789012", "http://example.com")
	res, _ := doHttpRequest(req, c)
	assert.Equal(503, res.StatusCode, "auth callback should handle failed user request")
}

func TestServerAuthCallbackCookieFailure(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	var hook *test.Hook
	log, hook = test.NewNullLogger()

	// Setup OAuth server
	server, serverURL := NewOAuthServer(t, DeriveFlowParams(config.secretBytes, "12345678901234567890123456789012").PKCEVerifier)
	defer server.Close()
	config.Providers.Google.TokenURL = &url.URL{
		Scheme: serverURL.Scheme,
		Host:   serverURL.Host,
		Path:   "/token",
	}
	config.Providers.Google.UserURL = &url.URL{
		Scheme: serverURL.Scheme,
		Host:   serverURL.Host,
		Path:   "/userinfo",
	}

	// No userinfo from the provider can make the real MakeCookie fail, since
	// LimitFields reduces it to strings, so fail it at the seam instead
	orig := makeCookie
	t.Cleanup(func() { makeCookie = orig })
	makeCookie = func(*http.Request, any) (*http.Cookie, error) {
		return nil, fmt.Errorf("signing failed")
	}

	// Should stop at the error, without setting a cookie or redirecting
	req, c := newCallbackRequest("http://example.com/_oauth", "12345678901234567890123456789012", "http://example.com")
	res, body := doHttpRequest(req, c)
	assert.Equal(500, res.StatusCode, "auth callback should handle failure to make the cookie")
	assert.Equal("Internal server error\n", body)
	assert.Empty(res.Header.Get("Location"), "auth callback should not redirect without a cookie")
	for _, rc := range res.Cookies() {
		assert.NotEqual(authCookieName(req), rc.Name, "auth callback should not set an auth cookie")
	}

	// The CSRF cookie is cleared before the cookie is made, and should still be
	cleared, set := splitCSRFCookies(req, res)
	clearedNames := lo.Map(cleared, func(rc *http.Cookie, _ int) string { return rc.Name })
	assert.Equal([]string{c.Name}, clearedNames, "auth callback should still clear the csrf cookie")
	assert.Empty(set, "auth callback should not set a csrf cookie")

	messages := lo.Map(hook.AllEntries(), func(e *logrus.Entry, _ int) string { return e.Message })
	assert.Contains(messages, "Error making cookie")
	assert.NotContains(messages, "Successfully generated auth cookie, redirecting user.",
		"the handler should return after the error, not carry on as if it had succeeded")
}

func TestServerAuthCallbackRetriesWithoutPrompt(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)
	initTestConfig()
	config.Providers.Google.Prompt = "none"

	// The first redirect to the provider carries the configured prompt
	req := newHTTPRequest("GET", "https://app.example.com/foo")
	res, _ := doHttpRequest(req, nil)
	require.Equal(303, res.StatusCode, "unauthenticated request should be redirected")
	fwd := lo.Must(res.Location())
	assert.Equal("none", fwd.Query().Get("prompt"), "the first login should carry the configured prompt")

	// A provider that cannot satisfy it answers login_required, and the
	// callback starts over without the prompt, which would otherwise fail the
	// same way, in a loop
	req, c := newCallbackRequest("https://app.example.com/_oauth", "12345678901234567890123456789012", "https://app.example.com/foo")
	req.URL.RawQuery += "&error=login_required"
	req.Header.Set("X-Forwarded-Uri", req.URL.RequestURI())
	res, _ = doHttpRequest(req, c)
	require.Equal(303, res.StatusCode, "the callback should redirect to the provider again")

	fwd = lo.Must(res.Location())
	assert.Equal("accounts.google.com", fwd.Host, "the callback should redirect to the provider again")
	assert.NotContains(fwd.Query(), "prompt", "the retry should not carry the prompt")
	parts := strings.SplitN(fwd.Query().Get("state"), ":", 3)
	require.Len(parts, 3)
	assert.Equal("https://app.example.com/foo", parts[2], "the retry should return to the same url")

	// The retry is a login flow of its own, with a csrf cookie of its own
	cleared, set := splitCSRFCookies(req, res)
	assert.Equal([]string{c.Name}, lo.Map(cleared, func(rc *http.Cookie, _ int) string { return rc.Name }),
		"the csrf cookie of the failed flow should be cleared")
	require.Len(set, 1, "the retry should set a csrf cookie")
	assert.NotEqual(c.Value, set[0].Value, "the retry should have a fresh nonce")
	assert.True(strings.HasPrefix(fwd.Query().Get("state"), stateToken(set[0].Value)+":"),
		"the state of the retry should match its csrf cookie")

	// And so a PKCE challenge of its own, derived from its csrf cookie
	challenge := func(nonce string) string {
		return oauth2.S256ChallengeFromVerifier(DeriveFlowParams(config.secretBytes, nonce).PKCEVerifier)
	}
	assert.Equal(challenge(set[0].Value), fwd.Query().Get("code_challenge"),
		"the retry should carry the challenge derived from its csrf cookie")
	assert.NotEqual(challenge(c.Value), fwd.Query().Get("code_challenge"),
		"the retry should not carry the challenge of the failed flow")
}

func TestServerAuthCallbackPKCE(t *testing.T) {
	const victim = "12345678901234567890123456789012"
	const attacker = "abcdefabcdefabcdefabcdefabcdefab"

	for _, tc := range []struct {
		name string
		// pkce is the "pkce" option of the Google provider
		pkce bool
		// issuedFor is the nonce of the flow the provider issued the code for,
		// that is the one whose verifier it redeems the code for
		issuedFor string
		// nonce is that of the flow of the callback
		nonce    string
		wantCode int
	}{
		{name: "code of the flow", pkce: true, issuedFor: victim, nonce: victim, wantCode: 303},
		// The code of another flow, replayed with the state and csrf cookie of
		// a flow of the attacker's own, which the callback accepts, is sent
		// with the wrong verifier, and the provider refuses it
		{name: "code of another flow", pkce: true, issuedFor: victim, nonce: attacker, wantCode: 503},
		// Without PKCE no verifier is sent, which a provider that never got a
		// challenge accepts
		{name: "pkce off", pkce: false, nonce: victim, wantCode: 303},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert := assert.New(t)
			initTestConfig()
			config.Providers.Google.PKCE = tc.pkce

			var wantVerifier string
			if tc.issuedFor != "" {
				wantVerifier = DeriveFlowParams(config.secretBytes, tc.issuedFor).PKCEVerifier
			}
			server, serverURL := NewOAuthServer(t, wantVerifier)
			defer server.Close()
			config.Providers.Google.TokenURL = serverURL.JoinPath("/token")
			config.Providers.Google.UserURL = serverURL.JoinPath("/userinfo")

			req, c := newCallbackRequest("https://app.example.com/_oauth", tc.nonce, "https://app.example.com/foo")
			res, _ := doHttpRequest(req, c)
			assert.Equal(tc.wantCode, res.StatusCode)

			var auth bool
			for _, rc := range res.Cookies() {
				auth = auth || rc.Name == authCookieName(req)
			}
			assert.Equal(tc.wantCode == 303, auth, "an auth cookie should be set only on success")
		})
	}
}

func TestServerAuthCallbackOIDC(t *testing.T) {
	// The OIDC test server of the provider package is not importable from
	// here, so oidcTestProvider stands in for it
	newOIDC := func(t *testing.T, pkce bool) *oidcTestProvider {
		initTestConfig()
		op := newOIDCTestProvider(t)
		config.Provider = "oidc"
		config.Providers.OIDC.IssuerURL = op.url
		config.Providers.OIDC.ClientID = "id"
		config.Providers.OIDC.ClientSecret = "secret"
		config.Providers.OIDC.PKCE = pkce
		require.NoError(t, config.Providers.OIDC.Setup())
		return op
	}

	// login starts a login flow, and has the provider issue code for its
	// authorization request. It returns the csrf cookie the flow sets and its
	// state.
	login := func(t *testing.T, op *oidcTestProvider, code string) (csrf *http.Cookie, state string) {
		req := newHTTPRequest("GET", "https://app.example.com/foo")
		res, _ := doHttpRequest(req, nil)
		require.Equal(t, 303, res.StatusCode, "unauthenticated request should be redirected")
		fwd := lo.Must(res.Location())
		require.True(t, strings.HasPrefix(fwd.String(), op.url+"/auth?"), "unauthenticated request should be redirected to the provider")
		op.authorize(code, fwd.Query())
		return csrfCookieFrom(t, req, res), fwd.Query().Get("state")
	}

	// callback sends the user back to the callback with the given code
	callback := func(csrf *http.Cookie, state, code string) (*http.Request, *http.Response) {
		req := newHTTPRequest("GET", "https://app.example.com/_oauth?code="+code+"&state="+url.QueryEscape(state))
		res, _ := doHttpRequest(req, &http.Cookie{Name: csrf.Name, Value: csrf.Value})
		return req, res
	}

	// authCookieSet reports whether res, the response to req, sets an auth
	// cookie
	authCookieSet := func(req *http.Request, res *http.Response) bool {
		return lo.ContainsBy(res.Cookies(), func(c *http.Cookie) bool { return c.Name == authCookieName(req) && c.Value != "" })
	}

	for _, pkce := range []bool{true, false} {
		t.Run(fmt.Sprintf("code of the flow, pkce %v", pkce), func(t *testing.T) {
			assert := assert.New(t)
			op := newOIDC(t, pkce)

			csrf, state := login(t, op, "code")
			flow := DeriveFlowParams(config.secretBytes, csrf.Value)
			auth := op.request("code")
			assert.Equal(flow.Nonce, auth.Get("nonce"), "the login URL should carry the OIDC nonce derived from the csrf cookie")
			if pkce {
				assert.Equal(oauth2.S256ChallengeFromVerifier(flow.PKCEVerifier), auth.Get("code_challenge"),
					"the login URL should carry the PKCE challenge derived from the csrf cookie")
			} else {
				assert.Empty(auth.Get("code_challenge"), "the login URL should carry no PKCE challenge")
			}

			req, res := callback(csrf, state, "code")
			assert.Equal(303, res.StatusCode, "the callback should accept the code and ID token of its flow")
			assert.True(authCookieSet(req, res), "an auth cookie should be set")
		})
	}

	// The victim's login gets a code that the attacker obtains unredeemed, and
	// replays with a login flow of the attacker's own, whose state and csrf
	// cookie the callback accepts
	replay := func(t *testing.T, op *oidcTestProvider) (*http.Request, *http.Response) {
		victimCSRF, _ := login(t, op, "victim-code")
		csrf, state := login(t, op, "attacker-code")
		require.NotEqual(t, victimCSRF.Value, csrf.Value)
		return callback(csrf, state, "victim-code")
	}

	t.Run("code of another flow, pkce", func(t *testing.T) {
		assert := assert.New(t)
		op := newOIDC(t, true)

		// The provider refuses the code, sent with the verifier of the
		// attacker's flow rather than that of the victim's
		req, res := replay(t, op)
		assert.Equal(503, res.StatusCode, "the provider should refuse the code of another flow")
		assert.False(authCookieSet(req, res), "no auth cookie should be set")
	})

	t.Run("code of another flow, no pkce", func(t *testing.T) {
		assert := assert.New(t)
		op := newOIDC(t, false)

		var hook *test.Hook
		log, hook = test.NewNullLogger()

		// Without PKCE, or with a provider that ignores it, the code is
		// redeemed, but the ID token carries the nonce of the victim's flow,
		// and the callback refuses it
		req, res := replay(t, op)
		assert.Equal(401, res.StatusCode, "the callback should refuse the ID token of another flow")
		assert.False(authCookieSet(req, res), "no auth cookie should be set")

		entry, ok := lo.Last(hook.AllEntries())
		require.True(t, ok, "the refusal should be logged")
		assert.Equal(logrus.WarnLevel, entry.Level)
		assert.Equal("ID token does not belong to the login flow", entry.Message)
		if err, ok := entry.Data["error"].(error); assert.True(ok, "the error should be logged") {
			assert.ErrorIs(err, provider.ErrNonceMismatch)
		}
	})
}

func TestServerAuthFlowSecretsStayOutOfLogs(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)
	initTestConfig()

	// Everything is logged, Debug and Trace included
	var hook *test.Hook
	log, hook = test.NewNullLogger()
	log.SetLevel(logrus.TraceLevel)

	// The nonce of a login flow, which the csrf cookie holds, and the PKCE
	// verifier derived from it are what bind the flow to the browser that
	// started it, and are worth nothing once they leak. secrets collects those
	// of every flow below, and responses every response, to check at the end.
	var secrets []string
	addSecrets := func(nonce string) {
		secrets = append(secrets, nonce, DeriveFlowParams(config.secretBytes, nonce).PKCEVerifier)
	}
	var responses []*http.Response
	do := func(req *http.Request, c *http.Cookie) *http.Response {
		res, body := doHttpRequest(req, c)
		res.Body = io.NopCloser(strings.NewReader(body))
		responses = append(responses, res)
		return res
	}

	// The redirect to the provider
	req := newHTTPRequest("GET", "https://app.example.com/foo")
	res := do(req, nil)
	require.Equal(303, res.StatusCode, "unauthenticated request should be redirected")
	redirected := csrfCookieFrom(t, req, res)
	addSecrets(redirected.Value)

	// A successful callback
	const nonce = "12345678901234567890123456789012"
	addSecrets(nonce)
	server, serverURL := NewOAuthServer(t, DeriveFlowParams(config.secretBytes, nonce).PKCEVerifier)
	defer server.Close()
	config.Providers.Google.TokenURL = serverURL.JoinPath("/token")
	config.Providers.Google.UserURL = serverURL.JoinPath("/userinfo")
	req, c := newCallbackRequest("https://app.example.com/_oauth", nonce, "https://app.example.com/foo")
	req.URL.RawQuery += "&code=123"
	req.Header.Set("X-Forwarded-Uri", req.URL.RequestURI())
	res = do(req, c)
	require.Equal(303, res.StatusCode, "the callback should succeed")

	// A callback whose code exchange fails, the provider refusing the
	// verifier, which is not the one the code was issued for
	const other = "abcdefabcdefabcdefabcdefabcdefab"
	addSecrets(other)
	req, c = newCallbackRequest("https://app.example.com/_oauth", other, "https://app.example.com/foo")
	res = do(req, c)
	require.Equal(503, res.StatusCode, "the code exchange should fail")

	// A callback whose csrf cookie does not match the state: found under the
	// name of the flow of the state, it holds the nonce of another flow
	const mismatched = "fedcbafedcbafedcbafedcbafedcbafe"
	addSecrets(mismatched)
	req, _ = newCallbackRequest("https://app.example.com/_oauth", nonce, "https://app.example.com/foo")
	res = do(req, &http.Cookie{Name: csrfCookieName(req, stateToken(nonce)), Value: mismatched})
	require.Equal(401, res.StatusCode, "the csrf cookie should not match the state")

	// No log entry carries any of the secrets, in its message or its fields
	entries := hook.AllEntries()
	require.NotEmpty(entries)
	assert.True(lo.ContainsBy(entries, func(e *logrus.Entry) bool { return e.Data["login_url"] != nil }),
		"the login URL should have been logged, for the check to mean something")
	assert.True(lo.ContainsBy(entries, func(e *logrus.Entry) bool { return e.Message == "Error validating csrf cookie" }),
		"the csrf mismatch should have been logged, for the check to mean something")
	for _, e := range entries {
		for _, secret := range secrets {
			assert.NotContains(e.Message, secret, "log message %q should not carry a secret of the flow", e.Message)
			for k, v := range e.Data {
				assert.NotContains(fmt.Sprint(v), secret, "log field %q of %q should not carry a secret of the flow", k, e.Message)
			}
		}
	}

	// Nor does any response, but in the csrf cookie that holds the nonce
	for _, res := range responses {
		body := string(lo.Must(io.ReadAll(res.Body)))
		for _, secret := range secrets {
			for name, values := range res.Header {
				if name == "Set-Cookie" {
					continue
				}
				for _, v := range values {
					assert.NotContains(v, secret, "response header %s should not carry a secret of the flow", name)
				}
			}
			assert.NotContains(body, secret, "response body should not carry a secret of the flow")
		}
	}
}

func TestServerLogout(t *testing.T) {
	require := require.New(t)
	assert := assert.New(t)
	initTestConfig()
	config.Rules["logout"] = &Rule{
		Action:    "logout",
		RouteRule: "Path(`/_oauth/logout`)",
		Priority:  1,
		AuthRule:  "True()",
	}

	req := newHTTPRequest("GET", "http://example.com/_oauth/logout")
	res, _ := doHttpRequest(req, nil)
	require.Equal(303, res.StatusCode, "should return a 303")

	// Check for cookie
	var cookie *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == authCookieName(req) {
			cookie = c
		}
	}
	require.NotNil(cookie)
	require.Less(cookie.Expires.Local().Unix(), time.Now().Local().Unix()-50, "cookie should have expired")

	// Test with redirect
	req = newHTTPRequest("GET", "http://example.com/_oauth/logout?redirect=/path")
	res, _ = doHttpRequest(req, nil)
	require.Equal(303, res.StatusCode, "should return a 303")

	// Check for cookie
	cookie = nil
	for _, c := range res.Cookies() {
		if c.Name == authCookieName(req) {
			cookie = c
		}
	}
	require.NotNil(cookie)
	require.Less(cookie.Expires.Local().Unix(), time.Now().Local().Unix()-50, "cookie should have expired")

	fwd, _ := res.Location()
	require.NotNil(fwd)
	assert.Equal("http", fwd.Scheme, "valid request should be redirected to return url")
	assert.Equal("example.com", fwd.Host, "valid request should be redirected to return url")
	assert.Equal("/path", fwd.Path, "valid request should be redirected to return url")

}

func TestServerLoginLogoutRedirect(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()
	config.Rules["login"] = &Rule{
		Action:    "login",
		RouteRule: "Path(`/_oauth/login`)",
		Priority:  1,
		AuthRule:  "True()",
	}
	config.Rules["logout"] = &Rule{
		Action:    "logout",
		RouteRule: "Path(`/_oauth/logout`)",
		Priority:  1,
		AuthRule:  "True()",
	}

	newRequest := func(path, redirect string) *http.Request {
		return newHTTPRequest("GET", "https://app.example.com"+path+"?redirect="+url.QueryEscape(redirect))
	}
	authCookie := func(r *http.Request) *http.Cookie {
		return lo.Must(MakeCookie(r, m{"email": "test@example.com"}))
	}

	// A redirect off the request origin is refused outright, by both actions,
	// whether or not the user is logged in. The opaque forms are the ones
	// browsers resolve to https://evil.com/.
	for _, redirect := range []string{"https:evil.com", `https:\\evil.com`, "https://evil.com/"} {
		for _, path := range []string{"/_oauth/login", "/_oauth/logout"} {
			for _, loggedIn := range []bool{false, true} {
				req := newRequest(path, redirect)
				var c *http.Cookie
				if loggedIn {
					c = authCookie(req)
				}
				res, _ := doHttpRequest(req, c)
				assert.Equal(400, res.StatusCode, "%s, logged in %v: redirect %q should be refused", path, loggedIn, redirect)
				assert.Empty(res.Header.Get("Location"), "%s, logged in %v: redirect %q should not be followed", path, loggedIn, redirect)
			}
		}
	}

	// Logout sends the user to the path on the request origin
	res, _ := doHttpRequest(newRequest("/_oauth/logout", "/x"), nil)
	require.Equal(t, 303, res.StatusCode, "logout should redirect")
	assert.Equal("https://app.example.com/x", res.Header.Get("Location"))

	// Login without a valid cookie starts a flow that returns to the path on
	// the request origin
	res, _ = doHttpRequest(newRequest("/_oauth/login", "/x"), nil)
	require.Equal(t, 303, res.StatusCode, "login should redirect to the provider")
	fwd := lo.Must(res.Location())
	assert.Equal("accounts.google.com", fwd.Host, "login should redirect to the provider")
	parts := strings.SplitN(fwd.Query().Get("state"), ":", 3)
	require.Len(t, parts, 3)
	assert.Equal("https://app.example.com/x", parts[2], "the flow should return to the redirect")

	// Login with a valid cookie goes straight to the path on the request origin
	req := newRequest("/_oauth/login", "/x")
	res, _ = doHttpRequest(req, authCookie(req))
	require.Equal(t, 303, res.StatusCode, "login should redirect")
	assert.Equal("https://app.example.com/x", res.Header.Get("Location"))
}

func TestServerLogoutClearsLegacyCookie(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()
	config.Rules["logout"] = &Rule{
		Action:    "logout",
		RouteRule: "Path(`/_oauth/logout`)",
		Priority:  1,
		AuthRule:  "True()",
	}

	// cleared returns the Domain of every cookie of the given name that the
	// response clears, clearedAuthCookies those of the plain-named auth cookie
	cleared := func(res *http.Response, name string) []string {
		var domains []string
		for _, c := range res.Cookies() {
			if c.Name != name {
				continue
			}
			assert.Equal("", c.Value, "auth cookie should be cleared")
			assert.True(c.Expires.Before(time.Now()), "auth cookie should have expired")
			domains = append(domains, c.Domain)
		}
		return domains
	}
	clearedAuthCookies := func(res *http.Response) []string {
		return cleared(res, config.CookieName)
	}

	// Overlay mode, no cookie domain matches: the __Host- cookie is cleared,
	// and so are the plain-named ones older versions set, host-only before the
	// prefix and scoped to the request host before cookies became host-only
	req := newHTTPRequest("GET", "http://app.example.com:8443/_oauth/logout")
	res, _ := doHttpRequest(req, nil)
	require.Equal(t, 303, res.StatusCode, "should return a 303")
	assert.ElementsMatch([]string{"", "app.example.com"}, clearedAuthCookies(res),
		"logout should clear both the plain-named host-only and legacy domain cookies")
	assert.Equal([]string{""}, cleared(res, "__Host-_forward_auth"),
		"logout should clear the current host-only cookie")
	assert.Len(res.Cookies(), 3, "logout should clear exactly these three cookies")

	// A matching cookie domain: only the domain-scoped cookie, which is what
	// was always issued in that case
	config.CookieDomains = []CookieDomain{"example.com"}
	req = newHTTPRequest("GET", "http://app.example.com:8443/_oauth/logout")
	res, _ = doHttpRequest(req, nil)
	require.Equal(t, 303, res.StatusCode, "should return a 303")
	assert.Equal([]string{"example.com"}, clearedAuthCookies(res),
		"logout should only clear the cookie domain's cookie when one matches")
	assert.Len(res.Cookies(), 1, "logout should clear nothing else when a cookie domain matches")
}

func TestServerDefaultAction(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	req := newHTTPRequest("GET", "http://example.com/random")
	res, _ := doHttpRequest(req, nil)
	assert.Equal(303, res.StatusCode, "request should require auth with auth default handler")

	config.Rules["default"].Action = "allow"
	req = newHTTPRequest("GET", "http://example.com/random")
	res, _ = doHttpRequest(req, nil)
	assert.Equal(200, res.StatusCode, "request should be allowed with default handler")
}

func TestServerOverriddenDefaultRuleKeepsCallback(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	// An overridden default rule without a priority is ranked by its length,
	// 15 here, which used to outrank the callback rule, at priority 1, so
	// that the callback was handled by the default rule and the login never
	// completed. The callback rule now outranks it.
	config = lo.Must(NewConfig(prepareTmpFile("*.yaml", `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret
rules:
  default:
    action: soft-auth
`)))
	log = NewDefaultLogger(config)

	nonce := "12345678901234567890123456789012"
	server, serverURL := NewOAuthServer(t, DeriveFlowParams(config.secretBytes, nonce).PKCEVerifier)
	defer server.Close()
	config.Providers.Google.TokenURL = &url.URL{Scheme: serverURL.Scheme, Host: serverURL.Host, Path: "/token"}
	config.Providers.Google.UserURL = &url.URL{Scheme: serverURL.Scheme, Host: serverURL.Host, Path: "/userinfo"}

	// The default rule still applies elsewhere
	res, _ := doHttpRequest(newHTTPRequest("GET", "http://example.com/random"), nil)
	assert.Equal(200, res.StatusCode, "the overridden default rule should soft-auth other paths")

	// The callback reaches the callback handler, which refuses it without a
	// state rather than letting it through
	res, body := doHttpRequest(newHTTPRequest("GET", "http://example.com/_oauth"), nil)
	assert.Equal(401, res.StatusCode, "the callback should be handled by the callback rule")
	assert.Contains(body, "Not authorized")

	// and completes a valid login
	req, c := newCallbackRequest("http://example.com/_oauth", nonce, "http://example.com/x")
	res, _ = doHttpRequest(req, c)
	require.Equal(303, res.StatusCode, "a valid callback should complete the login")
	assert.Equal("http://example.com/x", res.Header.Get("Location"))
	assert.True(lo.ContainsBy(res.Cookies(), func(rc *http.Cookie) bool {
		return rc.Name == "__Host-_forward_auth" && rc.Value != ""
	}), "the callback should set the auth cookie")
}

// loadTestConfig sets the global config and logger from the given rules,
// on top of a Google provider
func loadTestConfig(t *testing.T, rules string) {
	t.Helper()
	c, err := NewConfig(prepareTmpFile("*.yaml", `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret
rules:
`+rules))
	require.NoError(t, err)
	config = c
	log = NewDefaultLogger(config)
}

func TestServerOverriddenDefaultRuleKeepsOrder(t *testing.T) {
	assert := assert.New(t)

	// An overridden default rule without a priority keeps ranking by its
	// length, 18, above a shorter rule of the operator's, 13, as before the
	// built-in rules got their precedence: no rule of the operator's changes
	// rank
	loadTestConfig(t, `
  default:
    action: auth
    route-rule: `+"PathPrefix(`/app`)"+`
  public:
    action: allow
    route-rule: `+"Path(`/app/a`)"+`
`)

	res, _ := doHttpRequest(newHTTPRequest("GET", "http://example.com/app/a"), nil)
	require.Equal(t, 303, res.StatusCode, "the overridden default rule should still outrank the shorter allow rule")
	fwd, _ := res.Location()
	assert.Equal("accounts.google.com", fwd.Host, "/app/a should still demand a login")

	// and still loses to the callback rule
	res, body := doHttpRequest(newHTTPRequest("GET", "http://example.com/_oauth"), nil)
	assert.Equal(401, res.StatusCode, "the callback should be handled by the callback rule")
	assert.Contains(body, "Not authorized")
}

func TestServerOverriddenBuiltinRulesKeepOrder(t *testing.T) {
	for _, override := range []struct {
		name, action string
		elsewhere    int
	}{
		{"health", "allow", 200},
		{"callback", "callback", 401},
	} {
		t.Run(override.name, func(t *testing.T) {
			assert := assert.New(t)

			// An override of a built-in rule with a broad route-rule and no
			// priority is ranked by its length, 15, as any rule is, rather
			// than given the precedence of the built-in rule, and does not
			// outrank a longer rule of the operator's, 20
			loadTestConfig(t, `
  `+override.name+`:
    action: `+override.action+`
    route-rule: `+"PathPrefix(`/`)"+`
  admin:
    action: auth
    route-rule: `+"PathPrefix(`/admin`)"+`
`)

			res, _ := doHttpRequest(newHTTPRequest("GET", "http://example.com/admin"), nil)
			require.Equal(t, 303, res.StatusCode, "/admin should still be handled by the auth rule")
			fwd, _ := res.Location()
			assert.Equal("accounts.google.com", fwd.Host, "/admin should still demand a login")

			res, _ = doHttpRequest(newHTTPRequest("GET", "http://example.com/x"), nil)
			assert.Equal(override.elsewhere, res.StatusCode, "/x should be handled by the overriding rule")
		})
	}
}

func TestServerCallbackOutranksOperatorRules(t *testing.T) {
	assert := assert.New(t)

	// An allow rule that also matches the callback path, at a priority of the
	// operator's own, no longer takes the provider's redirect back
	loadTestConfig(t, `
  public:
    action: allow
    route-rule: `+"PathPrefix(`/`)"+`
    priority: 100
`)

	res, _ := doHttpRequest(newHTTPRequest("GET", "http://example.com/x"), nil)
	assert.Equal(200, res.StatusCode, "the allow rule should apply elsewhere")

	res, body := doHttpRequest(newHTTPRequest("GET", "http://example.com/_oauth"), nil)
	assert.Equal(401, res.StatusCode, "the callback should be handled by the callback rule")
	assert.Contains(body, "Not authorized")
}

func TestServerHealthOutranksOperatorRules(t *testing.T) {
	for _, action := range []string{"auth", "allow"} {
		t.Run(action, func(t *testing.T) {
			assert := assert.New(t)

			// A catch-all rule of the operator's, at a priority of its own,
			// leaves the health check made to the gateway itself alone
			loadTestConfig(t, `
  all:
    action: `+action+`
    route-rule: `+"PathPrefix(`/`)"+`
    priority: 100
`)
			var hook *test.Hook
			log, hook = test.NewNullLogger()
			log.SetLevel(logrus.DebugLevel)

			w := httptest.NewRecorder()
			NewServer().RootHandler(w, httptest.NewRequest("GET", "/healthz", nil))
			assert.Equal(200, w.Code, "/healthz without forwarded headers should be allowed")
			assert.True(lo.ContainsBy(hook.AllEntries(), func(e *logrus.Entry) bool {
				return e.Data["handler"] == "Allow" && e.Data["rule"] == "health"
			}), "/healthz should be answered by the health rule")

			// A forwarded request to /healthz is the operator's to rule on
			res, _ := doHttpRequest(newHTTPRequest("GET", "http://example.com/healthz"), nil)
			assert.Equal(lo.Ternary(action == "auth", 303, 200), res.StatusCode,
				"a forwarded /healthz should be handled by the operator's rule")
		})
	}
}

func TestServerEqualPriorityRulesInNameOrder(t *testing.T) {
	for _, order := range []struct {
		first, second string
		want          int
	}{
		{"allow", "auth", 200},
		{"auth", "allow", 303},
	} {
		t.Run(order.first+" first", func(t *testing.T) {
			// Rules of equal priority are tried in the order of their names,
			// whatever the order the config map yields them in
			loadTestConfig(t, `
  a:
    action: `+order.first+`
    route-rule: `+"PathPrefix(`/x`)"+`
    priority: 50
  b:
    action: `+order.second+`
    route-rule: `+"PathPrefix(`/x`)"+`
    priority: 50
`)

			// Each request builds the routes anew, from a fresh walk of the map
			for i := range 20 {
				res, _ := doHttpRequest(newHTTPRequest("GET", "http://example.com/x"), nil)
				require.Equal(t, order.want, res.StatusCode, "request %d to /x should be handled by rule a, %s", i, order.first)
			}
		})
	}
}

func TestServerDefaultProvider(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	// Should use "google" as default provider when not specified
	req := newHTTPRequest("GET", "http://example.com/random")
	res, _ := doHttpRequest(req, nil)
	fwd, _ := res.Location()
	assert.Equal("https", fwd.Scheme, "request with expired cookie should be redirected to google")
	assert.Equal("accounts.google.com", fwd.Host, "request with expired cookie should be redirected to google")
	assert.Equal("/o/oauth2/auth", fwd.Path, "request with expired cookie should be redirected to google")

	// With the PKCE challenge derived from the nonce in the csrf cookie, and
	// no OIDC nonce
	flow := DeriveFlowParams(config.secretBytes, csrfCookieFrom(t, req, res).Value)
	assert.Equal(oauth2.S256ChallengeFromVerifier(flow.PKCEVerifier), fwd.Query().Get("code_challenge"))
	assert.Equal("S256", fwd.Query().Get("code_challenge_method"))
	assert.NotContains(fwd.Query(), "nonce")

	// Should use alternative default provider when set
	config.Provider = "oidc"
	config.Providers.OIDC.OAuthProvider.Config = &oauth2.Config{
		Endpoint: oauth2.Endpoint{
			AuthURL: "https://oidc.com/oidcauth",
		},
	}

	req = newHTTPRequest("GET", "http://example.com/random")
	res, _ = doHttpRequest(req, nil)
	fwd, _ = res.Location()
	assert.Equal("https", fwd.Scheme, "request with expired cookie should be redirected to oidc")
	assert.Equal("oidc.com", fwd.Host, "request with expired cookie should be redirected to oidc")
	assert.Equal("/oidcauth", fwd.Path, "request with expired cookie should be redirected to oidc")

	// With the PKCE challenge and the OIDC nonce derived from the nonce in the
	// csrf cookie
	flow = DeriveFlowParams(config.secretBytes, csrfCookieFrom(t, req, res).Value)
	assert.Equal(oauth2.S256ChallengeFromVerifier(flow.PKCEVerifier), fwd.Query().Get("code_challenge"))
	assert.Equal("S256", fwd.Query().Get("code_challenge_method"))
	assert.Equal(flow.Nonce, fwd.Query().Get("nonce"))
}

func TestServerRouteHeaders(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	config.Rules["1"] = &Rule{
		Action:    "allow",
		RouteRule: "Header(`X-Test`, `test123`)",
		AuthRule:  "True()",
	}
	config.Rules["2"] = &Rule{
		Action:    "allow",
		RouteRule: "HeaderRegexp(`X-Test`, `test(456|789)`)",
		AuthRule:  "True()",
	}

	// Should block any request
	req := newHTTPRequest("GET", "http://example.com/random")
	req.Header.Add("X-Random", "hello")
	res, _ := doHttpRequest(req, nil)
	assert.Equal(303, res.StatusCode, "request not matching any rule should require auth")

	// Should allow matching
	req = newHTTPRequest("GET", "http://example.com/api")
	req.Header.Add("X-Test", "test123")
	res, _ = doHttpRequest(req, nil)
	assert.Equal(200, res.StatusCode, "request matching allow rule should be allowed")

	// Should allow matching
	req = newHTTPRequest("GET", "http://example.com/api")
	req.Header.Add("X-Test", "test789")
	res, _ = doHttpRequest(req, nil)
	assert.Equal(200, res.StatusCode, "request matching allow rule should be allowed")
}

func TestServerRouteHost(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	config.Rules["1"] = &Rule{
		Action:    "allow",
		RouteRule: "Host(`api.example.com`)",
		AuthRule:  "True()",
	}
	config.Rules["2"] = &Rule{
		Action:    "allow",
		RouteRule: "HostRegexp(`^sub[0-9].example.com$`)",
		AuthRule:  "True()",
	}

	// Should block any request
	req := newHTTPRequest("GET", "https://example.com/")
	res, _ := doHttpRequest(req, nil)
	assert.Equal(303, res.StatusCode, "request not matching any rule should require auth")

	// Should allow matching request
	req = newHTTPRequest("GET", "https://api.example.com/")
	res, _ = doHttpRequest(req, nil)
	assert.Equal(200, res.StatusCode, "request matching allow rule should be allowed")

	// Should allow matching request
	req = newHTTPRequest("GET", "https://sub8.example.com/")
	res, _ = doHttpRequest(req, nil)
	assert.Equal(200, res.StatusCode, "request matching allow rule should be allowed")
}

func TestServerRouteMethod(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	config.Rules["1"] = &Rule{
		Action:    "allow",
		RouteRule: "Method(`PUT`)",
		AuthRule:  "True()",
	}

	// Should block any request
	req := newHTTPRequest("GET", "https://example.com/")
	res, _ := doHttpRequest(req, nil)
	assert.Equal(303, res.StatusCode, "request not matching any rule should require auth")

	// Should allow matching request
	req = newHTTPRequest("PUT", "https://example.com/")
	res, _ = doHttpRequest(req, nil)
	assert.Equal(200, res.StatusCode, "request matching allow rule should be allowed")
}

func TestServerRoutePath(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	config.Rules["1"] = &Rule{
		Action:    "allow",
		RouteRule: "Path(`/api`)",
		AuthRule:  "True()",
	}
	config.Rules["2"] = &Rule{
		Action:    "allow",
		RouteRule: "PathPrefix(`/private`)",
		AuthRule:  "True()",
	}

	// Should block any request
	req := newHTTPRequest("GET", "http://example.com/random")
	res, _ := doHttpRequest(req, nil)
	assert.Equal(303, res.StatusCode, "request not matching any rule should require auth")

	// Should allow /api request
	req = newHTTPRequest("GET", "http://example.com/api")
	res, _ = doHttpRequest(req, nil)
	assert.Equal(200, res.StatusCode, "request matching allow rule should be allowed")

	// Should allow /private request
	req = newHTTPRequest("GET", "http://example.com/private")
	res, _ = doHttpRequest(req, nil)
	assert.Equal(200, res.StatusCode, "request matching allow rule should be allowed")

	req = newHTTPRequest("GET", "http://example.com/private/path")
	res, _ = doHttpRequest(req, nil)
	assert.Equal(200, res.StatusCode, "request matching allow rule should be allowed")
}

func TestServerRouteQuery(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	config.Rules["1"] = &Rule{
		Action:    "allow",
		RouteRule: "Query(`q`, `test123`)",
		AuthRule:  "True()",
	}

	// Should block any request
	req := newHTTPRequest("GET", "https://example.com/?q=no")
	res, _ := doHttpRequest(req, nil)
	assert.Equal(303, res.StatusCode, "request not matching any rule should require auth")

	// Should allow matching request
	req = newHTTPRequest("GET", "https://api.example.com/?q=test123")
	res, _ = doHttpRequest(req, nil)
	assert.Equal(200, res.StatusCode, "request matching allow rule should be allowed")
}

/**
 * Utilities
 */

type OAuthServer struct {
	t    *testing.T
	fail bool
	// wantVerifier is the PKCE verifier the token endpoint redeems codes for,
	// as for a code issued for its challenge, or none if empty. It refuses a
	// token request with any other with a 400, as providers do.
	wantVerifier string
}

func (s *OAuthServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.fail {
		http.Error(w, "Service unavailable", 500)
		return
	}

	if r.URL.Path == "/token" {
		if r.PostFormValue("code_verifier") != s.wantVerifier {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(400)
			fmt.Fprint(w, `{"error":"invalid_grant"}`)
			return
		}
		fmt.Fprintf(w, `{"access_token":"123456789"}`)
	} else if r.URL.Path == "/userinfo" {
		fmt.Fprint(w, `{
			"id":"1",
			"email":"example@example.com",
			"verified_email":true,
			"hd":"example.com"
		}`)
	} else {
		s.t.Fatal("Unrecognised request: ", r.Method, r.URL)
	}
}

// NewOAuthServer returns a provider that redeems codes for wantVerifier, see
// OAuthServer
func NewOAuthServer(t *testing.T, wantVerifier string) (*httptest.Server, *url.URL) {
	handler := &OAuthServer{t: t, wantVerifier: wantVerifier}
	server := httptest.NewServer(handler)
	serverURL, _ := url.Parse(server.URL)
	return server, serverURL
}

func NewFailingOAuthServer(t *testing.T) (*httptest.Server, *url.URL) {
	handler := &OAuthServer{fail: true}
	server := httptest.NewServer(handler)
	serverURL, _ := url.Parse(server.URL)
	return server, serverURL
}

func doHttpRequest(r *http.Request, c *http.Cookie) (*http.Response, string) {
	w := httptest.NewRecorder()

	// Copy into request
	if c != nil {
		r.Header.Add("Cookie", c.String())
	}

	NewServer().RootHandler(w, r)

	res := w.Result()
	body := lo.Must(io.ReadAll(res.Body))

	// if res.StatusCode > 300 && res.StatusCode < 400 {
	// 	fmt.Printf("%#v", res.Header)
	// }

	return res, string(body)
}

// addCSRFCookies adds n csrf cookies to a request, mimicking the ones left
// behind by auth flows that were started but never completed, oldest first.
func addCSRFCookies(r *http.Request, n int) {
	for i := range n {
		r.AddCookie(&http.Cookie{
			Name:  csrfCookiePrefix(r) + fmt.Sprintf("st%04d", i),
			Value: "01234567890123456789012345678901",
		})
	}
}

// splitCSRFCookies partitions the csrf cookies for a request set by its
// response into those being cleared (empty value, expiry in the past) and
// those being set.
func splitCSRFCookies(r *http.Request, res *http.Response) (cleared, set []*http.Cookie) {
	for _, c := range res.Cookies() {
		if !isCSRFCookie(r, c.Name) {
			continue
		}
		if c.Value == "" && c.Expires.Before(time.Now()) {
			cleared = append(cleared, c)
		} else {
			set = append(set, c)
		}
	}
	return
}

// oidcTestProvider is an OpenID Connect provider for the callback tests. Its
// token endpoint redeems the codes it was told about with authorize, for an
// ID token carrying the nonce of the authorization request they were issued
// for, and refuses a token request with a 400 unless it carries the verifier
// of the PKCE challenge of that request, if it had one.
type oidcTestProvider struct {
	t     *testing.T
	url   string
	key   *rsa.PrivateKey
	mu    sync.Mutex
	codes map[string]url.Values
}

func newOIDCTestProvider(t *testing.T) *oidcTestProvider {
	op := &oidcTestProvider{
		t:     t,
		key:   lo.Must(rsa.GenerateKey(rand.Reader, 2048)),
		codes: map[string]url.Values{},
	}
	server := httptest.NewServer(op)
	t.Cleanup(server.Close)
	op.url = server.URL
	return op
}

// authorize issues code for the authorization request with the given query
func (op *oidcTestProvider) authorize(code string, query url.Values) {
	op.mu.Lock()
	defer op.mu.Unlock()
	op.codes[code] = query
}

// request returns the query of the authorization request code was issued
// for, or nil if none
func (op *oidcTestProvider) request(code string) url.Values {
	op.mu.Lock()
	defer op.mu.Unlock()
	return op.codes[code]
}

func (op *oidcTestProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q}`,
			op.url, op.url+"/auth", op.url+"/token", op.url+"/jwks")
	case "/jwks":
		jwk := jose.JSONWebKey{Key: op.key.Public(), Algorithm: string(jose.RS256)}
		fmt.Fprintf(w, `{"keys":[%s]}`, lo.Must(jwk.MarshalJSON()))
	case "/token":
		auth := op.request(r.PostFormValue("code"))
		challenge := auth.Get("code_challenge")
		if auth == nil || challenge != "" && oauth2.S256ChallengeFromVerifier(r.PostFormValue("code_verifier")) != challenge {
			w.WriteHeader(400)
			fmt.Fprint(w, `{"error":"invalid_grant"}`)
			return
		}

		claims := m{
			"iss":   op.url,
			"aud":   "id",
			"sub":   "1",
			"email": "example@example.com",
			"exp":   time.Now().Add(time.Hour).Unix(),
		}
		if nonce := auth.Get("nonce"); nonce != "" {
			claims["nonce"] = nonce
		}
		signer := lo.Must(jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: op.key}, nil))
		jws := lo.Must(signer.Sign(lo.Must(json.Marshal(claims))))
		fmt.Fprintf(w, `{"access_token":"123456789","token_type":"Bearer","id_token":%q}`, lo.Must(jws.CompactSerialize()))
	default:
		op.t.Error("Unrecognised request: ", r.Method, r.URL)
		w.WriteHeader(404)
	}
}

// csrfCookieFrom returns the csrf cookie that res, the response to r, sets,
// failing the test unless it sets exactly one
func csrfCookieFrom(t *testing.T, r *http.Request, res *http.Response) *http.Cookie {
	t.Helper()
	_, set := splitCSRFCookies(r, res)
	require.Len(t, set, 1, "the response should set one csrf cookie")
	return set[0]
}

// newCallbackRequest returns a request to the callback at target, carrying the
// state of a Google login flow with the given nonce that returns to returnURL,
// and the csrf cookie that the redirect to the provider set for that flow
func newCallbackRequest(target, nonce, returnURL string) (*http.Request, *http.Cookie) {
	state := MakeState(returnURL, &config.Providers.Google, nonce)
	req := newHTTPRequest("GET", target+"?state="+url.QueryEscape(state))
	return req, MakeCSRFCookie(req, nonce)
}

func newHTTPRequest(method, target string) *http.Request {
	u, _ := url.Parse(target)
	r := httptest.NewRequest(method, target, nil)
	// https://doc.traefik.io/traefik/v3.0/middlewares/http/forwardauth/
	r.Header.Add("X-Forwarded-Method", method)
	r.Header.Add("X-Forwarded-Proto", u.Scheme)
	r.Header.Add("X-Forwarded-Host", u.Host)
	r.Header.Add("X-Forwarded-Uri", u.RequestURI())
	r.Header.Add("X-Forwarded-For", "127.0.0.1")
	return r
}

func TestRedactedURI(t *testing.T) {
	assert := assert.New(t)

	// The authorization code is a live credential and must never be logged.
	assert.NotContains(redactedURI("/_oauth?state=abc&code=4/P7q7W91a"), "4/P7q7W91a")
	assert.Contains(redactedURI("/_oauth?state=abc&code=4/P7q7W91a"), "state=abc",
		"non-credential parameters should survive, they are useful when debugging")

	for _, uri := range []string{
		"/_oauth?code=secret-code",
		"/cb?access_token=secret-token",
		"/cb?id_token=secret-token",
		"/cb?CODE=x&code=secret-code",
	} {
		out := redactedURI(uri)
		assert.NotContains(out, "secret-code", "uri: %s", uri)
		assert.NotContains(out, "secret-token", "uri: %s", uri)
	}

	// URIs with nothing to hide are passed through untouched.
	assert.Equal("/api/v2/torrents/info?filter=all", redactedURI("/api/v2/torrents/info?filter=all"))
	assert.Equal("/foo", redactedURI("/foo"))

	// The rest of the query is preserved byte-for-byte, not re-encoded: the
	// state parameter must stay readable in the log.
	assert.Equal(
		"/_oauth?code="+redactedPlaceholder+"&state=abc:oidc:https://qbt.example.com/",
		redactedURI("/_oauth?code=4/P7q7W91a&state=abc:oidc:https://qbt.example.com/"),
	)

	// A malformed query is still redacted; this does not depend on url.Parse.
	assert.NotContains(redactedURI("/cb?code=abc%zz"), "abc%zz")
	assert.Equal("%zz", redactedURI("%zz"), "no query, nothing to redact")

	// Valueless and repeated parameters are handled without corrupting the URI.
	assert.Equal("/cb?flag&code="+redactedPlaceholder, redactedURI("/cb?flag&code=x"))
}

func TestLoggerDoesNotLogCredentials(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	var hook *test.Hook
	log, hook = test.NewNullLogger()
	log.SetLevel(logrus.DebugLevel)

	req := newHTTPRequest("GET", "http://example.com/_oauth?state=abcdef&code=live-authorization-code")
	c, err := MakeCookie(req, m{"email": "test@example.com"})
	assert.NoError(err)
	req.Header.Add("Cookie", c.String())

	NewServer().logger(req, "AuthCallback", "default", "Handling callback")

	entries := hook.AllEntries()
	require.Len(t, entries, 1)
	rendered := fmt.Sprintf("%v %v", entries[0].Message, entries[0].Data)

	assert.NotContains(rendered, "live-authorization-code",
		"the OAuth code arrives on the callback URI and must not be logged")
	assert.NotContains(rendered, c.Value,
		"the auth cookie is a bearer credential and must not be logged")
	assert.Contains(rendered, config.CookieName,
		"cookie names are still logged, only the values are withheld")
}

func TestLoggerBoundsRequestValues(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()

	uriLogged := func(uri string) string {
		req := newHTTPRequest("GET", "http://example.com/")
		req.Header.Set("X-Forwarded-Uri", uri)
		v, ok := NewServer().logger(req, "Test", "none", "Testing").Data["uri"].(string)
		require.True(t, ok, "uri field should be a string")
		return v
	}

	// A callback URI is logged whole, with its code redacted
	callback := "/_oauth?state=" + strings.Repeat("s", 64) + ":google:https://example.com/x&code=4/0AeanS0b-live-code"
	logged := uriLogged(callback)
	assert.NotContains(logged, "live-code")
	assert.Contains(logged, "code="+redactedPlaceholder)
	assert.NotContains(logged, "truncated")

	// A 10 KiB URI is cut to maxLoggedURILen bytes, and says by how much
	long := "/public/" + strings.Repeat("a", 10<<10-len("/public/"))
	logged = uriLogged(long)
	assert.Equal(long[:maxLoggedURILen]+fmt.Sprintf("...[truncated %d bytes]", len(long)-maxLoggedURILen), logged)

	// Cut inside a credential, what is left of it is still redacted, and the
	// note is not taken for part of it
	secret := strings.Repeat("k", 4<<10)
	logged = uriLogged("/_oauth?state=" + strings.Repeat("s", maxLoggedURILen-50) + "&code=" + secret)
	assert.NotContains(logged, "kkkk")
	assert.Contains(logged, "&code="+redactedPlaceholder+"...[truncated ")

	// Cut at a rune boundary
	logged = uriLogged("/" + strings.Repeat("a", maxLoggedURILen-2) + "é" + strings.Repeat("a", 100))
	kept, _, _ := strings.Cut(logged, "...[truncated ")
	assert.True(utf8.ValidString(kept), "the kept part should be valid UTF-8")
	assert.Len(kept, maxLoggedURILen-1)

	// The source IP keeps its right-most entries, those of the proxies in
	// front of the gateway, however much a client pads the header
	padded := newHTTPRequest("GET", "http://example.com/")
	padded.Header.Set("X-Forwarded-For", strings.Repeat("10.0.0.1, ", 1000)+"198.51.100.7")
	padded.Header.Add("X-Forwarded-For", "203.0.113.9")
	sourceIP, ok := NewServer().logger(padded, "Test", "none", "Testing").Data["source_ip"].(string)
	require.True(t, ok, "source_ip field should be a string")
	assert.True(strings.HasPrefix(sourceIP, "[truncated "), "source_ip should say it was cut: %.40q", sourceIP)
	assert.True(strings.HasSuffix(sourceIP, "198.51.100.7, 203.0.113.9"), "source_ip should keep its end")
	_, keptTail, _ := strings.Cut(sourceIP, "]...")
	assert.Len(keptTail, maxLoggedURILen)

	// RootHandler's own fields are bounded too
	var hook *test.Hook
	log, hook = test.NewNullLogger()
	req := newHTTPRequest("GET", "http://example.com/")
	req.Header.Set("X-Forwarded-Uri", "/public/../"+strings.Repeat("a", 6<<10))
	res, _ := doHttpRequest(req, nil)
	assert.Equal(400, res.StatusCode)
	entries := lo.Filter(hook.AllEntries(), func(e *logrus.Entry, _ int) bool {
		return e.Level == logrus.WarnLevel && e.Data["handler"] == "Root"
	})
	require.Len(t, entries, 1)
	for _, field := range []string{"uri", "path", "decoded_path"} {
		v, ok := entries[0].Data[field].(string)
		require.True(t, ok, "%s field should be a string", field)
		assert.LessOrEqual(len(v), maxLoggedURILen+len("...[truncated 99999 bytes]"), "%s field should be bounded", field)
		assert.Contains(v, "...[truncated ", "%s field should say it was cut", field)
	}
}

func TestLoggerBoundsHandlerValues(t *testing.T) {
	assert := assert.New(t)
	initTestConfig()
	config.Rules["login"] = &Rule{Action: "login", RouteRule: "Path(`/_oauth/login`)", Priority: 1, AuthRule: "True()"}
	config.Rules["logout"] = &Rule{Action: "logout", RouteRule: "Path(`/_oauth/logout`)", Priority: 1, AuthRule: "True()"}

	nonce := "12345678901234567890123456789012"
	server, serverURL := NewOAuthServer(t, DeriveFlowParams(config.secretBytes, nonce).PKCEVerifier)
	defer server.Close()
	config.Providers.Google.TokenURL = &url.URL{Scheme: serverURL.Scheme, Host: serverURL.Host, Path: "/token"}
	config.Providers.Google.UserURL = &url.URL{Scheme: serverURL.Scheme, Host: serverURL.Host, Path: "/userinfo"}

	var hook *test.Hook
	log, hook = test.NewNullLogger()
	log.SetLevel(logrus.DebugLevel)

	// RootHandler refuses an X-Forwarded-Uri past maxForwardedURILen, so a
	// longer query only arrives on a request made to the gateway itself,
	// which is routed on its own URL
	direct := func(target string) *http.Request {
		req := newHTTPRequest("GET", target)
		req.Header.Del("X-Forwarded-Uri")
		return req
	}

	// Every message and field of what the request logged is bounded, and the
	// given fields, which held a 10 KiB value, say that they were cut, at
	// the end as logValue does or at the start as logValueTail does
	bound := maxLoggedURILen + len("Invalid redirect in logout: ") + len("...[truncated 99999 bytes]")
	assertBounded := func(what string, cut ...string) {
		t.Helper()
		entries := hook.AllEntries()
		hook.Reset()
		require.NotEmpty(t, entries, what)
		fields := map[string]string{}
		for _, e := range entries {
			assert.LessOrEqual(len(e.Message), bound, "%s: message %.80q should be bounded", what, e.Message)
			for k, v := range e.Data {
				s := fmt.Sprint(v)
				assert.LessOrEqual(len(s), bound, "%s: field %s should be bounded", what, k)
				fields[k] += s
			}
		}
		for _, k := range cut {
			assert.Contains(fields[k], "[truncated ", "%s: field %s should say it was cut", what, k)
		}
	}
	long := strings.Repeat("x", 10<<10)

	// A 10 KiB redirect whose port the parser refuses, quoting it in its error
	for _, path := range []string{"/_oauth/login", "/_oauth/logout"} {
		res, _ := doHttpRequest(direct("http://example.com"+path+"?redirect="+url.QueryEscape("http://example.com:"+long)), nil)
		assert.Equal(400, res.StatusCode, path)
		assertBounded(path, "received_redirect")
	}

	// A 10 KiB state, carrying a redirect to another host, or a provider
	state := MakeState("http://evil.example/"+long, &config.Providers.Google, nonce)
	req := direct("http://example.com/_oauth?state=" + url.QueryEscape(state))
	res, _ := doHttpRequest(req, MakeCSRFCookie(req, nonce))
	assert.Equal(401, res.StatusCode)
	assertBounded("callback with a long redirect", "received_redirect")

	req = direct("http://example.com/_oauth?state=" + url.QueryEscape(stateToken(nonce)+":"+long+":http://example.com/"))
	res, _ = doHttpRequest(req, MakeCSRFCookie(req, nonce))
	assert.Equal(401, res.StatusCode)
	assertBounded("callback with a long provider", "provider", "error")

	// A 10 KiB error parameter, as from the provider
	state = MakeState("http://example.com/", &config.Providers.Google, nonce)
	req = direct("http://example.com/_oauth?state=" + url.QueryEscape(state) + "&error=" + long)
	res, _ = doHttpRequest(req, MakeCSRFCookie(req, nonce))
	assert.Equal(500, res.StatusCode)
	assertBounded("callback with a long provider error", "provider_error")

	// A 10 KiB state carrying a valid redirect, which goes into the login URL
	// of the retry, and into the redirect field of a completed login
	state = MakeState("http://example.com/"+long, &config.Providers.Google, nonce)
	req = direct("http://example.com/_oauth?state=" + url.QueryEscape(state) + "&error=login_required")
	res, _ = doHttpRequest(req, MakeCSRFCookie(req, nonce))
	assert.Equal(303, res.StatusCode)
	assertBounded("callback retried without prompt", "login_url")

	req = direct("http://example.com/_oauth?state=" + url.QueryEscape(state) + "&code=c")
	res, _ = doHttpRequest(req, MakeCSRFCookie(req, nonce))
	assert.Equal(303, res.StatusCode)
	assertBounded("completed callback", "redirect")

	// A 10 KiB X-Forwarded-For whose right-most entry is not an address,
	// quoted in the error, and one padded before a trusted address, logged
	// as the authenticated address
	req = newHTTPRequest("GET", "http://example.com/x")
	req.Header.Set("X-Forwarded-For", "10.0.0.1, "+long)
	res, _ = doHttpRequest(req, nil)
	assert.Equal(303, res.StatusCode)
	assertBounded("an invalid forwarded address", "error", "source_ip")

	req = newHTTPRequest("GET", "http://example.com/x")
	req.Header.Set("X-Forwarded-For", strings.Repeat("10.0.0.1, ", 1<<10)+"127.0.0.2")
	res, _ = doHttpRequest(req, nil)
	assert.Equal(200, res.StatusCode)
	assertBounded("a padded trusted address", "addr", "source_ip")

	// The userinfo of a refused user, from an auth cookie whose email is
	// 10 KiB
	config.Rules["admin"] = &Rule{Action: "auth", RouteRule: "PathPrefix(`/admin`)", Priority: 100, AuthRule: "In(`email`, `admin@example.com`)"}
	req = newHTTPRequest("GET", "http://example.com/admin")
	c, err := MakeCookie(req, m{"email": long + "@example.com"})
	require.NoError(t, err)
	res, _ = doHttpRequest(req, c)
	assert.Equal(401, res.StatusCode)
	assertBounded("a refused user", "userinfo")

	// A 7 KiB forwarded URI, within maxForwardedURILen, whose port the
	// parser refuses, quoting it in its error
	req = newHTTPRequest("GET", "http://example.com/")
	req.Header.Set("X-Forwarded-Uri", "http://h:"+strings.Repeat("x", 7<<10))
	res, _ = doHttpRequest(req, nil)
	assert.Equal(400, res.StatusCode)
	assertBounded("an unparseable forwarded URI", "error", "uri")

	// The cookie names s.logger lists stop at the bound, and count the rest
	req = newHTTPRequest("GET", "http://example.com/x")
	for i := range 100 {
		req.AddCookie(&http.Cookie{Name: fmt.Sprintf("c%03d_%s", i, strings.Repeat("n", 100)), Value: "v"})
	}
	names := cookieNames(req)
	listed := names[:len(names)-1]
	assert.LessOrEqual(len(strings.Join(listed, ", ")), maxLoggedURILen)
	assert.Equal(fmt.Sprintf("...[%d more]", 100-len(listed)), names[len(names)-1])
	assert.Equal(fmt.Sprintf("c%03d_%s", len(listed)-1, strings.Repeat("n", 100)), listed[len(listed)-1],
		"the names should be listed in order up to the bound")

	// however short they are, separators counted
	req = newHTTPRequest("GET", "http://example.com/x")
	for range 2900 {
		req.AddCookie(&http.Cookie{Name: "c", Value: "v"})
	}
	names = cookieNames(req)
	listed = names[:len(names)-1]
	assert.LessOrEqual(len(strings.Join(listed, ", ")), maxLoggedURILen)
	assert.LessOrEqual(len(fmt.Sprint(names)), maxLoggedURILen+len(" ...[9999 more]"))
	assert.Equal(fmt.Sprintf("...[%d more]", 2900-len(listed)), names[len(names)-1])

	NewServer().logger(req, "Test", "none", "Testing")
	assertBounded("many short cookie names")
}
