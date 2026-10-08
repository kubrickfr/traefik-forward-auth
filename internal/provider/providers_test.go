package provider

import (
	"fmt"
	"io"
	"io/ioutil"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"golang.org/x/oauth2"
)

// Utilities

type m = map[string]any

// testFlow is the login flow the tests bind requests to. The verifier and its
// S256 challenge are the example of RFC 7636 appendix B.
var testFlow = FlowParams{
	PKCEVerifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
	Nonce:        "n-0S6_WzA2Mj",
}

// testChallenge is the S256 challenge of the verifier of testFlow
const testChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

// withoutFlowParams returns a copy of qs without the parameters that bind a
// login URL to its flow, and asserts which of them it carried: the PKCE
// challenge of testFlow if challenge is set, and its nonce if nonce is
func withoutFlowParams(t *testing.T, qs url.Values, challenge, nonce bool) url.Values {
	t.Helper()
	qs = maps.Clone(qs)

	if challenge {
		assert.Equal(t, []string{testChallenge}, qs["code_challenge"], "login URL should carry the challenge of the flow")
		assert.Equal(t, []string{"S256"}, qs["code_challenge_method"], "login URL should carry the S256 method")
	} else {
		assert.NotContains(t, qs, "code_challenge", "login URL should carry no challenge")
		assert.NotContains(t, qs, "code_challenge_method", "login URL should carry no challenge method")
	}
	if nonce {
		assert.Equal(t, []string{testFlow.Nonce}, qs["nonce"], "login URL should carry the nonce of the flow")
	} else {
		assert.NotContains(t, qs, "nonce", "login URL should carry no nonce")
	}

	delete(qs, "code_challenge")
	delete(qs, "code_challenge_method")
	delete(qs, "nonce")
	return qs
}

type OAuthServer struct {
	t    *testing.T
	url  *url.URL
	body map[string]string // method -> body
}

func NewOAuthServer(t *testing.T, body map[string]string) (*httptest.Server, *url.URL) {
	handler := &OAuthServer{t: t, body: body}
	server := httptest.NewServer(handler)
	handler.url, _ = url.Parse(server.URL)
	return server, handler.url
}

func (s *OAuthServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := ioutil.ReadAll(r.Body)
	// fmt.Println("Got request:", r.URL, r.Method, string(body))

	if r.Method == "POST" && r.URL.Path == "/token" {
		if s.body["token"] != string(body) {
			s.t.Fatal("Unexpected request body, expected", s.body["token"], "got", string(body))
		}

		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":"123456789"}`)
	} else if r.Method == "GET" && r.URL.Path == "/userinfo" {
		fmt.Fprint(w, `{
			"id":"1",
			"email":"example@example.com",
			"verified_email":true,
			"hd":"example.com"
		}`)
	} else {
		s.t.Fatal("Unrecognised request: ", r.Method, r.URL, string(body))
	}
}

// shortenClientTimeout swaps httpClient for one with a short timeout, and
// otherwise the same behaviour, for the duration of the test, so that a
// stalled provider fails fast
func shortenClientTimeout(t *testing.T) {
	original := httpClient
	httpClient = newHTTPClient(100 * time.Millisecond)
	t.Cleanup(func() { httpClient = original })
}

// maxCallDuration bounds how long a call to a stalled provider may take under
// shortenClientTimeout: well above its timeout, well below the 5-second
// deadline of OAuthExchangeCode, so that only the client timeout can meet it
const maxCallDuration = 2 * time.Second

// newProviderServer serves handler and returns its URL
func newProviderServer(t *testing.T, handler http.HandlerFunc) *url.URL {
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	u, _ := url.Parse(server.URL)
	return u
}

// serveStatus responds with the given status and JSON body
func serveStatus(code int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		fmt.Fprint(w, body)
	}
}

// serveOversized responds with a well-formed JSON object of more than
// maxResponseSize bytes, the field carrying the bulk of it
func serveOversized(field string) http.HandlerFunc {
	return serveStatus(200, fmt.Sprintf(`{%q:%q}`, field, strings.Repeat("a", maxResponseSize)))
}

// serveStalled never responds, until the client gives up. It reads the request
// body first, as net/http only notices the client hanging up once it has been
// consumed.
func serveStalled(w http.ResponseWriter, r *http.Request) {
	io.Copy(io.Discard, r.Body)
	select {
	case <-r.Context().Done():
	case <-time.After(10 * time.Second):
	}
}

// serveEndless responds with the start of a JSON object whose field value
// never ends, until the client hangs up
func serveEndless(field string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{%q:"`, field)
		chunk := []byte(strings.Repeat("a", 32<<10))
		for r.Context().Err() == nil {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}
}

// providerFailure is a provider response that a call must turn into an error
type providerFailure struct {
	name    string
	handler http.HandlerFunc
	wantErr string
	stalled bool
}

// providerCall makes one provider call against an endpoint served at u
type providerCall func(t *testing.T, u *url.URL) error

// assertCallFails runs call against each failure in turn, and checks that it
// returns the expected error, and does so promptly
func assertCallFails(t *testing.T, failures []providerFailure, call providerCall) {
	for _, f := range failures {
		t.Run(f.name, func(t *testing.T) {
			if f.stalled {
				shortenClientTimeout(t)
			}
			u := newProviderServer(t, f.handler)

			start := time.Now()
			err := call(t, u)
			elapsed := time.Since(start)

			if assert.Error(t, err) {
				assert.Contains(t, err.Error(), f.wantErr)
				assert.NotContains(t, err.Error(), "secret-detail", "error should not echo the response body")
			}
			assert.Less(t, elapsed, maxCallDuration, "call should not wait on the provider")
		})
	}
}

// assertRedirectNotFollowed serves call an endpoint that redirects with the
// given status to a second server, and checks that call fails with wantErr
// and that the second server receives nothing: no replayed POST body, and no
// Referer carrying the original URL
func assertRedirectNotFollowed(t *testing.T, code int, wantErr string, call providerCall) {
	var hits atomic.Int32
	target := newProviderServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	})
	u := newProviderServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.JoinPath("/elsewhere").String(), code)
	})

	err := call(t, u)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), wantErr)
	}
	assert.Zero(t, hits.Load(), "redirect target should receive no request")
}

// Tests

func TestHTTPClient(t *testing.T) {
	assert := assert.New(t)

	assert.Positive(CallTimeout, "provider calls should be bounded")
	assert.Equal(CallTimeout, httpClient.Timeout)
	if assert.NotNil(httpClient.CheckRedirect, "redirects should not be followed") {
		assert.ErrorIs(httpClient.CheckRedirect(nil, nil), http.ErrUseLastResponse)
	}
}

func TestTestFlow(t *testing.T) {
	// The tests compare the login URLs with the challenge of RFC 7636
	// appendix B, which the library has to agree with
	assert.Equal(t, testChallenge, oauth2.S256ChallengeFromVerifier(testFlow.PKCEVerifier))
}

func TestIsErrorCode(t *testing.T) {
	assert := assert.New(t)

	for _, s := range []string{"invalid_grant", "a.b-c_D9", strings.Repeat("a", 64)} {
		assert.True(isErrorCode(s), s)
	}
	for _, s := range []string{"", strings.Repeat("a", 65), "no such user", "invalid\"grant", "invalid_grant\n", "é"} {
		assert.False(isErrorCode(s), s)
	}
}

func TestDecodeResponse(t *testing.T) {
	assert := assert.New(t)

	response := func(code int, body string) *http.Response {
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}
	}

	// A body of exactly maxResponseSize bytes is accepted
	body := `{"a":"b"}`
	body += strings.Repeat(" ", maxResponseSize-len(body))
	var v any
	err := decodeResponse(response(200, body), "test endpoint", &v)
	assert.NoError(err)
	assert.Equal(m{"a": "b"}, v)

	// One byte more is rejected, even though it is only whitespace
	err = decodeResponse(response(200, body+" "), "test endpoint", &v)
	assert.EqualError(err, "test endpoint response exceeds 1048576 bytes")

	// Any 2xx is accepted
	err = decodeResponse(response(203, `{}`), "test endpoint", &v)
	assert.NoError(err)

	// Other statuses are rejected without echoing the body
	for _, code := range []int{199, 302, 401, 500} {
		err = decodeResponse(response(code, `{"error":"secret-detail"}`), "test endpoint", &v)
		assert.EqualError(err, fmt.Sprintf("test endpoint returned HTTP %d", code))
	}

	// A truncated body is rejected
	err = decodeResponse(response(200, `{"a":"b`), "test endpoint", &v)
	assert.ErrorContains(err, "decoding test endpoint response")

	// So is trailing data
	err = decodeResponse(response(200, `{"a":"b"}{"c":"d"}`), "test endpoint", &v)
	assert.ErrorContains(err, "decoding test endpoint response")
}
