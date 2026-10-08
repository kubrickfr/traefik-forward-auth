package tfa

import (
	"errors"
	"fmt"
	"iter"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/samber/lo"
	"github.com/sirupsen/logrus"
	"github.com/traPtitech/traefik-forward-auth/internal/authrule"
	"github.com/traPtitech/traefik-forward-auth/internal/provider"
	"github.com/traPtitech/traefik-forward-auth/internal/routerule"
	"github.com/traPtitech/traefik-forward-auth/internal/token"
)

// Server contains router and handler methods
type Server struct {
	muxer *routerule.Muxer
}

// NewServer creates a new server object and builds router
func NewServer() *Server {
	s := &Server{}
	s.buildRoutes()
	return s
}

func escapeNewlines(data string) string {
	escapedData := strings.Replace(data, "\n", "", -1)
	escapedData = strings.Replace(escapedData, "\r", "", -1)
	return escapedData
}

func (s *Server) buildRoutes() {
	routerule.SetLogger(func(format string, args ...any) {
		log.Warnf(format, args...)
	})

	var err error
	s.muxer, err = routerule.NewMuxer()
	if err != nil {
		log.Fatal(err)
	}

	// Let's build a router. The muxer tries routes by descending priority,
	// and routes of equal priority in the order they were added, so add them
	// in the order of their names: a tie between rules is broken by name,
	// rather than by the order a walk of the map happens to take, which
	// changes from one start to the next.
	for _, name := range slices.Sorted(maps.Keys(config.Rules)) {
		rule := config.Rules[name]
		// err should not occur because rule is validated beforehand
		authPred := lo.Must(authrule.NewAuthRule(rule.AuthRule, config.InfoFields))
		handler := s.Handler(rule.Action, config.Provider, name, authPred)
		lo.Must0(s.muxer.AddRoute(rule.RouteRule, rule.routePriority(), handler))
	}
}

// maxExtraDecodes is how many times backendPathViews decodes a path beyond the
// decoding url.ParseRequestURI does. A backend behind more than one decoding
// proxy may decode a path more than once, but nothing legitimate needs more
// than five decodings, so a path that still decodes to something else after
// that is rejected outright rather than followed further.
const maxExtraDecodes = 4

// maxForwardedURILen bounds the length of the forwarded URI, which RootHandler
// checks before parsing it, and so of the path that backendPathViews reads in
// several ways, which it checks as well, for a request that comes without
// X-Forwarded-Uri. Real URIs are far shorter, and nginx and Apache refuse
// request lines past about 8 KiB by default. Traefik itself accepts much
// longer ones, up to the 1 MiB Go's HTTP server allows for a request's
// headers by default, so the gateway sets its own bound.
const maxForwardedURILen = 8 << 10

// maxPathViews bounds how many readings backendPathViews lists, each of which
// is matched against the rules. Real paths have one to four: one for a plain
// or singly encoded path, such as "/projects/group%2Fname", two with capitals,
// as in "/Account/Login", three with a path parameter, as in
// "/users;jsessionid=ABC/profile", and four for "/a%252Fb;p/c", both double
// encoded and with a parameter. A path built with ";", "/", "\" or "?" escaped
// to several depths can multiply them into the thousands, and is rejected
// outright instead.
const maxPathViews = 16

// pathReading is one way a backend might read the path of a forwarded request.
type pathReading struct {
	// steps lists what was done to the path as forwarded to get this reading,
	// such as "cut-params,decode", for logging.
	steps string
	// path is the path read that way, decoded, with "\" read as "/".
	path string
}

// forwardedPath returns the path of r as forwarded, escaped as it was.
func forwardedPath(r *http.Request) string {
	if r.URL.RawPath != "" {
		return r.URL.RawPath
	}
	return r.URL.EscapedPath()
}

// backendPathViews returns the readings of r's path that a backend might act
// on, and false if it has too many readings to list: if it is longer than
// maxForwardedURILen, still decodes to something else after the bound on
// decoding, or has more than maxPathViews readings. RootHandler
// rejects the request unless every reading is free of dot segments and selects
// the same rule as r itself, so that whichever way the backend reads the path,
// the rule that decided the request is the one meant for what it serves.
//
// The muxer routes on the escaped path, decoding only non-reserved escapes, so
// to it "/public/%2e%2e/admin" has no dot segment, and "/api%2Fadmin/x" never
// reaches an "/admin" segment: with an allow rule on PathPrefix(`/api`) and an
// auth rule on PathPrefix(`/api/admin`), the request is allowed, and a backend
// that decodes %2F, or reads "\" (%5C) as "/", serves /api/admin/x without
// authentication. Likewise "/api;v=1/admin/x" is under PathPrefix(`/api`)
// only, but Tomcat and others cut each segment at its first ";" to drop path
// parameters, and serve /api/admin/x. Traefik's sanitizer cleans a literal
// "/../" before the request gets here, but it works on the escaped path and
// leaves the other forms alone, and the gateway does not rely on it for the
// literal form either.
//
// Runs of slashes are a third way in: "/api%2F/admin/x" and "/api;/admin/x"
// come to "/api//admin/x", still under PathPrefix(`/api`) only, but Tomcat,
// set to decode encoded slashes, and Spring merge the slashes and serve
// /api/admin/x. A negated rule such as !PathPrefix(`/admin`) is open to the
// same, with "/%2Fadmin/x".
//
// Encoded slashes and path parameters are not rejected outright: some
// applications carry an encoded slash on purpose inside a single segment, like
// GitLab with "/api/v4/projects/group%2Fname", and matrix parameters are
// legitimate too, and both are harmless as long as every reading of the path
// selects the same rule.
//
// A decoded "?", "#" or NUL raises the same problem, as some backends take it
// for the end of the path, having parsed the decoded path again or handed it
// on as a C string: with an allow rule on PathRegexp(`\.png$`) over a default
// auth rule, "/admin/secret%3F.png" is allowed, and they serve /admin/secret.
// A path such as "/img/a%3Fb.png" is refused for the same reason, although
// both of its rules would allow it, as the truncated "/img/a" selects the
// default rule: that is on purpose, since an escaped "?" in a path is rare,
// and which rule /img/a deserves is not for the gateway to guess.
//
// Letter case is one more: ASP.NET Core, IIS, and file systems such as those
// of Windows and, by default, macOS serve "/ADMIN/x" as /admin/x, while the
// muxer's Path and PathPrefix are case-sensitive, so with an allow rule on
// PathPrefix(`/`) and an auth rule on PathPrefix(`/admin`), "/ADMIN/x" is
// allowed. The lowercase reading has a cost: a rule written with capitals,
// such as PathPrefix(`/Account/Login`), matches "/Account/Login" while the
// lowercase "/account/login" does not, and the request is refused unless both
// select the same rule. A rule meant to match regardless of case says so, as
// in PathRegexp(`(?i)^/account/login`), and is then safe on either kind of
// backend.
//
// Requiring every reading to agree also refuses, on purpose, some requests
// that are harmless on most backends, since the gateway cannot tell which
// readings its backend uses. Besides "/img/a%3Fb.png" above, these include
// "//public/x" under an allow rule on PathPrefix(`/public`) over the default
// auth rule, which used to be redirected to login, as merging its slashes
// gives the allowed "/public/x"; "/login;jsessionid=ABC" under an allow rule
// on Path(`/login`), as cutting its parameter gives "/login"; "/img/C%23.png"
// under PathRegexp(`\.png$`), as truncating it gives "/img/C"; and
// "/public/..%00/admin", as truncating it gives "/public/..", which has a dot
// segment.
//
// The readings start from the path as forwarded, and apply, in any order:
//   - decoding, which turns every valid %XX escape into its byte and leaves
//     any other "%" as it is, as lenient decoders do, and reads "\" as "/"
//     as some backends do. A strict decoder such as url.PathUnescape would
//     stop at the first malformed escape, which would let a stray "%25zz"
//     keep a deeper %252F from ever being decoded;
//   - cutting path parameters, on the escaped form as Tomcat does and on each
//     decoded form too;
//   - merging slashes, on every form likewise;
//   - truncating at the first "?", "#" or NUL, on decoded forms, which also
//     hold any that the path as forwarded carries literally;
//   - lowercasing, on decoded forms only, so that the path as forwarded,
//     whose %2f and %2F the muxer tells apart, keeps its case, which decoding
//     already accounts for. strings.ToLower lowercases non-ASCII letters as
//     well, and turns invalid UTF-8 into U+FFFD, which can only add readings;
//     Unicode case folding beyond that, overlong UTF-8 and Unicode
//     normalisation are out of scope.
//
// Each reading has been decoded at least once, the first time being the
// decoding the parser did, and at most 1+maxExtraDecodes times, and none is
// listed twice. Each is a reading in its own right: merging slashes, say,
// adds "/a/b" to the readings of "/a//b" rather than replacing it.
func backendPathViews(r *http.Request) ([]pathReading, bool) {
	forwarded := forwardedPath(r)
	if len(forwarded) > maxForwardedURILen {
		return nil, false
	}

	type reading struct{ path, steps string }
	var readings []pathReading
	listed := make(map[string]bool)
	level := []reading{{path: forwarded}}
	for decodes := 0; len(level) > 0; decodes++ {
		// Add the level's readings with path parameters cut, slashes merged
		// and, once decoded, truncated, until none of that gives anything
		// new: the order matters, as "/a;x?y/b" cuts to "/a/b" but
		// truncates to "/a;x"
		inLevel := make(map[string]bool, 2*len(level))
		for _, rd := range level {
			inLevel[rd.path] = true
		}
		addCut := func(rd reading, cut, step string) {
			if !inLevel[cut] && !listed[cut] {
				inLevel[cut] = true
				level = append(level, reading{cut, joinSteps(rd.steps, step)})
			}
		}
		// The level never holds more than the readings it will list, bar
		// those of the path as forwarded, which are few
		for i := 0; i < len(level) && len(level) <= maxPathViews; i++ {
			rd := level[i]
			addCut(rd, cutPathParams(rd.path), "cut-params")
			addCut(rd, mergeSlashes(rd.path), "merge-slashes")
			if decodes > 0 {
				addCut(rd, truncatePath(rd.path), "truncate")
				addCut(rd, lowercase(rd.path), "lowercase")
			}
		}
		if len(level) > maxPathViews {
			return nil, false
		}

		// The path as forwarded is still escaped, and is what r routes on
		if decodes > 0 {
			for _, rd := range level {
				if !listed[rd.path] {
					if len(readings) == maxPathViews {
						return nil, false
					}
					listed[rd.path] = true
					readings = append(readings, pathReading{rd.steps, rd.path})
				}
			}
		}

		var next []reading
		inNext := make(map[string]bool, len(level))
		for _, rd := range level {
			// Read "\" as "/" right away, as routingView does, so that no
			// two readings differ by that alone
			decoded := strings.ReplaceAll(decodePercent(rd.path), `\`, "/")
			if decodes == 1+maxExtraDecodes {
				if decoded != rd.path {
					return nil, false
				}
				continue
			}
			// A reading that decodes to itself, or to one already listed,
			// has nothing more to give
			if listed[decoded] || inNext[decoded] {
				continue
			}
			inNext[decoded] = true
			next = append(next, reading{decoded, joinSteps(rd.steps, "decode")})
		}
		level = next
	}

	return readings, true
}

// joinSteps appends step to the comma-separated steps.
func joinSteps(steps, step string) string {
	if steps == "" {
		return step
	}
	return steps + "," + step
}

// decodePercent decodes every valid %XX escape in s, and leaves any other "%"
// as it is.
func decodePercent(s string) string {
	i := strings.IndexByte(s, '%')
	if i < 0 {
		return s
	}

	var b strings.Builder
	b.Grow(len(s))
	b.WriteString(s[:i])
	for ; i < len(s); i++ {
		if isEscape(s, i) {
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// isEscape reports whether s holds a valid %XX escape at i.
func isEscape(s string, i int) bool {
	return s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2])
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// unhex returns the value of the hexadecimal digit c, which isHex accepts.
func unhex(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	default:
		return c - '0'
	}
}

// cutPathParams cuts each segment of path at its first ";", treating "\" as
// "/", as backends that drop path parameters do.
func cutPathParams(path string) string {
	if !strings.ContainsAny(path, `;\`) {
		return path
	}
	segs := slices.Collect(pathSegments(path))
	for i, seg := range segs {
		segs[i] = cutParams(seg)
	}
	return strings.Join(segs, "/")
}

// mergeSlashes collapses each run of "/" in path into a single one, treating
// "\" as "/", as Tomcat and Spring do. A trailing slash stays.
func mergeSlashes(path string) string {
	path = strings.ReplaceAll(path, `\`, "/")
	if !strings.Contains(path, "//") {
		return path
	}

	var b strings.Builder
	b.Grow(len(path))
	for i := 0; i < len(path); i++ {
		if path[i] == '/' && i > 0 && path[i-1] == '/' {
			continue
		}
		b.WriteByte(path[i])
	}
	return b.String()
}

// truncatePath cuts path at its first "?", "#" or NUL.
func truncatePath(path string) string {
	if i := strings.IndexAny(path, "?#\x00"); i >= 0 {
		return path[:i]
	}
	return path
}

// lowercase lowercases path with strings.ToLower, but leaves any valid %XX
// escape it still holds as it is: decoding treats %2f and %2F alike, so
// lowercasing them would only add readings that decode to the same paths.
func lowercase(path string) string {
	if !strings.Contains(path, "%") {
		return strings.ToLower(path)
	}

	var b strings.Builder
	b.Grow(len(path))
	start := 0
	for i := 0; i < len(path); i++ {
		if !isEscape(path, i) {
			continue
		}
		b.WriteString(strings.ToLower(path[start:i]))
		b.WriteString(path[i : i+3])
		start = i + 3
		i += 2
	}
	b.WriteString(strings.ToLower(path[start:]))
	return b.String()
}

// hasDotSegment reports whether path, one of the readings backendPathViews
// lists, has a "." or ".." segment. "\" counts as a separator, as it does for
// some backends, and each segment is cut at its first ";", so "..;" and
// "..;jsessionid=1" count as "..". A ";" or "\" anywhere else is left alone,
// so matrix parameters such as "/users;id=5/x" still route. Encoded dots and
// separators are a matter for the decoding backendPathViews does.
func hasDotSegment(path string) bool {
	for seg := range pathSegments(path) {
		if isDotSegment(seg) {
			return true
		}
	}
	return false
}

// pathSegments splits path into its segments, treating "\" as "/".
func pathSegments(path string) iter.Seq[string] {
	return strings.SplitSeq(strings.ReplaceAll(path, `\`, "/"), "/")
}

// isDotSegment reports whether seg, up to its first ";", is "." or "..".
func isDotSegment(seg string) bool {
	seg = cutParams(seg)
	return seg == "." || seg == ".."
}

// cutParams cuts seg at its first ";", which Tomcat and others read as the
// start of path parameters.
func cutParams(seg string) string {
	seg, _, _ = strings.Cut(seg, ";")
	return seg
}

// subDelimUnescaper undoes the escaping url.URL.EscapedPath applies to the
// characters below, which a path may carry literally and which the muxer
// treats as reserved, keeping their escapes as they are.
var subDelimUnescaper = strings.NewReplacer(
	"%21", "!", "%27", "'", "%28", "(", "%29", ")", "%2A", "*", "%5B", "[", "%5D", "]",
)

// routingView returns a copy of r, for matching only, that routes on path, a
// decoded path. Its URL's Path is path with "\" replaced by "/", and its
// RawPath the escaped form of that, with the characters subDelimUnescaper
// lists left literal, which is what the muxer would route on had that path
// been sent as is. Leaving RawPath empty would escape them, and a plain
// "/wiki/Foo_(bar)" would then route differently from r. Method, host,
// headers and query are shared with r.
func routingView(r *http.Request, path string) *http.Request {
	u := *r.URL
	u.Path = strings.ReplaceAll(path, `\`, "/")
	// With RawPath empty, EscapedPath escapes Path from scratch
	u.RawPath = ""
	u.RawPath = subDelimUnescaper.Replace(u.EscapedPath())

	view := r.WithContext(r.Context())
	view.URL = &u
	return view
}

// RootHandler Overwrites the request method, host and URL with those from the
// forwarded request so that it's correctly routed by mux
func (s *Server) RootHandler(w http.ResponseWriter, r *http.Request) {
	// Modify request if we're acting as forward auth middleware
	// https://doc.traefik.io/traefik/v3.0/middlewares/http/forwardauth/
	if v := r.Header.Get("X-Forwarded-Method"); v != "" {
		r.Method = v
	}
	if v := r.Header.Get("X-Forwarded-Host"); v != "" {
		r.Host = v
	}
	if v := r.Header.Get("X-Forwarded-Uri"); v != "" {
		if len(v) > maxForwardedURILen {
			s.logger(r, "Root", "none", "Rejecting request").
				WithField("uri_length", len(v)).
				Warn("Rejecting request whose URI is too long")
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}

		// Parse it as a request target, so that "//admin/public" is a path
		// rather than a host followed by "/public"
		u, err := url.ParseRequestURI(v)
		if err != nil {
			// A *url.Error quotes the whole input, query included, which
			// the logger's "uri" field already carries redacted: keep the
			// cause only
			var urlErr *url.Error
			if errors.As(err, &urlErr) {
				err = urlErr.Err
			}
			s.logger(r, "Root", "none", "Rejecting request").
				WithField("error", logValue(err.Error())).
				Warn("Rejecting request with an unparseable forwarded URI")
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}
		r.URL = u
	}

	// Before any rule can match, check every reading of the path a backend
	// might act on: none may have a dot segment, and all must select the rule
	// the request itself does
	if r.URL != nil {
		if n := len(forwardedPath(r)); n > maxForwardedURILen {
			s.logger(r, "Root", "none", "Rejecting request").
				WithField("path_length", n).
				Warn("Rejecting request whose path is too long")
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}

		readings, ok := backendPathViews(r)
		if !ok {
			s.logger(r, "Root", "none", "Rejecting request").
				WithField("path", logValue(r.URL.EscapedPath())).
				Warn("Rejecting request whose path has too many readings")
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}

		index, _ := s.muxer.Match(r)
		for _, reading := range readings {
			if hasDotSegment(reading.path) {
				s.logger(r, "Root", "none", "Rejecting request").
					WithFields(logrus.Fields{
						"path":         logValue(r.URL.Path),
						"view":         reading.steps,
						"decoded_path": logValue(reading.path),
					}).
					Warn("Rejecting request with a dot segment in its path")
				http.Error(w, "Bad Request", http.StatusBadRequest)
				return
			}

			// Built for this one match, and let go of after it
			if viewIndex, _ := s.muxer.Match(routingView(r, reading.path)); viewIndex != index {
				s.logger(r, "Root", "none", "Rejecting request").
					WithFields(logrus.Fields{
						"path":         logValue(r.URL.EscapedPath()),
						"view":         reading.steps,
						"decoded_path": logValue(reading.path),
					}).
					Warn("Rejecting request whose decoded path matches another rule")
				http.Error(w, "Bad Request", http.StatusBadRequest)
				return
			}
		}
	}

	// Pass to mux
	s.muxer.ServeHTTP(w, r)
}

func (s *Server) Handler(action, providerName, rule string, authPred authrule.Predicate) http.HandlerFunc {
	switch action {
	case "allow":
		return s.allowHandler(rule)
	case "soft-auth":
		return s.softAuthHandler(providerName, rule, authPred)
	case "auth":
		return s.hardAuthHandler(providerName, rule, authPred)
	case "auth-no-redirect":
		return s.denyAuthHandler(providerName, rule, authPred)
	case "callback":
		return s.AuthCallbackHandler()
	case "login":
		return s.LoginHandler(providerName)
	case "logout":
		return s.LogoutHandler()
	default:
		panic("unknown action " + action)
	}
}

// allowHandler Allows requests
func (s *Server) allowHandler(rule string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.logger(r, "Allow", rule, "Allowing request")
		w.WriteHeader(200)
	}
}

// getCookiesByName retrieves all cookies by name.
func getCookiesByName(r *http.Request, name string) []*http.Cookie {
	var matchingCookies []*http.Cookie
	cookies := r.Cookies()
	for _, cookie := range cookies {
		if cookie.Name == name {
			matchingCookies = append(matchingCookies, cookie)
		}
	}
	return matchingCookies
}

func GetUserinfoFromCookie(r *http.Request) any {
	// Check all cookies in case there are conflicting cookies
	// (e.g. conflicting cookie from parent domain for "auth host mode").
	// Only the name issued for this request counts: where it carries the
	// __Host- prefix, a cookie planted under the plain name is ignored.
	cookies := getCookiesByName(r, authCookieName(r))

	for _, c := range cookies {
		object, err := token.VerifyToken(c.Value, config.secretBytes)
		// Return the first that passed validation
		if err == nil {
			return object
		}
	}

	// If there are no cookies or all cookies fail validation, return nil
	return nil
}

// authMode determines how a request that carries no valid auth cookie is handled.
type authMode int

const (
	// authModeRedirect redirects an unauthenticated request to the provider to
	// start a login flow.
	authModeRedirect authMode = iota
	// authModeSoft lets an unauthenticated request through with the configured
	// headers blanked, leaving the decision to the upstream service.
	authModeSoft
	// authModeDeny rejects an unauthenticated request with 401 and never starts
	// a login flow.
	authModeDeny
)

// softAuthHandler Soft-authenticates requests
func (s *Server) softAuthHandler(providerName, rule string, authPred authrule.Predicate) http.HandlerFunc {
	return s.authHandler(providerName, rule, authModeSoft, authPred)
}

// hardAuthHandler Authenticates requests, redirecting to the provider when the
// request is not yet authenticated.
func (s *Server) hardAuthHandler(providerName, rule string, authPred authrule.Predicate) http.HandlerFunc {
	return s.authHandler(providerName, rule, authModeRedirect, authPred)
}

// denyAuthHandler Authenticates requests, rejecting unauthenticated ones with
// 401 rather than redirecting them to the provider.
//
// This is intended for routes that cannot act on a redirect, such as background
// or XHR requests. Redirecting those is not only useless to the caller, each
// redirect also mints a CSRF cookie for a login flow that will never complete,
// which the browser carries for its full lifetime. Past maxCSRFCookies,
// authRedirect evicts the oldest of them, so a flood of such requests still
// evicts the CSRF cookie of a login flow in progress once enough abandoned
// flows have been started after it, which breaks an interactive login
// happening in another tab of the same browser.
func (s *Server) denyAuthHandler(providerName, rule string, authPred authrule.Predicate) http.HandlerFunc {
	return s.authHandler(providerName, rule, authModeDeny, authPred)
}

func (s *Server) authHandler(providerName, rule string, mode authMode, authPred authrule.Predicate) http.HandlerFunc {
	p, _ := config.GetProvider(providerName)

	var unauthorized func(w http.ResponseWriter)
	if mode == authModeSoft {
		unauthorized = func(w http.ResponseWriter) {
			// Set empty values before passing the request so that they cannot be impersonated
			for _, h := range config.Headers {
				w.Header().Set(h.Name, "")
			}
			w.WriteHeader(200)
		}
	} else {
		unauthorized = func(w http.ResponseWriter) {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
		}
	}

	return func(w http.ResponseWriter, r *http.Request) {
		// Logging setup
		logger := s.logger(r, "Auth", rule, "Authenticating request")

		// Join every header line, so that the right-most entry checked below is
		// the right-most one overall: Header.Get would return the first line
		// only, which is the one furthest from us and the easiest to forge
		ipAddr := escapeNewlines(strings.Join(r.Header.Values("X-Forwarded-For"), ", "))
		if ipAddr == "" {
			logger.Warn("missing x-forwarded-for header")
		} else {
			ok, err := config.IsIPAddressAuthenticated(ipAddr)
			if err != nil {
				logger.WithField("error", logValue(err.Error())).Warn("Invalid forwarded for")
			} else if ok {
				logger.WithField("addr", logValueTail(ipAddr)).Info("Authenticated remote address")
				w.WriteHeader(200)
				return
			}
		}

		// Get user from cookie
		userinfo := GetUserinfoFromCookie(r)
		if userinfo == nil {
			if mode == authModeRedirect {
				s.authRedirect(logger, w, r, p, currentUrl(r), true)
			} else {
				unauthorized(w)
			}
			return
		}

		// Validate user
		valid := authPred(userinfo)
		if !valid {
			logger.WithField("userinfo", logValue(fmt.Sprintf("%v", userinfo))).Warn("Invalid user")
			unauthorized(w)
			return
		}

		// Valid request
		logger.Debug("Allowing valid request")
		for _, h := range config.Headers {
			str, _ := token.GetPathStr(userinfo, h.Source)
			w.Header().Set(h.Name, str)
		}
		w.WriteHeader(200)
	}
}

// makeCookie is the MakeCookie that AuthCallbackHandler calls. It is a variable
// only so that tests can make it fail: no userinfo that gets through
// LimitFields can make the real one return an error.
var makeCookie = MakeCookie

// AuthCallbackHandler Handles auth callback request
func (s *Server) AuthCallbackHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Logging setup
		logger := s.logger(r, "AuthCallback", "default", "Handling callback")

		// Check state
		state := escapeNewlines(r.URL.Query().Get("state"))
		if err := ValidateState(state); err != nil {
			logger.WithFields(logrus.Fields{
				"error": err,
			}).Warn("Error validating state")
			http.Error(w, "Not authorized", http.StatusUnauthorized)
			return
		}

		// Check for CSRF cookie
		c, err := FindCSRFCookie(r, state)
		if err != nil {
			logger.Info("Missing csrf cookie")
			http.Error(w, "Not authorized", http.StatusUnauthorized)
			return
		}

		// Validate CSRF cookie against state
		valid, providerName, redirect, err := ValidateCSRFCookie(c, state)
		if !valid {
			logger.WithFields(logrus.Fields{
				"error":       err,
				"csrf_cookie": c.Name,
			}).Warn("Error validating csrf cookie")
			http.Error(w, "Not authorized", http.StatusUnauthorized)
			return
		}

		// Derive what binds the flow to this browser from the nonce the
		// cookie holds, as authRedirect did from the one it minted
		flow := DeriveFlowParams(config.secretBytes, c.Value)

		// Get provider
		p, err := config.GetProvider(providerName)
		if err != nil {
			logger.WithFields(logrus.Fields{
				"error":       logValue(err.Error()),
				"csrf_cookie": c.Name,
				"provider":    logValue(providerName),
			}).Warn("Invalid provider in csrf cookie")
			http.Error(w, "Not authorized", http.StatusUnauthorized)
			return
		}

		// Clear CSRF cookie
		http.SetCookie(w, ClearCSRFCookie(r, c))

		// Validate redirect
		redirectURL, err := ValidateRedirect(r, redirect)
		if err != nil {
			logger.WithFields(logrus.Fields{
				"received_redirect": logValue(redirect),
			}).Warnf("Invalid redirect in CSRF. %s", logValue(err.Error()))
			http.Error(w, "Not authorized", http.StatusUnauthorized)
			return
		}

		// Check error
		authError := r.URL.Query().Get("error")
		if authError == "login_required" || authError == "consent_required" || authError == "interaction_required" {
			// Retry without the 'prompt' parameter (which was possibly 'none' or some other value)
			// The retry is a login flow of its own: authRedirect mints a fresh
			// nonce, and so a fresh PKCE verifier and OIDC nonce, rather than
			// reuse the flow derived above.
			s.authRedirect(logger, w, r, p, redirect, false)
			return
		}
		if authError != "" {
			// Other errors such as provider server error
			logger.WithField("provider_error", logValue(authError)).Error("Authorize failed with provider")
			http.Error(w, "Provider error", http.StatusInternalServerError)
			return
		}

		// Exchange code for token. The provider refuses a code issued for
		// another flow, if it enforces PKCE, with an error like any other.
		oauthToken, err := p.ExchangeCode(redirectUri(r), r.URL.Query().Get("code"), flow)
		if err != nil {
			logger.WithField("error", err).Error("Code exchange failed with provider")
			http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
			return
		}

		// Get userinfo
		userinfo, err := p.GetUser(oauthToken, flow)
		if errors.Is(err, provider.ErrNonceMismatch) {
			// The ID token was not issued for this login flow: the code most
			// likely comes from the login of another browser, replayed here.
			// An OIDC provider that drops the nonce fails every login here.
			logger.WithFields(logrus.Fields{
				"error":    err,
				"provider": providerName,
			}).Warn("ID token does not belong to the login flow")
			http.Error(w, "Not authorized", http.StatusUnauthorized)
			return
		}
		if err != nil {
			logger.WithField("error", err).Error("Error getting user")
			http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
			return
		}

		// Limit fields from raw userinfo
		userinfo, err = token.LimitFields(userinfo, config.InfoFields)
		if err != nil {
			logger.WithField("error", err).Error("Error limiting fields from raw userinfo")
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		// Generate cookie
		cookie, err := makeCookie(r, userinfo)
		if err != nil {
			logger.WithField("error", err).Error("Error making cookie")
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		http.SetCookie(w, cookie)
		logger.WithFields(logrus.Fields{
			"provider": providerName,
			"redirect": logValue(redirect),
			"userinfo": userinfo,
		}).Info("Successfully generated auth cookie, redirecting user.")

		// Redirect
		http.Redirect(w, r, redirectURL.String(), http.StatusSeeOther)
	}
}

// LoginHandler logs a user in
func (s *Server) LoginHandler(providerName string) http.HandlerFunc {
	p, _ := config.GetProvider(providerName)

	return func(w http.ResponseWriter, r *http.Request) {
		logger := s.logger(r, "Login", "default", "Handling login")
		logger.Info("Explicit user login")

		// Calculate and validate redirect
		redirect := GetRedirectURI(r)
		redirectURL, err := ValidateLoginRedirect(r, redirect)
		if err != nil {
			logger.WithFields(logrus.Fields{
				"received_redirect": logValue(redirect),
			}).Warnf("Invalid redirect in login: %s", logValue(err.Error()))
			http.Error(w, "Invalid redirect: "+err.Error(), 400)
			return
		}

		// Get user
		userinfo := GetUserinfoFromCookie(r)
		if userinfo != nil { // Already logged in
			http.Redirect(w, r, redirectURL.String(), http.StatusSeeOther) // #nosec G710 -- ValidateLoginRedirect rebuilds the URL from the forwarded origin
			return
		}

		// Login
		s.authRedirect(logger, w, r, p, redirectURL.String(), true)
	}
}

// LogoutHandler logs a user out
func (s *Server) LogoutHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := s.logger(r, "Logout", "default", "Handling logout")
		logger.Info("Logged out user")

		// Clear cookie, and the ones older versions may have set under another
		// name or scope
		http.SetCookie(w, ClearCookie(r))
		for _, legacy := range clearLegacyCookie(r) {
			http.SetCookie(w, legacy)
		}

		// Calculate and validate redirect
		redirect := r.URL.Query().Get("redirect")
		if redirect == "" {
			redirect = "/"
		}
		redirectURL, err := ValidateLoginRedirect(r, redirect)
		if err != nil {
			logger.WithFields(logrus.Fields{
				"received_redirect": logValue(redirect),
			}).Warnf("Invalid redirect in logout: %s", logValue(err.Error()))
			http.Error(w, "Invalid redirect: "+err.Error(), 400)
			return
		}

		http.Redirect(w, r, redirectURL.String(), http.StatusSeeOther) // #nosec G710 -- ValidateLoginRedirect rebuilds the URL from the forwarded origin
	}
}

// maxCSRFCookies is the number of CSRF cookies a request may already carry
// before authRedirect clears the oldest of them, keeping the newest
// maxCSRFCookies.
//
// Each auth flow gets its own uniquely named CSRF cookie, so that concurrent
// flows (e.g. several tabs) do not clobber each other's. Flows that never
// complete (background reloads, prefetches, ...) leave theirs behind for its
// full 1h lifetime though, and enough of them make the Cookie header too large
// for the servers it is sent to. The threshold bounds that accumulation while
// still permitting a reasonable number of concurrent logins.
//
// The oldest come first in the Cookie header, as returned by r.Cookies():
// RFC 6265 section 5.4 recommends that user agents list cookies with paths of
// equal length by creation time, earliest first, as browsers do, and CSRF
// cookies all have Path=/.
// Keeping the newest lets a login in flight in another tab survive a
// background request that crosses the threshold: its cookie outlives
// maxCSRFCookies flows started after it, and only the next one evicts it.
const maxCSRFCookies = 5

func (s *Server) authRedirect(logger *logrus.Entry, w http.ResponseWriter, r *http.Request, p provider.Provider, returnUrl string, allowPrompt bool) {
	// Error indicates no cookie, generate nonce
	nonce, err := Nonce()
	if err != nil {
		logger.WithField("error", err).Error("Error generating nonce")
		http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		return
	}

	// Past the threshold, purge the oldest CSRF cookies, keeping the newest
	csrfCookies := lo.Filter(r.Cookies(), func(c *http.Cookie, _ int) bool {
		return isCSRFCookie(r, c.Name)
	})
	if excess := len(csrfCookies) - maxCSRFCookies; excess > 0 {
		for _, v := range csrfCookies[:excess] {
			http.SetCookie(w, ClearCSRFCookie(r, v))
		}
		logger.WithFields(logrus.Fields{
			"count":  len(csrfCookies),
			"purged": excess,
		}).Debug("Purged the oldest CSRF cookies")
	}

	// Set the CSRF cookie
	csrf := MakeCSRFCookie(r, nonce)
	http.SetCookie(w, csrf)

	if !config.InsecureCookie && r.Header.Get("X-Forwarded-Proto") != "https" {
		logger.Warn("You are using \"secure\" cookies for a request that was not " +
			"received via https. You should either redirect to https or pass the " +
			"\"insecure-cookie\" config option to permit cookies via http.")
	}

	// Bind the flow to this browser: the login URL carries the PKCE challenge
	// and the OIDC nonce derived from the nonce in the CSRF cookie, which the
	// callback derives again. Neither is a secret, so the login URL may still
	// be logged below. The verifier is one, and only goes to the token
	// endpoint.
	flow := DeriveFlowParams(config.secretBytes, nonce)

	// Forward them on. 303 rather than 307, which would have the browser
	// replay an unauthenticated POST, body included, to the provider.
	loginURL := p.GetLoginURL(redirectUri(r), MakeState(returnUrl, p, nonce), flow, allowPrompt)
	http.Redirect(w, r, loginURL, http.StatusSeeOther)

	logger.WithFields(logrus.Fields{
		"csrf_cookie": csrf.Name,
		"login_url":   logValue(loginURL),
	}).Debug("Set CSRF cookie and redirected to provider login url")
}

// redactedURI replaces the values of credential-bearing query parameters so
// that a request URI can safely be logged. The OAuth authorization code arrives
// as a query parameter on the callback URL, so logging the URI verbatim writes
// a live credential to the log.
//
// Everything else is copied through byte-for-byte rather than being re-encoded,
// so the logged URI still looks like the one that arrived. Re-encoding via
// url.Values would percent-escape the placeholder and rewrite untouched
// parameters, which makes the log harder to read than the raw request.
// sensitiveQueryParams are the query parameters whose values are credentials.
var sensitiveQueryParams = []string{"code", "access_token", "id_token"}

func redactedURI(uri string) string {
	head, rawQuery, hasQuery := strings.Cut(uri, "?")
	if !hasQuery {
		return uri
	}

	var b strings.Builder
	b.Grow(len(uri))
	b.WriteString(head)
	b.WriteByte('?')

	for i, pair := range strings.Split(rawQuery, "&") {
		if i > 0 {
			b.WriteByte('&')
		}

		key, _, hasValue := strings.Cut(pair, "=")
		if !hasValue {
			b.WriteString(pair)
			continue
		}

		// Parameter names are case-sensitive, and OAuth spells these lower-case.
		decodedKey, err := url.QueryUnescape(key)
		if err != nil {
			decodedKey = key
		}

		if !slices.Contains(sensitiveQueryParams, decodedKey) {
			b.WriteString(pair)
			continue
		}

		b.WriteString(key)
		b.WriteByte('=')
		b.WriteString(redactedPlaceholder)
	}

	return b.String()
}

// cookieNames lists the names of the request's cookies. Values are deliberately
// omitted: the auth cookie is a bearer credential and the CSRF cookie is a live
// login nonce, neither of which belongs in a log.
//
// The list is bounded as well: once the names, each counted with the two
// bytes of a separator such as ", ", come to more than maxLoggedURILen
// bytes, the rest are left out, and counted in a last entry, "...[N more]".
// Counting the separators bounds a list of many short names as well as one
// of a few long ones.
func cookieNames(r *http.Request) []string {
	cookies := r.Cookies()
	names := make([]string, 0, len(cookies))
	total := 0
	for i, c := range cookies {
		if total += len(c.Name) + 2; total > maxLoggedURILen {
			return append(names, fmt.Sprintf("...[%d more]", len(cookies)-i))
		}
		names = append(names, c.Name)
	}
	return names
}

// maxLoggedURILen bounds how much of a value taken from the request any log
// field or message holds, so that no log line grows with the request's
// headers. That covers every field that holds one: those s.logger sets, the
// forwarded URI, method, proto, host, source IP and cookie names, those
// RootHandler adds, and those the other handlers add, such as
// received_redirect, the redirect and provider read from the state, the
// provider's error parameter, the login URL, which carries the state, and the
// error messages that echo any of these. Each goes through logValue,
// logValueTail or logURI, or for the cookie names cookieNames. A callback URI,
// credentials and all, is well within the bound.
const maxLoggedURILen = 2048

// truncateForLog cuts s to at most maxLoggedURILen bytes, at a rune boundary,
// and returns what it keeps with a note of how many bytes it cut, or s itself
// and an empty note if it did not have to cut.
func truncateForLog(s string) (kept, note string) {
	if len(s) <= maxLoggedURILen {
		return s, ""
	}
	n := maxLoggedURILen
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n], fmt.Sprintf("...[truncated %d bytes]", len(s)-n)
}

// logValue returns s, taken from the request, fit for a log field: bounded in
// length, and with newlines stripped.
func logValue(s string) string {
	kept, note := truncateForLog(s)
	return escapeNewlines(kept) + note
}

// logValueTail is logValue for a value whose end matters most: it keeps the
// last maxLoggedURILen bytes, at a rune boundary, and notes the cut at the
// start. The right-most entries of X-Forwarded-For are those added by the
// proxies in front of the gateway, the left-most are the client's to forge,
// so keeping the start would let a client pad the header to push its address
// out of the log.
func logValueTail(s string) string {
	if len(s) <= maxLoggedURILen {
		return escapeNewlines(s)
	}
	n := len(s) - maxLoggedURILen
	for n < len(s) && !utf8.RuneStart(s[n]) {
		n++
	}
	return fmt.Sprintf("[truncated %d bytes]...", n) + escapeNewlines(s[n:])
}

// logURI is logValue for a URI, with its credentials redacted. Truncating
// first bounds the work, and cannot reveal a credential: a value cut short is
// still a value, and redacted as such. The note comes last, so that it is
// not taken for part of a value and redacted with it.
func logURI(uri string) string {
	kept, note := truncateForLog(uri)
	return redactedURI(escapeNewlines(kept)) + note
}

func (s *Server) logger(r *http.Request, handler, rule, msg string) *logrus.Entry {
	// Create logger
	logger := log.WithFields(logrus.Fields{
		"handler":   handler,
		"rule":      rule,
		"method":    logValue(r.Header.Get("X-Forwarded-Method")),
		"proto":     logValue(r.Header.Get("X-Forwarded-Proto")),
		"host":      logValue(r.Header.Get("X-Forwarded-Host")),
		"uri":       logURI(r.Header.Get("X-Forwarded-Uri")),
		"source_ip": logValueTail(strings.Join(r.Header.Values("X-Forwarded-For"), ", ")),
	})

	// Log request
	logger.WithFields(logrus.Fields{
		"cookies": cookieNames(r),
	}).Debug(msg)

	return logger
}
