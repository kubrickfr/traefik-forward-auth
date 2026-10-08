package routerule

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

type matcherBuilderFuncs map[string]matcherBuilderFunc

type matcherBuilderFunc func(*matchersTree, ...string) error

// MatcherFunc reports whether a request matches.
type MatcherFunc func(*http.Request) bool

// logf reports a condition that should not occur at runtime. It is a variable
// so that the embedding package can route it to its own logger.
var logf = func(format string, args ...any) {}

// SetLogger installs the function used to report unexpected runtime conditions.
func SetLogger(fn func(format string, args ...any)) {
	if fn != nil {
		logf = fn
	}
}

// Muxer routes requests to handlers according to Traefik v3 router rules.
//
// Unlike Traefik's muxer, this one canonicalises the request host itself rather
// than relying on a separate decorator middleware having run first.
type Muxer struct {
	routes         routes
	parser         *parser
	defaultHandler http.Handler
}

// NewMuxer returns a new muxer instance.
func NewMuxer() (*Muxer, error) {
	p, err := newParser(httpFuncs)
	if err != nil {
		return nil, fmt.Errorf("building rule parser: %w", err)
	}

	return &Muxer{
		parser:         p,
		defaultHandler: http.NotFoundHandler(),
	}, nil
}

// SetDefaultHandler sets the handler used when no route matches.
func (m *Muxer) SetDefaultHandler(handler http.Handler) {
	m.defaultHandler = handler
}

// GetRulePriority computes the default priority for a rule, which is its length.
func GetRulePriority(rule string) int {
	return len(rule)
}

// AddRoute adds a new route to the muxer. Higher priority routes are tried first.
func (m *Muxer) AddRoute(rule string, priority int, handler http.Handler) error {
	matchers, err := m.parser.parse(rule)
	if err != nil {
		return fmt.Errorf("error while parsing rule %s: %w", rule, err)
	}

	m.routes = append(m.routes, &route{
		handler:  handler,
		matchers: matchers,
		priority: priority,
	})

	sort.Stable(m.routes)

	return nil
}

// ServeHTTP forwards the request to the handler of the highest-priority
// matching route, or to the default handler if none match.
func (m *Muxer) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	req, i, err := m.match(req)
	if err != nil {
		logf("unable to add routing path to request context: %v", err)
		rw.WriteHeader(http.StatusBadRequest)
		return
	}

	if i < 0 {
		m.defaultHandler.ServeHTTP(rw, req)
		return
	}

	m.routes[i].handler.ServeHTTP(rw, req)
}

// Match reports which route ServeHTTP would hand req to, without serving it:
// the index of that route among the muxer's routes, ordered by descending
// priority, and true, or -1 and false when no route matches. The index stays
// valid until the next AddRoute. A request that cannot be prepared for routing,
// which ServeHTTP answers with a 400, matches no route. req is not modified.
func (m *Muxer) Match(req *http.Request) (int, bool) {
	_, i, err := m.match(req)
	if err != nil || i < 0 {
		return -1, false
	}
	return i, true
}

// match prepares req for routing and returns the prepared request with the
// index of the first route that matches it, or -1 if none does. It is the
// only place routes are matched, so Match and ServeHTTP cannot disagree.
func (m *Muxer) match(req *http.Request) (*http.Request, int, error) {
	req, err := withRoutingPath(req)
	if err != nil {
		return nil, -1, err
	}

	req = withCanonizedHost(req)

	for i, route := range m.routes {
		if route.matchers.match(req) {
			return req, i, nil
		}
	}

	return req, -1, nil
}

type contextKey string

const (
	routingPathKey   contextKey = "routing-path"
	canonizedHostKey contextKey = "canonized-host"
)

// reservedCharacters maps the percent-encoded form to the ASCII form of the
// reserved characters per RFC 3986 section 2.2. By extension to section 2.1 the
// percent character is also treated as reserved, because decoding it would
// change the meaning of the URL.
//
// NOTE: keys are upper-case, mirroring upstream. A lower-case encoding such as
// %2f therefore does not match and is decoded as if unreserved. Inside Traefik
// the entrypoint normalises the request path before the muxer sees it; this
// project routes on a URL parsed straight out of X-Forwarded-Uri, so it does
// not get that normalisation. See TestRoutingPathReservedCharacterCase.
var reservedCharacters = map[string]rune{
	"%3A": ':',
	"%2F": '/',
	"%3F": '?',
	"%23": '#',
	"%5B": '[',
	"%5D": ']',
	"%40": '@',
	"%21": '!',
	"%24": '$',
	"%26": '&',
	"%27": '\'',
	"%28": '(',
	"%29": ')',
	"%2A": '*',
	"%2B": '+',
	"%2C": ',',
	"%3B": ';',
	"%3D": '=',
	"%25": '%',
}

// getRoutingPath retrieves the routing path from the request context, or nil if
// it is not set.
func getRoutingPath(req *http.Request) *string {
	routingPath, ok := req.Context().Value(routingPathKey).(string)
	if !ok {
		return nil
	}
	return &routingPath
}

// withRoutingPath decodes non-reserved characters in the EscapedPath and stores
// the result in the request context for routing. This lets a rule use the
// decoded form of non-reserved characters, so PathPrefix(`/foo bar`) matches a
// request for /foo%20bar.
func withRoutingPath(req *http.Request) (*http.Request, error) {
	if req.URL == nil {
		return nil, errors.New("request has no URL")
	}

	escapedPath := req.URL.EscapedPath()

	var b strings.Builder
	for i := 0; i < len(escapedPath); i++ {
		if escapedPath[i] != '%' {
			b.WriteByte(escapedPath[i])
			continue
		}

		// The standard library rejects invalid percent-encodings, so this
		// should be unreachable. It discards a trailing percent character.
		if i+2 >= len(escapedPath) {
			return nil, errors.New("invalid percent-encoding at the end of the URL path")
		}

		encodedCharacter := escapedPath[i : i+3]
		if _, reserved := reservedCharacters[encodedCharacter]; reserved {
			b.WriteString(encodedCharacter)
		} else {
			decodedCharacter, err := url.PathUnescape(encodedCharacter)
			if err != nil {
				return nil, errors.New("invalid percent-encoding in URL path")
			}
			b.WriteString(decodedCharacter)
		}

		i += 2
	}

	return req.WithContext(context.WithValue(req.Context(), routingPathKey, b.String())), nil
}

// getCanonizedHost retrieves the canonicalised request host from the context.
func getCanonizedHost(ctx context.Context) string {
	if val, ok := ctx.Value(canonizedHostKey).(string); ok {
		return val
	}

	return ""
}

// withCanonizedHost stores the lower-cased, port-stripped request host in the
// context, which is what the Host and HostRegexp matchers compare against.
func withCanonizedHost(req *http.Request) *http.Request {
	host := strings.ToLower(strings.TrimSpace(parseHost(req.Host)))
	return req.WithContext(context.WithValue(req.Context(), canonizedHostKey, host))
}

// parseHost strips the port from a host, coping with IPv6 literals.
func parseHost(addr string) string {
	if !strings.Contains(addr, ":") {
		// IPv4 without port, or empty address.
		return addr
	}

	// IPv4 with port, or IPv6.
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		if addr[0] == '[' && addr[len(addr)-1] == ']' {
			return addr[1 : len(addr)-1]
		}
		return addr
	}

	return host
}

// routes implements sort.Interface, ordering by descending priority.
type routes []*route

func (r routes) Len() int           { return len(r) }
func (r routes) Swap(i, j int)      { r[i], r[j] = r[j], r[i] }
func (r routes) Less(i, j int) bool { return r[i].priority > r[j].priority }

// route pairs the matchers for a rule with the handler that serves it.
type route struct {
	matchers matchersTree
	handler  http.Handler
	// priority disambiguates rules that both match a request. Defaults to the
	// length of the rule when not set explicitly.
	priority int
}

// matchersTree is the parsed rule: either a leaf holding a matcher, or an
// operator combining two subtrees.
type matchersTree struct {
	// matcher is set on leaves only, and is mutually exclusive with left/right.
	matcher MatcherFunc
	// operator combines left and right. Either "and" or "or".
	operator string
	left     *matchersTree
	right    *matchersTree
}

func (m *matchersTree) match(req *http.Request) bool {
	if m == nil {
		// Unreachable: parsing rejects this.
		logf("rule matcher is nil")
		return false
	}

	if m.matcher != nil {
		return m.matcher(req)
	}

	switch m.operator {
	case orOperator:
		return m.left.match(req) || m.right.match(req)
	case andOperator:
		return m.left.match(req) && m.right.match(req)
	default:
		// Unreachable: parsing rejects this.
		logf("invalid rule operator %q", m.operator)
		return false
	}
}

func (m *matchersTree) addRule(rule *tree, funcs matcherBuilderFuncs) error {
	switch rule.Matcher {
	case andOperator, orOperator:
		m.operator = rule.Matcher
		m.left = &matchersTree{}
		if err := m.left.addRule(rule.RuleLeft, funcs); err != nil {
			return fmt.Errorf("error while adding rule %s: %w", rule.Matcher, err)
		}

		m.right = &matchersTree{}
		return m.right.addRule(rule.RuleRight, funcs)

	default:
		if err := checkRule(rule); err != nil {
			return fmt.Errorf("error while checking rule %s: %w", rule.Matcher, err)
		}

		if err := funcs[rule.Matcher](m, rule.Value...); err != nil {
			return fmt.Errorf("error while adding rule %s: %w", rule.Matcher, err)
		}

		if rule.Not {
			matcherFunc := m.matcher
			m.matcher = func(req *http.Request) bool {
				return !matcherFunc(req)
			}
		}
	}

	return nil
}
