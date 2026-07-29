package routerule

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// httpFuncs are the Traefik v3 router matchers.
var httpFuncs = matcherBuilderFuncs{
	"ClientIP":     expectNParameters(clientIP, 1),
	"Method":       expectNParameters(method, 1),
	"Host":         expectNParameters(host, 1),
	"HostRegexp":   expectNParameters(hostRegexp, 1),
	"Path":         expectNParameters(path, 1),
	"PathRegexp":   expectNParameters(pathRegexp, 1),
	"PathPrefix":   expectNParameters(pathPrefix, 1),
	"Header":       expectNParameters(header, 2),
	"HeaderRegexp": expectNParameters(headerRegexp, 2),
	"Query":        expectNParameters(query, 1, 2),
	"QueryRegexp":  expectNParameters(queryRegexp, 1, 2),
}

func expectNParameters(fn func(*matchersTree, ...string) error, n ...int) func(*matchersTree, ...string) error {
	return func(t *matchersTree, s ...string) error {
		if !slices.Contains(n, len(s)) {
			return fmt.Errorf("unexpected number of parameters; got %d, expected one of %v", len(s), n)
		}

		return fn(t, s...)
	}
}

func clientIP(t *matchersTree, clientIP ...string) error {
	checker, err := newIPChecker(clientIP)
	if err != nil {
		return fmt.Errorf("initializing IP checker for ClientIP matcher: %w", err)
	}

	t.matcher = func(req *http.Request) bool {
		ok, err := checker.contains(remoteAddr(req))
		if err != nil {
			logf("ClientIP matcher: could not match remote address: %v", err)
			return false
		}

		return ok
	}

	return nil
}

func method(t *matchersTree, methods ...string) error {
	method := strings.ToUpper(methods[0])

	t.matcher = func(req *http.Request) bool {
		return method == req.Method
	}

	return nil
}

func host(t *matchersTree, hosts ...string) error {
	host := hosts[0]

	if !isASCII(host) {
		return fmt.Errorf("invalid value %q for Host matcher, non-ASCII characters are not allowed", host)
	}

	host = strings.ToLower(host)

	t.matcher = func(req *http.Request) bool {
		reqHost := getCanonizedHost(req.Context())
		if len(reqHost) == 0 {
			return false
		}

		if reqHost == host {
			return true
		}

		// Check for match on trailing period on host
		if last := len(host) - 1; last >= 0 && host[last] == '.' {
			if reqHost == host[:last] {
				return true
			}
		}

		// Check for match on trailing period on request
		if last := len(reqHost) - 1; last >= 0 && reqHost[last] == '.' {
			if reqHost[:last] == host {
				return true
			}
		}

		return false
	}

	return nil
}

func hostRegexp(t *matchersTree, hosts ...string) error {
	host := hosts[0]

	if !isASCII(host) {
		return fmt.Errorf("invalid value %q for HostRegexp matcher, non-ASCII characters are not allowed", host)
	}

	re, err := regexp.Compile(host)
	if err != nil {
		return fmt.Errorf("compiling HostRegexp matcher: %w", err)
	}

	t.matcher = func(req *http.Request) bool {
		return re.MatchString(getCanonizedHost(req.Context()))
	}

	return nil
}

func path(t *matchersTree, paths ...string) error {
	path := paths[0]

	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("path %q does not start with a '/'", path)
	}

	t.matcher = func(req *http.Request) bool {
		routingPath := getRoutingPath(req)
		return routingPath != nil && *routingPath == path
	}

	return nil
}

func pathRegexp(t *matchersTree, paths ...string) error {
	path := paths[0]

	re, err := regexp.Compile(path)
	if err != nil {
		return fmt.Errorf("compiling PathRegexp matcher: %w", err)
	}

	t.matcher = func(req *http.Request) bool {
		routingPath := getRoutingPath(req)
		return routingPath != nil && re.MatchString(*routingPath)
	}

	return nil
}

func pathPrefix(t *matchersTree, paths ...string) error {
	path := paths[0]

	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("path %q does not start with a '/'", path)
	}

	t.matcher = func(req *http.Request) bool {
		routingPath := getRoutingPath(req)
		return routingPath != nil && strings.HasPrefix(*routingPath, path)
	}

	return nil
}

func header(t *matchersTree, headers ...string) error {
	key, value := http.CanonicalHeaderKey(headers[0]), headers[1]

	t.matcher = func(req *http.Request) bool {
		return slices.Contains(req.Header[key], value)
	}

	return nil
}

func headerRegexp(t *matchersTree, headers ...string) error {
	key, value := http.CanonicalHeaderKey(headers[0]), headers[1]

	re, err := regexp.Compile(value)
	if err != nil {
		return fmt.Errorf("compiling HeaderRegexp matcher: %w", err)
	}

	t.matcher = func(req *http.Request) bool {
		return slices.ContainsFunc(req.Header[key], re.MatchString)
	}

	return nil
}

func query(t *matchersTree, queries ...string) error {
	key := queries[0]

	var value string
	if len(queries) == 2 {
		value = queries[1]
	}

	t.matcher = func(req *http.Request) bool {
		values, ok := req.URL.Query()[key]
		if !ok {
			return false
		}

		return slices.Contains(values, value)
	}

	return nil
}

func queryRegexp(t *matchersTree, queries ...string) error {
	if len(queries) == 1 {
		return query(t, queries...)
	}

	key, value := queries[0], queries[1]

	re, err := regexp.Compile(value)
	if err != nil {
		return fmt.Errorf("compiling QueryRegexp matcher: %w", err)
	}

	t.matcher = func(req *http.Request) bool {
		values, ok := req.URL.Query()[key]
		if !ok {
			return false
		}

		return slices.IndexFunc(values, re.MatchString) >= 0
	}

	return nil
}

// isASCII checks if the given string contains only ASCII characters.
func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}

	return true
}
