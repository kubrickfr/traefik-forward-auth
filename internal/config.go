package tfa

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/samber/lo"
	"github.com/spf13/viper"
	"github.com/traPtitech/traefik-forward-auth/internal/authrule"
	"github.com/traPtitech/traefik-forward-auth/internal/provider"
	"github.com/traPtitech/traefik-forward-auth/internal/routerule"
)

var config *Config

// minSecretLength is the shortest "secret" that is accepted.
// Auth cookies are signed with HS256, for which RFC 7518 section 3.2 requires
// a key of at least the size of the hash output, that is 256 bits.
const minSecretLength = 32

// Config holds the runtime application config
type Config struct {
	// LogLevel defines logrus log level.
	// 	Allowed values: "trace", "debug", "info", "warn", "error", "fatal", "panic"
	LogLevel string `mapstructure:"log-level"`
	// LogFormat defines logrus log format.
	// 	Allowed values: "text", "json", "pretty"
	LogFormat string `mapstructure:"log-format"`

	// AuthHost defines hosts to use when returning from 3rd party auth. Comma separated.
	AuthHost []string `mapstructure:"auth-host"`
	// CookieDomains defines domains to set auth cookie on. Comma separated.
	CookieDomains []CookieDomain `mapstructure:"cookie-domains"`
	// InsecureCookie specifies to use insecure cookies.
	InsecureCookie bool `mapstructure:"insecure-cookie"`
	// CookieName defines cookie name to use.
	CookieName string `mapstructure:"cookie-name"`
	// CSRFCookieName defines CSRF cookie name to use.
	CSRFCookieName string `mapstructure:"csrf-cookie-name"`
	// Lifetime defines cookie lifetime in seconds.
	Lifetime int `mapstructure:"lifetime"`
	// CallbackPath defines callback URL path.
	CallbackPath string `mapstructure:"callback-path"`
	// Secret defines secret used for signing a token (required).
	//
	// It also keys the derivation of the PKCE verifier and the OIDC nonce of
	// each login, see DeriveFlowParams, which the gateway derives once when it
	// sends the user to the provider and again at the callback. It must
	// therefore be identical on every replica, as it already had to be for
	// the auth cookies, and changing it, besides logging every user out,
	// aborts the logins in flight: their callback fails once, and the next
	// request starts the login over.
	Secret string `mapstructure:"secret"`
	// TrustedIPAddresses define list of trusted IP addresses or IP networks (in CIDR notation) that are considered authenticated. Comma separated.
	TrustedIPAddresses []string `mapstructure:"trusted-ip-addresses"`
	// Port defines port to listen on.
	Port int `mapstructure:"port"`
	// InfoFields define dot notation of userinfo fields to save to the token.
	// Note that fields not specified here will not be saved to the token.
	// Since traefik-forward-auth is a stateless application, fields not specified here cannot be referenced from
	// `rules.<name>.auth-rule` or `headers.<name>.source`.
	InfoFields []string `mapstructure:"info-fields"`

	// Provider selects provider to use.
	// 	Allowed values: "google", "oidc", "generic-oauth"
	Provider string `mapstructure:"provider"`
	// Providers define auth providers.
	Providers provider.Providers `mapstructure:"providers"`
	// Rules define routing and auth mode rules.
	Rules map[string]*Rule `mapstructure:"rules"`
	// Headers map userinfo sources and header names to pass on.
	Headers map[string]*Header `mapstructure:"headers"`

	// Filled during transformations
	secretBytes       []byte
	lifetimeDuration  time.Duration
	trustedIPNetworks []*net.IPNet
}

func init() {
	viper.SetOptions(
		// NOTE: Bind dynamic struct fields from environment variables,
		// even without explicitly letting viper "know" that a key exists via viper.SetDefault() etc.
		// In the future, this feature flag might change: https://github.com/spf13/viper/issues/1851
		viper.ExperimentalBindStruct(),
	)
	// Automatically load from respective environment variables
	viper.AutomaticEnv()
	// Allow getting underscore-delimited environment variables via dot-delimited or hyphen-delimited key values
	// e.g. viper.Get("foo.bar") will lookup "FOO_BAR" environment variable so these can be mapped to structs
	viper.SetEnvKeyReplacer(strings.NewReplacer(".", "_", "-", "_"))

	// Set defaults
	viper.SetDefault("log-level", "warn")
	viper.SetDefault("log-format", "text")

	viper.SetDefault("cookie-name", "_forward_auth")
	viper.SetDefault("csrf-cookie-name", "_forward_auth_csrf")
	viper.SetDefault("lifetime", "43200")
	viper.SetDefault("callback-path", "/_oauth")
	viper.SetDefault("port", "4181")
	viper.SetDefault("info-fields", "email")

	viper.SetDefault("provider", "google")
	viper.SetDefault("providers.google.prompt", "select_account")
	viper.SetDefault("providers.oidc.scopes", "profile,email")
	viper.SetDefault("providers.generic-oauth.token-style", "header")
	viper.SetDefault("providers.generic-oauth.scopes", "profile,email")

	// PKCE binds the authorization code to the login flow that requested it.
	// Turn it off only for a provider that rejects the PKCE parameters, see
	// provider.OAuthProvider.PKCE.
	viper.SetDefault("providers.google.pkce", true)
	viper.SetDefault("providers.oidc.pkce", true)
	viper.SetDefault("providers.generic-oauth.pkce", true)

	// Rules default values are defined in (*Config).setup below.

	viper.SetDefault("headers.default.name", "X-Forwarded-User")
	viper.SetDefault("headers.default.source", "email")
}

// NewGlobalConfig creates a new global config
func NewGlobalConfig(location string) *Config {
	var err error
	config, err = NewConfig(location)
	if err != nil {
		fmt.Printf("%+v\n", err)
		os.Exit(1)
	}
	return config
}

// NewConfig parses configuration into a config object
func NewConfig(location string) (*Config, error) {
	var c Config

	if location != "" {
		viper.SetConfigFile(location)
		err := viper.ReadInConfig()
		if err != nil {
			return nil, err
		}
	}

	err := viper.Unmarshal(&c)
	if err != nil {
		return nil, err
	}

	err = c.setup()
	if err != nil {
		return nil, err
	}

	return &c, nil
}

// setup performs validation and setup.
func (c *Config) setup() error {
	// Check for showstopper errors
	if len(c.Secret) == 0 {
		return errors.New("\"secret\" option must be set")
	}

	// Refuse a secret too weak for the signature it backs
	if len(c.Secret) < minSecretLength {
		return fmt.Errorf("\"secret\" must be at least %d bytes, got %d", minSecretLength, len(c.Secret))
	}

	// Refuse a cookie name that starts with a prefix browsers reserve. The
	// __Host- prefix is applied wherever a cookie can carry it, see
	// hostPrefixed, and browsers refuse a cookie named with it everywhere
	// else. They refuse one named with __Secure- unless it is Secure, so under
	// "insecure-cookie" every login would loop. Browsers match the prefixes
	// case-insensitively, RFC 6265bis section 5.4, and so does this check.
	for _, opt := range []struct{ key, name string }{
		{"cookie-name", c.CookieName},
		{"csrf-cookie-name", c.CSRFCookieName},
	} {
		for _, prefix := range []string{hostCookiePrefix, "__Secure-"} {
			if len(opt.name) >= len(prefix) && strings.EqualFold(opt.name[:len(prefix)], prefix) {
				return fmt.Errorf("%q must not start with %q: the __Host- and __Secure- prefixes are reserved, and __Host- is applied automatically", opt.key, prefix)
			}
		}
	}

	// Field transformations
	c.secretBytes = []byte(c.Secret)
	if len(c.CallbackPath) > 0 && c.CallbackPath[0] != '/' {
		c.CallbackPath = "/" + c.CallbackPath
	}
	// The built-in callback and health rules share builtinRoutePriority, so
	// on a shared path the tie would go to "callback" by name, and a probe
	// made to the gateway itself would reach the callback handler
	if c.CallbackPath == healthPath {
		return fmt.Errorf("\"callback-path\" must not be %q: it collides with the built-in health probe", healthPath)
	}
	c.lifetimeDuration = time.Second * time.Duration(c.Lifetime)

	if err := c.parseTrustedNetworks(); err != nil {
		return err
	}

	// Refuse an entry given with nothing under it, such as "default:" alone,
	// which decodes to nil, rather than fail on it further on
	if name, ok := emptyEntry(c.Rules); ok {
		return fmt.Errorf("rule %q has no settings", name)
	}
	if name, ok := emptyEntry(c.Headers); ok {
		return fmt.Errorf("header %q has no settings", name)
	}

	// Add the built-in rules the operator has not defined. A rule the
	// operator defines under one of their names replaces the built-in one,
	// priority included: like any rule of the operator's, it is ranked by the
	// length of its route-rule unless it sets a priority, so that no rule
	// takes precedence for its name alone.
	if c.Rules == nil {
		c.Rules = make(map[string]*Rule)
	}
	for name, builtin := range c.builtinRules() {
		if _, ok := c.Rules[name]; !ok {
			c.Rules[name] = builtin
		}
	}

	// Auth host check
	for _, authHost := range c.AuthHost {
		match, _ := c.matchCookieDomains(authHost)
		if !match {
			return errors.New("\"auth-host\" option must match one of \"cookie-domains\"")
		}
	}

	// Setup provider
	err := c.setupProvider(c.Provider)
	if err != nil {
		return err
	}

	// Setup rules and corresponding providers
	for _, rule := range c.Rules {
		err = rule.setup(c)
		if err != nil {
			return err
		}
	}

	// Setup header rules
	for _, h := range c.Headers {
		err = h.setup(c)
		if err != nil {
			return err
		}
	}

	return nil
}

// emptyEntry returns the name of the first entry of m, in sorted order, that
// is nil, as an entry of the config given with nothing under it decodes to,
// and false if there is none.
func emptyEntry[T any](m map[string]*T) (string, bool) {
	for _, name := range slices.Sorted(maps.Keys(m)) {
		if m[name] == nil {
			return name, true
		}
	}
	return "", false
}

// builtinRoutePriority is the priority of the built-in "callback" and
// "health" rules, see builtinRules. It is above the length of any route-rule
// short of 1 MiB, which is the priority of every rule that sets none, so that
// they win on their paths over any rule of the operator's that does not set
// a higher one.
//
// Below them, a rule that matches the callback path would take the
// provider's redirect back, and every login would loop back to the
// provider: an "allow" rule on PathPrefix(`/`) at priority 100, say, or an
// overridden "default" rule, which without a priority of -10000 ranks by
// its length, 15 for PathPrefix(`/`), as any other rule does. The health
// rule only matches requests made to the gateway itself, without
// X-Forwarded-Host, so its precedence takes nothing from forwarded ones.
//
// It is only ever the priority of a built-in rule: a rule the operator
// defines, under one of these names or any other, gets the priority it
// sets, or the length of its route-rule, since the precedence that suits
// the narrow route-rules of the built-in rules would let a broad one
// outrank every other rule.
const builtinRoutePriority = 1 << 20

// healthPath is the path of the built-in health rule, see builtinRules
const healthPath = "/healthz"

// builtinRules returns the rules the gateway defines unless the operator
// does, by name: a catch-all "default" rule that authenticates, at the lowest
// priority, the "callback" rule on the callback path, and the "health" rule,
// which answers Traefik's health checks, made without X-Forwarded-Host, both
// at builtinRoutePriority. A rule the operator defines under one of these
// names replaces the built-in one, priority included.
func (c *Config) builtinRules() map[string]*Rule {
	return map[string]*Rule{
		"default": {
			Action:    "auth",
			RouteRule: "",
			Priority:  -10000,
			AuthRule:  "",
		},
		"callback": {
			Action:    "callback",
			RouteRule: fmt.Sprintf("Path(`%s`)", c.CallbackPath),
			Priority:  builtinRoutePriority,
			AuthRule:  "",
		},
		"health": {
			Action: "allow",
			// No overlay
			RouteRule: fmt.Sprintf("!HeaderRegexp(`X-Forwarded-Host`, `.+`) && Path(`%s`)", healthPath),
			Priority:  builtinRoutePriority,
			AuthRule:  "",
		},
	}
}

func (c *Config) parseTrustedNetworks() error {
	c.trustedIPNetworks = make([]*net.IPNet, len(c.TrustedIPAddresses))

	for i := range c.TrustedIPAddresses {
		addr := c.TrustedIPAddresses[i]
		if strings.Contains(addr, "/") {
			_, network, err := net.ParseCIDR(addr)
			if err != nil {
				return err
			}
			c.trustedIPNetworks[i] = network
			continue
		}

		ipAddr := net.ParseIP(addr)
		if ipAddr == nil {
			return fmt.Errorf("invalid ip address: '%s'", addr)
		}

		// A single address is a network of one, with a mask as long as the
		// address itself: /32 for IPv4, /128 for IPv6. ParseIP returns IPv4
		// addresses in their 16-byte form, so normalise them to their 4-byte
		// one first, as ParseCIDR does, for the mask length to match it.
		if v4 := ipAddr.To4(); v4 != nil {
			ipAddr = v4
		}
		bits := 8 * len(ipAddr)
		c.trustedIPNetworks[i] = &net.IPNet{
			IP:   ipAddr,
			Mask: net.CIDRMask(bits, bits),
		}
	}

	return nil
}

// GetProvider returns the provider of the given name, if it has been selected.
// Returns an error if the provider is unknown, or hasn't been selected.
func (c *Config) GetProvider(name string) (provider.Provider, error) {
	if !c.isSelectedProvider(name) {
		return nil, fmt.Errorf("unconfigured provider: %s", name)
	}

	switch name {
	case "google":
		return &c.Providers.Google, nil
	case "oidc":
		return &c.Providers.OIDC, nil
	case "generic-oauth":
		return &c.Providers.GenericOAuth, nil
	}

	return nil, fmt.Errorf("unknown provider: %s", name)
}

func (c *Config) isSelectedProvider(name string) bool {
	return name == c.Provider
}

func (c *Config) setupProvider(name string) error {
	// Check provider exists
	p, err := c.GetProvider(name)
	if err != nil {
		return err
	}

	// Setup
	if err := p.Setup(); err != nil {
		return err
	}

	return nil
}

// redactedPlaceholder replaces credential values that would otherwise be logged.
const redactedPlaceholder = "[REDACTED]"

// Redacted returns a copy of the config with every credential replaced, safe to
// write to a log.
//
// Note that each provider's oauth2.Config holds a second copy of the client
// secret, so those are cleared as well as the ClientSecret fields themselves.
// TestConfigRedactedCoversEverySecret walks the struct to check that no
// credential is missed here, including any field added in the future.
func (c *Config) Redacted() *Config {
	r := *c

	r.Secret = redactedPlaceholder
	r.secretBytes = nil

	// Google has no embedded OAuthProvider, so no oauth2.Config to clear.
	r.Providers.Google.ClientSecret = redactedPlaceholder
	r.Providers.OIDC.ClientSecret = redactedPlaceholder
	r.Providers.OIDC.Config = nil
	r.Providers.GenericOAuth.ClientSecret = redactedPlaceholder
	r.Providers.GenericOAuth.Config = nil

	return &r
}

func (c *Config) IsIPAddressAuthenticated(addresses string) (bool, error) {
	// Check only the right-most address to be safe
	split := strings.Split(addresses, ",")
	address := split[len(split)-1]
	address = strings.TrimSpace(address)

	addr := net.ParseIP(address)
	if addr == nil {
		return false, fmt.Errorf("invalid ip address: '%s'", address)
	}

	for _, n := range c.trustedIPNetworks {
		if n.Contains(addr) {
			return true, nil
		}
	}

	return false, nil
}

// Rule holds defined rules
type Rule struct {
	// Action defines auth action to take no this route.
	// 	Allowed values: "auth", "auth-no-redirect", "soft-auth", "allow", "login", "logout", "callback"
	//
	// "auth" redirects an unauthenticated request to the provider to log in.
	// "auth-no-redirect" rejects it with 401 instead, for routes that cannot act
	// on a redirect (background or XHR requests).
	// "soft-auth" lets it through with the configured headers blanked.
	Action string `mapstructure:"action"`
	// RouteRule defines router rule to determine which request matches this rule.
	// Uses traefik v3 router syntax.
	// https://doc.traefik.io/traefik/routing/routers/
	//
	// Defaults to: PathPrefix(`/`). (catch-all)
	RouteRule string `mapstructure:"route-rule"`
	// Priority defines router rule priority.
	// Same rule as traefik v3 router applies.
	// Note that 0 means the default, len(RouteRule), for every rule the
	// operator defines, whatever its name. A rule named "default", "callback"
	// or "health" replaces the built-in rule of that name, priority included,
	// so that overriding one means taking responsibility for its priority:
	// the built-in "callback" and "health" rules have builtinRoutePriority,
	// so that no other rule takes their paths, and an override of either
	// needs a priority above any rule that could also match its path, while
	// one named "default" needs -10000, that of the built-in one, to stay
	// below every other rule.
	// Rules of equal priority are tried in the order of their names.
	Priority int `mapstructure:"priority"`
	// AuthRule defines whether a user is allowed to pass *after* authenticating the user.
	// Headers will be set *only when* this AuthRule passes.
	//
	// Similar syntax with traefik v3 router applies, but with different functions:
	//
	// 	- True() : Always passes.
	// 	- In(`path`, `value1`, `value2`, ...) : Passes when the userinfo is one of the values.
	// 	- Regexp(`path`, `pattern`) : Passes when the userinfo matches the pattern.
	//
	// "path" indicates dot notation path of userinfo object, retrieved via a provider.
	//
	// Example: Regexp(`email`, `^.+@example.com$`) && !In(`id`, `not-allowed-user`)
	//
	// Defaults to: True(). (pass-all)
	AuthRule string `mapstructure:"auth-rule"`
}

// routePriority returns the priority the rule is routed at: Priority, or the
// length of RouteRule if Priority is 0.
func (r *Rule) routePriority() int {
	if r.Priority == 0 {
		return routerule.GetRulePriority(r.RouteRule)
	}
	return r.Priority
}

// setup performs validation and setup.
func (r *Rule) setup(c *Config) error {
	allowed := []string{"auth", "auth-no-redirect", "soft-auth", "allow", "login", "logout", "callback"}
	if !lo.Contains(allowed, r.Action) {
		return fmt.Errorf("invalid rule action, must be one of: %v", allowed)
	}

	// Set defaults (catch-all)
	if r.RouteRule == "" {
		r.RouteRule = "PathPrefix(`/`)"
	}
	if r.AuthRule == "" {
		r.AuthRule = "True()"
	}

	// Validate rules
	// Ensure it's not referring to non-existent keys from generated token
	_, err := authrule.NewAuthRule(r.AuthRule, c.InfoFields)
	if err != nil {
		return err
	}

	return nil
}

type Header struct {
	// Name defines header name to pass extracted value to.
	Name string `mapstructure:"name"`
	// Source is dot notation path within userinfo object to extract value from. Nested value can be accessed via dot-separated key.
	Source string `mapstructure:"source"`
}

// setup performs validation.
func (h *Header) setup(c *Config) error {
	if h.Name == "" {
		return errors.New("header \"name\" must be set")
	}
	if h.Source == "" {
		return errors.New("header value \"source\" must be set")
	}
	// Ensure it's not referring to non-existent keys from generated token
	if !lo.Contains(c.InfoFields, h.Source) {
		return fmt.Errorf("source \"%v\" of header \"%v\" is not going to be included in generated tokens - include it in \"info-fields\" config", h.Source, h.Name)
	}
	return nil
}
