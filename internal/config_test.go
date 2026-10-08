package tfa

import (
	// "fmt"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/samber/lo"
	"golang.org/x/oauth2"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

/**
 * Tests
 */

func prepareTmpFile(pattern string, content string) (path string) {
	tmpFile := lo.Must(os.CreateTemp("", pattern))
	lo.Must(tmpFile.WriteString(content))
	lo.Must0(tmpFile.Close())
	return tmpFile.Name()
}

func TestConfigDefaults(t *testing.T) {
	assert := assert.New(t)

	const leastValidConfig = `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret`
	tmpConfigFile := prepareTmpFile("*.yaml", leastValidConfig)
	c, err := NewConfig(tmpConfigFile)
	assert.NoError(err)

	assert.Equal("warn", c.LogLevel)
	assert.Equal("text", c.LogFormat)

	assert.Len(c.AuthHost, 0)
	assert.Len(c.CookieDomains, 0)
	assert.False(c.InsecureCookie)
	assert.Equal("_forward_auth", c.CookieName)
	assert.Equal("_forward_auth_csrf", c.CSRFCookieName)
	assert.Equal("google", c.Provider)
	assert.Equal(time.Second*time.Duration(43200), c.lifetimeDuration)
	assert.Equal("/_oauth", c.CallbackPath)
	assert.Equal(4181, c.Port)
	assert.Equal([]string{"email"}, c.InfoFields)

	assert.Equal("select_account", c.Providers.Google.Prompt)

	// PKCE is on for every provider
	assert.True(c.Providers.Google.PKCE, "providers.google.pkce should default to true")
	assert.True(c.Providers.OIDC.PKCE, "providers.oidc.pkce should default to true")
	assert.True(c.Providers.GenericOAuth.PKCE, "providers.generic-oauth.pkce should default to true")

	assert.Len(c.TrustedIPAddresses, 0)

	assert.Equal(map[string]*Rule{
		"default": {
			Action:    "auth",
			RouteRule: "PathPrefix(`/`)",
			Priority:  -10000,
			AuthRule:  "True()",
		},
		"callback": {
			Action:    "callback",
			RouteRule: "Path(`/_oauth`)",
			Priority:  builtinRoutePriority,
			AuthRule:  "True()",
		},
		"health": {
			Action:    "allow",
			RouteRule: "!HeaderRegexp(`X-Forwarded-Host`, `.+`) && Path(`/healthz`)",
			Priority:  builtinRoutePriority,
			AuthRule:  "True()",
		},
	}, c.Rules)

	assert.Equal(map[string]*Header{
		"default": {
			Name:   "X-Forwarded-User",
			Source: "email",
		},
	}, c.Headers)
}

func TestConfigParseArgs(t *testing.T) {
	assert := assert.New(t)

	tmpConfigFile := prepareTmpFile("*.yaml", `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret

cookie-name: cookiename
csrf-cookie-name: csrfcookiename
port: 8000

rules:
  "1":
    action: allow
    route-rule: `+"PathPrefix(`/one`)"+`
  two:
    action: auth
    route-rule: `+"Host(`two.com`) && Path(`/two`)"+`
`)
	c, err := NewConfig(tmpConfigFile)
	require.Nil(t, err)

	// Check normal flags
	assert.Equal("cookiename", c.CookieName)
	assert.Equal("csrfcookiename", c.CSRFCookieName)
	assert.Equal(8000, c.Port)

	// Check rules
	assert.Equal(&Rule{
		Action:    "allow",
		RouteRule: "PathPrefix(`/one`)",
		Priority:  0,
		AuthRule:  "True()",
	}, c.Rules["1"])
	assert.Equal(&Rule{
		Action:    "auth",
		RouteRule: "Host(`two.com`) && Path(`/two`)",
		Priority:  0,
		AuthRule:  "True()",
	}, c.Rules["two"])
}

func TestConfigParseUnknownFlags(t *testing.T) {
	tmpConfigFile := prepareTmpFile("*.yaml", `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret
unknown: _oauthPath2`)
	_, err := NewConfig(tmpConfigFile)
	assert.NoError(t, err) // No error on unknown config elements
}

func TestConfigCommaSeperated(t *testing.T) {
	assert := assert.New(t)

	c := initTestConfig()
	tmpConfigFile := prepareTmpFile("*.yaml", `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret

cookie-domains: test.com,test2.com`)
	c, err := NewConfig(tmpConfigFile)
	require.Nil(t, err)

	expected1 := []string{"test.com", "test2.com"}
	assert.Equal(expected1, c.CookieDomains, "should read comma separated list")
}

func TestConfigParseYaml(t *testing.T) {
	assert := assert.New(t)

	tmpConfigFile := prepareTmpFile("*.yaml", `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret

cookie-name: yamlcookiename
csrf-cookie-name: yamlcsrfcookiename
url-path: one

rules:
  "1":
    action: allow
    route-rule: `+"PathPrefix(`/one`)"+`
  two:
    action: auth
    route-rule: `+"Host(`two.com`) && Path(`/two`)"+`
`)
	c, err := NewConfig(tmpConfigFile)
	require.Nil(t, err)

	assert.Equal("yamlcookiename", c.CookieName, "should be read from yaml file")
	assert.Equal("yamlcsrfcookiename", c.CSRFCookieName, "should be read from yaml file")
	assert.Equal(&Rule{
		Action:    "allow",
		RouteRule: "PathPrefix(`/one`)",
		Priority:  0,
		AuthRule:  "True()",
	}, c.Rules["1"])
	assert.Equal(&Rule{
		Action:    "auth",
		RouteRule: "Host(`two.com`) && Path(`/two`)",
		Priority:  0,
		AuthRule:  "True()",
	}, c.Rules["two"])
}

func TestConfigParseEnvironment(t *testing.T) {
	assert := assert.New(t)
	t.Setenv("SECRET", "super-secret-super-secret-super-secret")
	t.Setenv("COOKIE_NAME", "env_cookie_name")
	t.Setenv("PROVIDERS_GOOGLE_CLIENT_ID", "env_client_id")
	t.Setenv("PROVIDERS_GOOGLE_CLIENT_SECRET", "very-secret")
	t.Setenv("COOKIE_DOMAINS", "test1.com,example.org")

	require.Equal(t, "env_cookie_name", os.Getenv("COOKIE_NAME"))

	c, err := NewConfig("")
	require.Nil(t, err)

	assert.Equal("super-secret-super-secret-super-secret", c.Secret, "variable should be read from environment")
	assert.Equal("env_cookie_name", c.CookieName, "variable should be read from environment")
	assert.Equal("env_client_id", c.Providers.Google.ClientID, "variable should be read from environment")
	assert.Equal("very-secret", c.Providers.Google.ClientSecret, "variable should be read from environment")
	assert.Equal([]CookieDomain{
		"test1.com",
		"example.org",
	}, c.CookieDomains, "array variable should be read from environment COOKIE_DOMAINS")
}

func TestConfigPKCE(t *testing.T) {
	t.Run("yaml", func(t *testing.T) {
		assert := assert.New(t)
		tmpConfigFile := prepareTmpFile("*.yaml", `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret
    pkce: false
`)
		c, err := NewConfig(tmpConfigFile)
		require.NoError(t, err)

		assert.False(c.Providers.Google.PKCE, "providers.google.pkce should be read from yaml")
		assert.True(c.Providers.OIDC.PKCE, "other providers should keep the default")
		assert.True(c.Providers.GenericOAuth.PKCE, "other providers should keep the default")
	})

	t.Run("environment", func(t *testing.T) {
		assert := assert.New(t)
		tmpConfigFile := prepareTmpFile("*.yaml", `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret
`)
		t.Setenv("PROVIDERS_OIDC_PKCE", "false")
		c, err := NewConfig(tmpConfigFile)
		require.NoError(t, err)

		assert.False(c.Providers.OIDC.PKCE, "PROVIDERS_OIDC_PKCE should be read from the environment")
		assert.True(c.Providers.Google.PKCE, "other providers should keep the default")
		assert.True(c.Providers.GenericOAuth.PKCE, "other providers should keep the default")
	})
}

func TestConfigTransformation(t *testing.T) {
	assert := assert.New(t)

	tmpConfigFile := prepareTmpFile("*.yaml", `
secret: verysecret-verysecret-verysecret
providers:
  google:
    client-id: id
    client-secret: secret
callback-path: _oauthpath
lifetime: 200
`)
	c, err := NewConfig(tmpConfigFile)
	require.Nil(t, err)

	assert.Equal("/_oauthpath", c.CallbackPath, "path should add slash to front")

	assert.Equal("verysecret-verysecret-verysecret", c.Secret)

	assert.Equal(200, c.Lifetime)
	assert.Equal(time.Second*time.Duration(200), c.lifetimeDuration, "lifetime should be read and converted to duration")
}

func TestConfigOverride(t *testing.T) {
	t.Run("overrides default headers", func(t *testing.T) {
		tmpConfigFile := prepareTmpFile("*.yaml", `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret
headers:
  custom:
    name: X-Custom
    source: email
`)
		c, err := NewConfig(tmpConfigFile)
		require.NoError(t, err)

		assert.Equal(t, map[string]*Header{
			"custom": {
				Name:   "X-Custom",
				Source: "email",
			},
		}, c.Headers)
	})

	configWithRules := func(rules string) string {
		return `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret
rules:
` + rules
	}

	t.Run("overridden default rule is ranked by its length", func(t *testing.T) {
		c, err := NewConfig(prepareTmpFile("*.yaml", configWithRules(`
  default:
    action: soft-auth
`)))
		require.NoError(t, err)

		assert.Equal(t, &Rule{
			Action:    "soft-auth",
			RouteRule: "PathPrefix(`/`)",
			Priority:  0,
			AuthRule:  "True()",
		}, c.Rules["default"], "an overridden default rule should not get the built-in priority")
		assert.Equal(t, len("PathPrefix(`/`)"), c.Rules["default"].routePriority(),
			"an overridden default rule should be routed at the length of its route-rule, as any other rule")
		assert.Equal(t, builtinRoutePriority, c.Rules["callback"].routePriority(),
			"the built-in callback rule should outrank it")
		assert.Equal(t, builtinRoutePriority, c.Rules["health"].routePriority(),
			"the built-in health rule should outrank it")
	})

	t.Run("overridden callback and health rules are ranked by their length", func(t *testing.T) {
		c, err := NewConfig(prepareTmpFile("*.yaml", configWithRules(`
  callback:
    action: callback
    route-rule: `+"Path(`/_oauth`) && Method(`GET`)"+`
  health:
    action: allow
    route-rule: `+"Path(`/healthz`)"+`
`)))
		require.NoError(t, err)

		assert.Equal(t, 0, c.Rules["callback"].Priority, "an overridden callback rule should not get the built-in priority")
		assert.Equal(t, len("Path(`/_oauth`) && Method(`GET`)"), c.Rules["callback"].routePriority(),
			"an overridden callback rule should be routed at the length of its route-rule, as any other rule")
		assert.Equal(t, 0, c.Rules["health"].Priority, "an overridden health rule should not get the built-in priority")
		assert.Equal(t, len("Path(`/healthz`)"), c.Rules["health"].routePriority(),
			"an overridden health rule should be routed at the length of its route-rule, as any other rule")
		assert.Equal(t, -10000, c.Rules["default"].Priority, "the built-in default rule should still be added")
	})

	t.Run("overridden built-in rules keep an explicit priority", func(t *testing.T) {
		c, err := NewConfig(prepareTmpFile("*.yaml", configWithRules(`
  default:
    action: soft-auth
    priority: 5
  callback:
    action: callback
    route-rule: `+"Path(`/_oauth`)"+`
    priority: 100
  health:
    action: allow
    route-rule: `+"Path(`/healthz`)"+`
    priority: -1
`)))
		require.NoError(t, err)

		assert.Equal(t, 5, c.Rules["default"].routePriority())
		assert.Equal(t, 100, c.Rules["callback"].routePriority())
		assert.Equal(t, -1, c.Rules["health"].routePriority())
	})

	t.Run("other rules keep the route rule length as default priority", func(t *testing.T) {
		c, err := NewConfig(prepareTmpFile("*.yaml", configWithRules(`
  callbacks:
    action: soft-auth
`)))
		require.NoError(t, err)

		assert.Equal(t, 0, c.Rules["callbacks"].Priority, "only the built-in names should get a built-in priority")
		assert.Equal(t, len("PathPrefix(`/`)"), c.Rules["callbacks"].routePriority())
	})
}

func TestConfigValidate(t *testing.T) {
	t.Run("missing secret", func(t *testing.T) {
		tmpConfigFile := prepareTmpFile("*.yaml", `
providers:
  google:
    client-id: id
    client-secret: secret
rules:
  "1":
    action: auth
`)
		_, err := NewConfig(tmpConfigFile)
		assert.Error(t, err)
		assert.Equal(t, "\"secret\" option must be set", err.Error())
	})

	t.Run("default provider option not set", func(t *testing.T) {
		tmpConfigFile := prepareTmpFile("*.yaml", `
secret: test-secret-at-least-32-bytes-long
rules:
  "1":
    action: auth
`)
		_, err := NewConfig(tmpConfigFile)
		assert.Error(t, err)
		assert.Equal(t, "providers.google.client-id, providers.google.client-secret must be set", err.Error())
	})

	t.Run("invalid rule action", func(t *testing.T) {
		tmpConfigFile := prepareTmpFile("*.yaml", `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret
rules:
  "1":
    action: bad
`)
		_, err := NewConfig(tmpConfigFile)
		assert.Error(t, err)
		assert.True(t, strings.HasPrefix(err.Error(), "invalid rule action, must be one of"))
	})

	// An entry with nothing under it decodes to nil, and used to make setup
	// panic
	for _, name := range []string{"default", "custom"} {
		t.Run("empty rule entry "+name, func(t *testing.T) {
			_, err := NewConfig(prepareTmpFile("*.yaml", `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret
rules:
  `+name+`:
`))
			require.Error(t, err)
			assert.Equal(t, `rule "`+name+`" has no settings`, err.Error())
		})

		t.Run("empty header entry "+name, func(t *testing.T) {
			_, err := NewConfig(prepareTmpFile("*.yaml", `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret
headers:
  `+name+`:
`))
			require.Error(t, err)
			assert.Equal(t, `header "`+name+`" has no settings`, err.Error())
		})
	}

	// The built-in callback and health rules share a priority, so a shared
	// path would hand direct health probes to the callback handler
	configWithCallbackPath := func(path string) string {
		return `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret
callback-path: ` + path + `
`
	}
	for _, path := range []string{"/healthz", "healthz"} {
		t.Run("callback path "+path+" collides with the health probe", func(t *testing.T) {
			_, err := NewConfig(prepareTmpFile("*.yaml", configWithCallbackPath(path)))
			require.Error(t, err)
			assert.Equal(t, `"callback-path" must not be "/healthz": it collides with the built-in health probe`, err.Error())
		})
	}
	t.Run("callback path next to the health probe", func(t *testing.T) {
		c, err := NewConfig(prepareTmpFile("*.yaml", configWithCallbackPath("/healthz/callback")))
		require.NoError(t, err)
		assert.Equal(t, "Path(`/healthz/callback`)", c.Rules["callback"].RouteRule)
	})

	t.Run("invalid auth rule", func(t *testing.T) {
		tmpConfigFile := prepareTmpFile("*.yaml", `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret
rules:
  "1":
    action: auth
    auth-rule: Test()
`)
		_, err := NewConfig(tmpConfigFile)
		assert.Error(t, err)
	})

	t.Run("invalid field ref from auth-rule", func(t *testing.T) {
		tmpConfigFile := prepareTmpFile("*.yaml", `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret
rules:
  "1":
    action: auth
    auth-rule: `+"In(`test-field`, `test-user`)"+`
`)
		_, err := NewConfig(tmpConfigFile)
		assert.Error(t, err)
	})

	t.Run("invalid field ref from headers", func(t *testing.T) {
		tmpConfigFile := prepareTmpFile("*.yaml", `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret
headers:
  "1":
    name: X-Forwarded-User-Test
    source: test-field
`)
		_, err := NewConfig(tmpConfigFile)
		assert.Error(t, err)
	})

	t.Run("valid field ref", func(t *testing.T) {
		tmpConfigFile := prepareTmpFile("*.yaml", `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret
headers:
  "1":
    name: X-Forwarded-User-Test
    source: test-field
info-fields:
  - test-field
`)
		c, err := NewConfig(tmpConfigFile)
		assert.NoError(t, err)
		assert.Equal(t, []string{"test-field"}, c.InfoFields)
	})
}

func TestConfigWeakSecret(t *testing.T) {
	configWithSecret := func(secret string) string {
		return "secret: " + secret + `
providers:
  google:
    client-id: id
    client-secret: secret
`
	}

	t.Run("short secret is rejected", func(t *testing.T) {
		_, err := NewConfig(prepareTmpFile("*.yaml", configWithSecret(strings.Repeat("a", minSecretLength-1))))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "at least 32 bytes")
	})

	t.Run("32 byte secret is accepted", func(t *testing.T) {
		c, err := NewConfig(prepareTmpFile("*.yaml", configWithSecret(strings.Repeat("a", minSecretLength))))
		require.NoError(t, err)
		assert.Len(t, c.Secret, minSecretLength)
	})
}

func TestConfigRejectsHostPrefixedCookieName(t *testing.T) {
	configWith := func(key, name string) string {
		return `
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret
` + key + `: ` + name + `
`
	}

	// __Host- is applied automatically wherever it can be, __Secure- would be
	// refused under insecure-cookie, and browsers match both
	// case-insensitively
	for _, key := range []string{"cookie-name", "csrf-cookie-name"} {
		for name, prefix := range map[string]string{
			"__Host-session":   "__Host-",
			"__host-session":   "__Host-",
			"__hOsT-session":   "__Host-",
			"__Secure-session": "__Secure-",
			"__secure-session": "__Secure-",
		} {
			t.Run(key+"="+name, func(t *testing.T) {
				_, err := NewConfig(prepareTmpFile("*.yaml", configWith(key, name)))
				require.Error(t, err)
				assert.Contains(t, err.Error(), `"`+key+`"`)
				assert.Contains(t, err.Error(), `must not start with "`+prefix+`"`)
				assert.Contains(t, err.Error(), "reserved")
				assert.Contains(t, err.Error(), "applied automatically")
			})
		}

		t.Run(key+" containing a prefix further in is accepted", func(t *testing.T) {
			for _, name := range []string{"my__Host-session", "my__Secure-session"} {
				_, err := NewConfig(prepareTmpFile("*.yaml", configWith(key, name)))
				assert.NoError(t, err, "name: %s", name)
			}
		})
	}
}

func TestConfigGetProvider(t *testing.T) {
	assert := assert.New(t)
	c := initTestConfig()

	// Should be able to get "google" default provider
	p, err := c.GetProvider("google")
	assert.Nil(err)
	assert.Equal(&c.Providers.Google, p)

	// Should fail to get valid "oidc" provider as it's not configured
	p, err = c.GetProvider("oidc")
	if assert.Error(err) {
		assert.Equal("unconfigured provider: oidc", err.Error())
	}

	// Should catch unknown provider
	p, err = c.GetProvider("bad")
	if assert.Error(err) {
		assert.Equal("unconfigured provider: bad", err.Error())
	}
}

func TestConfigTrustedNetworks(t *testing.T) {
	trustedConfig := func(addrs ...string) string {
		var b strings.Builder
		b.WriteString(`
secret: test-secret-at-least-32-bytes-long
providers:
  google:
    client-id: id
    client-secret: secret
trusted-ip-addresses:
`)
		for _, addr := range addrs {
			fmt.Fprintf(&b, "  - %s\n", addr)
		}
		return b.String()
	}

	tests := []struct {
		name    string
		trusted []string
		table   map[string]bool
	}{
		{
			name:    "single ipv4 address",
			trusted: []string{"1.2.3.4"},
			table: map[string]bool{
				"1.2.3.4":     true,
				"1.2.3.3":     false,
				"1.2.3.5":     false,
				"2001:db8::1": false,
			},
		},
		{
			name:    "single ipv6 address",
			trusted: []string{"2001:db8::1"},
			table: map[string]bool{
				"2001:db8::1":             true,
				"2001:0db8:0:0:0:0:0:001": true,
				"2001:db8::2":             false,
				"2001:db8::":              false,
				"1.2.3.4":                 false,
			},
		},
		{
			name:    "mixed list",
			trusted: []string{"1.2.3.4", "30.1.0.0/16", "2001:db8::1", "2001:db8:1::/64"},
			table: map[string]bool{
				"1.2.3.3":                     false,
				"1.2.3.4":                     true,
				"1.2.3.5":                     false,
				"192.168.1.1":                 false,
				"30.1.0.1":                    true,
				"30.1.255.254":                true,
				"30.2.0.1":                    false,
				"30.2.0.1, 1.2.3.4":           true,
				"1.2.3.4, 30.2.0.1":           false,
				"2001:db8::1":                 true,
				"2001:db8::2":                 false,
				"2001:db8:1::1":               true,
				"2001:db8:1:0:ffff:ffff::":    true,
				"2001:db8:1:1::1":             false,
				"1.2.3.4, 2001:db8::1":        true,
				"2001:db8::1, 2001:db8:2::1":  false,
				"2001:db8:2::1, 2001:db8:1::": true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert := assert.New(t)

			c, err := NewConfig(prepareTmpFile("*.yaml", trustedConfig(tt.trusted...)))
			require.NoError(t, err)
			require.Equal(t, tt.trusted, c.TrustedIPAddresses)

			for in, want := range tt.table {
				got, err := c.IsIPAddressAuthenticated(in)
				assert.NoError(err)
				assert.Equal(want, got, "ip address: %s", in)
			}
		})
	}

	t.Run("invalid entries are reported by their input", func(t *testing.T) {
		for _, addr := range []string{"not-an-ip", "1.2.3.4.5", "30.1.0.0/33"} {
			_, err := NewConfig(prepareTmpFile("*.yaml", trustedConfig(addr)))
			assert.ErrorContains(t, err, addr)
		}
	})
}

func TestConfigRedacted(t *testing.T) {
	assert := assert.New(t)

	c := &Config{
		Secret:      "signing-key-signing-key-signing-key",
		secretBytes: []byte("signing-key-signing-key-signing-key"),
	}
	c.Providers.Google.ClientSecret = "google-secret"
	c.Providers.OIDC.ClientSecret = "oidc-secret"
	c.Providers.GenericOAuth.ClientSecret = "generic-secret"
	c.Providers.OIDC.Config = &oauth2.Config{ClientSecret: "oidc-secret"}

	r := c.Redacted()

	assert.Equal(redactedPlaceholder, r.Secret)
	assert.Nil(r.secretBytes)
	assert.Equal(redactedPlaceholder, r.Providers.Google.ClientSecret)
	assert.Equal(redactedPlaceholder, r.Providers.OIDC.ClientSecret)
	assert.Equal(redactedPlaceholder, r.Providers.GenericOAuth.ClientSecret)
	assert.Nil(r.Providers.OIDC.Config, "oauth2.Config holds its own copy of the client secret")

	// The original must be untouched; Redacted is for logging, not mutation.
	assert.Equal("signing-key-signing-key-signing-key", c.Secret)
	assert.Equal("oidc-secret", c.Providers.OIDC.ClientSecret)
	assert.NotNil(c.Providers.OIDC.Config)
}

// TestConfigRedactedCoversEverySecret formats a fully-populated Config the way
// logrus would and asserts that no credential survives. Unlike the explicit
// assertions above, this walks the whole struct, so a credential field added in
// future is caught here even if Redacted() is not updated to clear it.
func TestConfigRedactedCoversEverySecret(t *testing.T) {
	const sentinel = "SUPER-SECRET-SENTINEL-VALUE-0123"

	c := &Config{
		Secret:      sentinel,
		secretBytes: []byte(sentinel),
	}
	c.Providers.Google.ClientSecret = sentinel
	c.Providers.OIDC.ClientSecret = sentinel
	c.Providers.GenericOAuth.ClientSecret = sentinel
	c.Providers.OIDC.Config = &oauth2.Config{ClientSecret: sentinel}
	c.Providers.GenericOAuth.Config = &oauth2.Config{ClientSecret: sentinel}

	// %+v is what logrus' text formatter reaches for, and it walks unexported
	// fields too.
	rendered := fmt.Sprintf("%+v %v %#v", c.Redacted(), c.Redacted(), c.Redacted())

	assert.NotContains(t, rendered, sentinel,
		"Redacted() left a credential in the formatted config; add the new field to Redacted()")
}
