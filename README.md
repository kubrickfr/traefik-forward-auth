# Traefik Forward Auth

A minimal forward authentication service that provides OAuth/SSO login and authentication for the [traefik](https://github.com/traefik/traefik) reverse proxy/load balancer.

## @traPtitech fork notes

This is a further fork of [jordemort/traefik-forward-auth](https://github.com/jordemort/traefik-forward-auth).
This is to build upon the `jordemort/traefik-forward-auth` work of merging several upstream PRs,
especially the custom user key support in pull/159.

This fork is **NOT** backwards-compatible with upstream releases.
Read below to see major (breaking) changes from upstream.

Further customization notes:

- Allows "soft-auth" mode instead of the usual "auth" mode which forces authentication.
    - Requests with our header will be passed with the user header, while other requests will also be passed through with empty user header value.
- Route rules follow the traefik v3 syntax.
    - They are matched by an in-tree port of traefik's v3 rule matcher (`internal/routerule`), so the build no longer depends on traefik itself.
- Configuration revamp to use github.com/spf13/viper.
    - Allows ease parsing and configuration from env, yaml, json, or toml files.
    - Instead, no longer accepts configurations from CLI args.
    - Several field names have been changed alongside to be more consistent overall.
- Use JWT (Json Web Token) instead of re-inventing the original token format.
- Dynamic mapping of userinfo values to header values.
- More expressive traefik-like language to replace the 'whitelist' and email 'domain' user filtering.

Despite quite a few breaking changes from upstream, it still supports the same basic usage,
and even more advanced dynamic usages.

### Releases

Releases of this fork are published to the [GitHub Container Registry](https://github.com/traPtitech/traefik-forward-auth/pkgs/container/traefik-forward-auth).

## Fork notes

This is yet another fork of [thomseddon/traefik-forward-auth](https://github.com/thomseddon/traefik-forward-auth).
I have merged several pull requests that have not (yet?) been merged upstream:

- https://github.com/thomseddon/traefik-forward-auth/pull/77
- https://github.com/thomseddon/traefik-forward-auth/pull/159
- https://github.com/thomseddon/traefik-forward-auth/pull/281
- https://github.com/thomseddon/traefik-forward-auth/pull/295
- https://github.com/thomseddon/traefik-forward-auth/pull/327

The Dockerfile has been switched from Alpine to using the official Go container for building the binary and a [distroless](https://github.com/GoogleContainerTools/distroless) image for runtime.

I wrote [a blog post](https://jordemort.dev/blog/single-sign-on-with-mastodon/) about how I use this.
Note that I only use the Generic OAuth provider.
I haven't tried using the other providers, but all the tests still pass.

## Why?

- Seamlessly overlays any http service with a single endpoint (see: `callback-path` in [Configuration](#configuration))
- Supports multiple providers including Google and OpenID Connect (supported by Azure, Github, Salesforce etc.)
- Supports multiple domains/subdomains by dynamically generating redirect_uri's
- Allows authentication to be selectively applied/bypassed based on request parameters (see `rules` in [Configuration](#configuration))
- Supports use of centralised authentication host/redirect_uri (see `auth-host` in [Configuration](#configuration))
- Allows authentication to persist across multiple domains (see `cookie-domains` in [Configuration](#configuration))
- Supports extended authentication beyond Google token lifetime (see: `lifetime` in [Configuration](#configuration))

# Contents

- [Releases](#releases)
- [Usage](#usage)
  - [Simple](#simple)
  - [Advanced](#advanced)
  - [Provider Setup](#provider-setup)
    - [PKCE and nonce](#pkce-and-nonce)
    - [Restricting users by email](#restricting-users-by-email)
- [Configuration](#configuration)
  - [Upgrading](#upgrading)
  - [Command-line Args](#command-line-args)
  - [File / Env Configuration](#file--env-configuration)
  - [Option Details](#option-details)
    - [Path rules and backend normalisation](#path-rules-and-backend-normalisation)
- [Concepts](#concepts)
  - [Deployment requirements](#deployment-requirements)
  - [Forwarded Headers](#forwarded-headers)
  - [Cookies](#cookies)
  - [Applying Authentication](#applying-authentication)
    - [Global Authentication](#global-authentication)
    - [Selective Ingress Authentication in Kubernetes](#selective-ingress-authentication-in-kubernetes)
    - [Selective Container Authentication with Docker](#selective-container-authentication-with-docker)
    - [Rules Based Authentication](#rules-based-authentication)
  - [Operation Modes](#operation-modes)
    - [Overlay Mode](#overlay-mode)
    - [Auth Host Mode](#auth-host-mode)
  - [Authenticating requests that cannot follow a redirect](#authenticating-requests-that-cannot-follow-a-redirect)
  - [Logging in](#logging-in)
  - [Logging Out](#logging-out)
- [Copyright](#copyright)
- [License](#license)

## Usage

#### Simple:

See below for instructions on how to setup your [Provider Setup](#provider-setup).

docker-compose.yml:

```yaml
services:
  traefik:
    image: traefik:v3
    command:
      - --providers.docker=true
      - --providers.docker.exposedByDefault=false
      - --entrypoints.websecure.address=:443
      - --entrypoints.websecure.http.tls=true
      - --entrypoints.websecure.http.aliasHeadersStrategy=delete
    ports:
      - "443:443"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    networks: [apps, auth]

  traefik-forward-auth:
    image: ghcr.io/<your-fork>/traefik-forward-auth:latest # the image you publish from your fork
    environment:
      - PROVIDERS_GOOGLE_CLIENT_ID=your-client-id
      - PROVIDERS_GOOGLE_CLIENT_SECRET=your-client-secret
      - SECRET=${SECRET:?set SECRET to the output of openssl rand -hex 32}
    networks: [auth]

  whoami:
    image: traefik/whoami
    labels:
      - "traefik.enable=true"
      - "traefik.http.routers.whoami.rule=Host(`whoami.mycompany.com`)"
      - "traefik.http.routers.whoami.middlewares=traefik-forward-auth"
      - "traefik.http.middlewares.traefik-forward-auth.forwardauth.address=http://traefik-forward-auth:4181"
      - "traefik.http.middlewares.traefik-forward-auth.forwardauth.authResponseHeaders=X-Forwarded-User"
      - "traefik.http.middlewares.traefik-forward-auth.forwardauth.trustForwardHeader=false"
    networks: [apps]

networks:
  apps:
  auth:
```

This example reads the signing secret from the `SECRET` environment variable (or a `.env` file next to it), and compose refuses to start the stack without it, e.g. run `SECRET=$(openssl rand -hex 32) docker compose up`.

Traefik serves HTTPS with its default self-signed certificate, which is enough to try it out: the cookies are `Secure` and need HTTPS (see `insecure-cookie`). The forward-auth service has no published port and no traefik labels, the middleware being declared on `whoami` instead, so that nothing but the middleware can reach it, see [Deployment requirements](#deployment-requirements).

#### Advanced:

The [examples/docker-compose](examples/docker-compose/) directory has complete, commented files, each with an HTTP to HTTPS redirect and the service on a network of its own with traefik:

- [docker-compose.yml](examples/docker-compose/docker-compose.yml) - overlay mode with the Google provider
- [docker-compose-auth-host.yml](examples/docker-compose/docker-compose-auth-host.yml) - a central auth host, with a cookie domain
- [docker-compose-oidc.yml](examples/docker-compose/docker-compose-oidc.yml) - an OpenID Connect provider, with an `email_verified` rule read from a configuration file

#### Provider Setup

Below are some general notes on provider setup, specific instructions and examples for a number of providers can be found on the [Provider Setup](https://github.com/thomseddon/traefik-forward-auth/wiki/Provider-Setup) wiki page.

##### Google

Head to https://console.developers.google.com and make sure you've switched to the correct email account.

Create a new project then search for and select "Credentials" in the search bar. Fill out the "OAuth Consent Screen" tab.

Click "Create Credentials" > "OAuth client ID". Select "Web Application", fill in the name of your app, skip "Authorized JavaScript origins" and fill "Authorized redirect URIs" with all the domains you will allow authentication from, appended with the `callback-path` (e.g. https://app.test.com/_oauth)

You must set the `providers.google.client-id` and `providers.google.client-secret` config options.

You can also set:
- `providers.google.prompt` - The OpenID `prompt` values to send, space separated (default: `select_account`)
- `providers.google.pkce` - Set to `false` to stop sending a PKCE challenge, see [PKCE and nonce](#pkce-and-nonce) (default: `true`)

Google's userinfo has the fields `id`, `email`, `verified_email`, `name` and `picture`, among others, for `info-fields` to pick from.

##### OpenID Connect

Any provider that supports OpenID Connect 1.0 can be configured via the OIDC config options below.

You must set the `providers.oidc.issuer-url`, `providers.oidc.client-id` and `providers.oidc.client-secret` config options.

You can also set:
- `providers.oidc.scopes` - Scopes to request besides `openid`, which is always requested (default: `profile,email`)
- `providers.oidc.prompt` - The OpenID `prompt` parameter, e.g. `login` or `select_account` (default: unset)
- `providers.oidc.resource` - A `resource` parameter to send with the authorization request (default: unset)
- `providers.oidc.pkce` - Set to `false` to stop sending a PKCE challenge, see [PKCE and nonce](#pkce-and-nonce) (default: `true`)

The userinfo of this provider is the set of claims in the verified ID token, so `info-fields` can only pick claims that the provider puts in the ID token.

Please see the [Provider Setup](https://github.com/thomseddon/traefik-forward-auth/wiki/Provider-Setup) wiki page for examples.

##### Generic OAuth2

For providers that don't support OpenID Connect, we also have the Generic OAuth2 provider where you can statically configure the OAuth2 and "user" endpoints.

You must set:
- `providers.generic-oauth.auth-url` - URL the client should be sent to authenticate the authenticate
- `providers.generic-oauth.token-url` - URL the service should call to exchange an auth code for an access token
- `providers.generic-oauth.user-url` - URL used to retrieve user info (service makes a GET request)
- `providers.generic-oauth.client-id` - Client ID
- `providers.generic-oauth.client-secret` - Client Secret

You can also set:
- `providers.generic-oauth.scopes` - Any scopes that should be included in the request (default: `profile,email`)
- `providers.generic-oauth.token-style` - How token is presented when querying the User URL. Can be `header` or `query`, defaults to `header`. With `header` the token is provided in an Authorization header, with query the token is provided in the `access_token` query string value.
- `providers.generic-oauth.prompt` - The OpenID `prompt` parameter, if the provider understands it (default: unset)
- `providers.generic-oauth.resource` - A `resource` parameter to send with the authorization request (default: unset)
- `providers.generic-oauth.pkce` - Set to `false` to stop sending a PKCE challenge, see [PKCE and nonce](#pkce-and-nonce) (default: `true`)

Please see the [Provider Setup](https://github.com/thomseddon/traefik-forward-auth/wiki/Provider-Setup) wiki page for examples.

##### PKCE and nonce

All three providers send a PKCE challenge (RFC 7636, `S256`) with each login and redeem the code with its verifier, so that a provider enforcing PKCE redeems a code only for the login it was issued to. The verifier is not stored: it is derived for each login from its CSRF cookie, keyed by `secret`. A provider without PKCE support ignores the parameters, as RFC 6749 has it do with any it does not know, but then does not bind the code either. For a provider that misbehaves on them instead, set `providers.<name>.pkce: false`, e.g. `providers.generic-oauth.pkce: false` or `PROVIDERS_GENERIC_OAUTH_PKCE=false`.

The OIDC provider also always sends a `nonce`, derived the same way, and requires it back in the ID token. This cannot be turned off, and does not depend on `pkce`: a provider that drops the nonce from its ID tokens fails every login with a `401`, logging "ID token does not belong to the login flow", and cannot be used with the `oidc` provider.

##### Restricting users by email

An `auth-rule` on `email` is only as trustworthy as the provider's verification of that address: if users can give an address they do not control, they can match ``Regexp(`email`, `@example\.com$`)``. Where the provider says whether the address is verified, require that too. Keep the claim in the token by adding it to `info-fields`, and test it in the rule:

```yaml
info-fields:
  - email
  - email_verified
rules:
  default:
    action: auth
    priority: -10000 # keep the built-in priority, see rules.default.action
    auth-rule: 'In(`email_verified`, `true`) && Regexp(`email`, `^[^@]+@example\.com$`)'
```

Values are compared as strings, so a boolean claim reads `true`. Google's userinfo spells the claim `verified_email`, so with the `google` provider use that name in both places. A login whose userinfo lacks one of the `info-fields` fails, so a provider that does not send the claim locks everyone out rather than letting them through. Cookies issued before the change do not carry the new field either, so the rule answers them `401` until the user logs out or `lifetime` runs out.

For providers that allow unverified addresses, or let users change theirs, key identity on `sub` instead, the provider's stable identifier for the user (Google's userinfo calls it `id`):

```yaml
info-fields:
  - sub
headers:
  default:
    name: X-Forwarded-User
    source: sub
rules:
  default:
    action: auth
    priority: -10000
    auth-rule: 'In(`sub`, `248289761001`, `94781021462`)'
```

## Configuration

### Upgrading

From an earlier version of this fork:

- **Every user is logged out once** wherever no cookie domain matches and `insecure-cookie` is off: the auth cookie there is now named with the `__Host-` prefix (`__Host-_forward_auth` by default, see [Cookies](#cookies)), so the cookie browsers hold is no longer read.
- **Every login in progress across the upgrade fails once** at the callback, on every host, auth host mode included, as the state and CSRF cookie of a login changed format. The next request starts a fresh one.
- **Scripted clients** that send the auth cookie by name, for instance with a token from the `sign` command, must use the prefixed name, `__Host-<cookie-name>`, wherever the prefix applies. Clients that store and replay the cookies they are given need no change.
- **Logout also clears the cookies older versions set**, under the plain name, host-only or scoped to the request host, so that nobody stays logged in through a leftover cookie.
- **Some settings now stop the service at startup:** a `secret` shorter than 32 bytes, and a `cookie-name` or `csrf-cookie-name` starting with `__Host-` or `__Secure-`. A `rules.<name>:` or `headers.<name>:` entry with nothing under it, which used to crash the service, is now refused with an error naming it, e.g. `rule "default" has no settings`, and so is a `callback-path` of `/healthz`.
- **The built-in `callback` and `health` rules now have priority 1048576**, so they win on the callback path and on a direct `/healthz` probe over any rule that does not set a higher priority. If one of your rules was meant to handle your `callback-path` or a direct `/healthz`, give it a priority above 1048576.
- **PKCE is sent by default.** If logins start failing at the token exchange, see [PKCE and nonce](#pkce-and-nonce).
- **The OIDC nonce is required.** An OIDC provider that drops it from its ID tokens fails every login with a `401`, see [PKCE and nonce](#pkce-and-nonce).
- **Provider endpoints that redirect now fail the callback** with a `503`: the token and user info requests no longer follow redirects, so point the provider settings at the final URLs.
- **More requests are refused with a `400`**, by the [path checks](#path-rules-and-backend-normalisation): among them requests under `Path` or `PathPrefix` rules written with capitals, `;jsessionid=` segments under `allow` rules, and paths carrying an encoded `?` or `#`. Requests whose headers exceed about 64 KiB are answered `431`.
- **The `redirect` of the `login` and `logout` actions is confined to the request origin**: an absolute path, or an absolute URL with the same scheme and host; anything else is answered `400`.

### Command-line Args

Supply path to config file as CLI args.

```
Usage of traefik-forward-auth:
  -config string
        Path to config file
```

`traefik-forward-auth sign <userinfo json> <ttl-in-seconds> [-config <file>]` prints an auth token for the given userinfo, signed with the configured `secret`, for scripted clients. The userinfo must contain every one of the `info-fields`. Send the token as the auth cookie, under the name described in [Cookies](#cookies).

### File / Env Configuration

Configuration options and documentations are available in [config.go](./internal/config.go).

This library uses github.com/spf13/viper to parse configurations.
They are parsed in the following precedence order.

1. **Environment Variables** - Make all letters uppercase, and replace "-" and "." with "_" to get corresponding env key name
   - For example, `providers.google.client-secret` config key corresponds to `PROVIDERS_GOOGLE_CLIENT_SECRET` environment variable.
2. **Configuration Files** - Can be written in JSON, TOML, or YAML
3. **Default** - See config.go for default values

Lists, such as `cookie-domains` or `info-fields`, are comma separated in environment variables. `rules` and `headers` can only be set in a configuration file: their entries are named by you, and environment variables are not read for them, not even to override an entry that the file or the defaults declare.

### Option Details

- `auth-host`

  When set, when a user returns from authentication with a 3rd party provider they will always be forwarded to this host. By using one central host, this means you only need to add this `auth-host` as a valid redirect uri to your 3rd party provider.

  The host should be specified without protocol or path, for example:

   ```yaml
   auth-host: "auth.example.com"
   ```

   For more details, please also read the [Auth Host Mode](#auth-host-mode), operation mode in the concepts section.

   Takes a list. Each auth host must fall under one of the `cookie-domains`, or the service refuses to start.

   Please Note - this should be considered advanced usage, if you are having problems please try disabling this option and then re-read the [Auth Host Mode](#auth-host-mode) section.

- `config`

   Not an option itself, but the `-config` command-line flag (see [Command-line Args](#command-line-args)): the path to a single configuration file, in JSON, TOML or YAML as its extension says. For example, in YAML:

   ```yaml
   callback-path: /_oauthpath
   ```

- `cookie-domains`

  When set, if a user successfully completes authentication, then if the host of the original request requiring authentication is a subdomain of a given cookie domain, then the authentication cookie will be set for the higher level cookie domain. This means that a cookie can allow access to multiple subdomains without re-authentication. Takes a list, comma separated in an environment variable (`COOKIE_DOMAINS=example.com,test.org`).

   For example:
   ```yaml
   cookie-domains:
     - "example.com"
     - "test.org"
   ```

   For example, if the cookie domain `test.com` has been set, and a request comes in on `app1.test.com`, following authentication the auth cookie will be set for the whole `test.com` domain. As such, if another request is forwarded for authentication from `app2.test.com`, the original cookie will be sent and so the request will be allowed without further authentication.

   When no cookie domain matches the host of the original request, the auth cookie is set without a `Domain` attribute, which makes it host-only: it is sent back for that exact host and not for any of its subdomains.

   A cookie scoped to a cookie domain is sent to every host under it, and any of them can set one: only list domains whose every host you trust. See [Cookies](#cookies).

   Beware however, if using cookie domains whilst running multiple instances of traefik/traefik-forward-auth for the same domain, the cookies will clash. You can fix this by using a different `cookie-name` in each host/cluster or by using the same `secret` in both instances.

- `insecure-cookie`

   If you are not using HTTPS between the client and traefik, you will need to pass the `insecure-cookie` option which will mean the `Secure` attribute on the cookie will not be set.

   It also removes the `__Host-` prefix from the cookie names, see [Cookies](#cookies). The cookies then travel in clear over plain http, where a network attacker can read the auth cookie and plant cookies of their own, so only use this for local testing.

- `cookie-name`

   Set the name of the cookie set following successful authentication. Where the cookie is `Secure` and host-only, it is sent with the `__Host-` prefix, e.g. `__Host-_forward_auth`, see [Cookies](#cookies). A name that itself starts with `__Host-` or `__Secure-`, in any case, is rejected at startup.

   Default: `_forward_auth`

- `csrf-cookie-name`

   Set the name of the temporary CSRF cookies set during authentication. Each login in progress gets its own, named `<csrf-cookie-name>_` followed by 6 characters, with the `__Host-` prefix outside auth host mode unless `insecure-cookie` is set, see [Cookies](#cookies). Names starting with `__Host-` or `__Secure-` are rejected as for `cookie-name`.

   Default: `_forward_auth_csrf`

- `provider`

   Set the provider to use for authentication. Valid options are currently `google`, `oidc`, or `generic-oauth`.

   Default: `google`

- `lifetime`

   How long a successful authentication session should last, in seconds.

   Default: `43200` (12 hours)

- `callback-path`

   Customise the path that this service uses to handle the callback following authentication. It cannot be `/healthz`, see `rules`.

   Default: `/_oauth`

   Please note that when using the default [Overlay Mode](#overlay-mode) requests to this exact path will be intercepted by this service and not forwarded to your application. Use this option (or [Auth Host Mode](#auth-host-mode)) if the default `/_oauth` path will collide with an existing route in your application.

- `log-level`

   One of `trace`, `debug`, `info`, `warn`, `error`, `fatal` or `panic`.

   Default: `warn`

- `log-format`

   One of `text`, `json` or `pretty`.

   Default: `text`

- `port`

   The port to listen on.

   Default: `4181`

- `secret`

   Used to sign the auth cookie, and to derive the PKCE verifier and OIDC nonce of each login. Must be random, e.g. the output of `openssl rand -hex 32`.

   Cookies are signed with HS256, so the secret must be at least 32 bytes long; a shorter one is rejected at startup. That check counts the bytes of the value, not the random bytes behind them, so it only rejects a secret too short to be a 256-bit key and cannot tell a low-entropy one: generate 32 random bytes, as `openssl rand -hex 32` does in 64 hex characters, rather than 32 characters, which `openssl rand -hex 16` makes from only 16.

   Every replica must use the same secret: a login can start on one and reach the callback on another, which has to derive the same verifier and nonce, and a cookie one replica signs has to verify on the others. Rotating it logs everyone out, and the logins in flight at that moment fail at the callback.

- `rules`

   Specify selective authentication rules. Rules are specified in the following format: `rules.<name>.<param>: <value>`

   - `<name>` can be any string and is only used to group rules together
   - `<param>` can be:
       - `action` - required, a rule without one stops the service at startup. Supported values:
           - `auth` - require authentication, redirecting to the provider to log in if needed
           - `auth-no-redirect` - require authentication, but respond `401` instead of redirecting
           - `soft-auth` - pass the `headers` of a logged-in user who passes `auth-rule`, and let any other request through with those headers blanked
           - `allow` - let every request through, without a login and without evaluating `auth-rule`
           - `login` - start a login, see [Logging in](#logging-in)
           - `logout` - clear the auth cookie, see [Logging Out](#logging-out)
           - `callback` - handle the provider's callback, which the built-in `callback` rule already does on `callback-path`
       - `route-rule` - a rule to match a request, this uses traefik's v3 rule syntax, documented at https://doc.traefik.io/traefik/reference/routing-configuration/http/routing/rules-and-priority/, supported values are summarised here:
           - ``Header(`key`, `value`)``
           - ``HeaderRegexp(`key`, `regexp`)``
           - ``Host(`example.com`)``
           - ``HostRegexp(`^[a-z]+\.example\.com$`)``
           - ``Method(`OPTIONS`)``
           - ``Path(`path`)``
           - ``PathRegexp(`^/articles/[a-z-]+/[0-9]+$`)``
           - ``PathPrefix(`/products/`)``
           - ``Query(`foo`, `bar`)``
           - ``QueryRegexp(`foo`, `^b.r$`)``
           - ``ClientIP(`10.0.0.0/8`)`` - beware: this matches the address of the connection to this service, which behind traefik is always traefik's own, never the client's. To match the client, use an anchored ``HeaderRegexp(`X-Forwarded-For`, `^192\.0\.2\.7$`)``: the forward-auth middleware sets that header to the address of traefik's peer alone, as long as `trustForwardHeader` is off (see [Deployment requirements](#deployment-requirements)).
       - `priority` - route-rule's priority, working similarly to traefik v3 router rules. Higher number means the rule is checked earlier. Defaults to string length of the route-rule. The built-in `callback` and `health` rules have priority 1048576 (1<<20), above the length of any real route-rule, so they win on their paths over every rule that does not set a higher one. A rule you name `callback` or `health` replaces the built-in one, priority included, and is ranked by its length like any other unless you set its `priority`, e.g. to 1048576, to keep that precedence. Rules of equal priority are tried in the order of their names, so a tie goes to the rule whose name sorts first.
       - `auth-rule` - traefik router-like language to express whether a user is allowed to pass *after* authenticating the user. Headers will be set *only when* this AuthRule passes. Defaults to `True()` which passes all users. Allowed functions are:
         - ``True()`` - Always passes.
         - ``In(`path`, `value1`, `value2`, ...)`` - Passes when the userinfo is one of the values.
         - ``Regexp(`path`, `pattern`)`` - Passes when the userinfo matches the pattern.

         A field missing from the token makes `In` and `Regexp` fail, and so their negation pass: ``!In(`email`, `banned@example.com`)`` lets through a token without `email`.

   For example:
   ```yaml
   rules:
     # Allow requests that begin with `/api/public` and carry `Content-Type: application/json`
     "1":
       action: allow
       route-rule: 'PathPrefix(`/api/public`) && Header(`Content-Type`, `application/json`)'
     # Allow requests that have the exact path `/public`
     two:
       action: allow
       route-rule: 'Path(`/public`)'
     # Let only jane@example.com reach `/janes-eyes-only`. This needs "auth":
     # "allow" lets every request through and never evaluates auth-rule.
     three:
       action: auth
       route-rule: 'Path(`/janes-eyes-only`)'
       auth-rule: 'In(`email`, `jane@example.com`)'
   ```

   Note: the callback path is served by the built-in `callback` rule whatever your rules match, unless one of them sets a priority above 1048576 or you override `rules.callback` itself.

   <a id="path-rules-and-backend-normalisation"></a>**Path rules and backend normalisation.** Recent traefik releases resolve dot segments, percent-encoded dots included, and merge runs of slashes before forwarding a request, but leave encoded separators (`%2F`, `%5C`), double encoding, `;` path parameters and letter case alone, while backends decode and normalise paths in all of those ways, so a path that a backend reads differently could match an `allow` rule here and reach something an `auth` rule protects there. Before any rule runs, the service therefore answers `400` to:

   - any path with a `.` or `..` segment, in any encoding (`%2e%2e`, `%252e.`, `..;` and so on);
   - any path that a backend might read under a different rule than the one it selects here: through encoded separators (`%2F`, `%5C`), `;` path parameters, merged slashes, truncation at a decoded `?`, `#` or NUL, double encoding, or ASCII case;
   - any forwarded URI longer than 8 KiB, and any path that would take too many readings to check: one still encoded after five decodings, or with more than 16 readings, where real paths have one to four.

   Requests whose headers add up to more than about 64 KiB, cookies included, are answered `431` before any of this, and traefik hands that back to the client.

   Some refusals are deliberate false positives, as the service cannot tell which readings a given backend uses: `/%2Fpublic/x` even with an `allow` rule on ``PathPrefix(`/public`)``, as decoding it and merging its slashes moves it under that rule (behind traefik's default sanitizer, `//public/x` itself arrives merged, as `/public/x`); `/PUBLIC/x` under that same rule, as its lowercase reading moves it there too; `/login;jsessionid=ABC` even with an `allow` rule on ``Path(`/login`)``, as cutting its parameter gives `/login` (Java applications behind an `allow` rule should track sessions with cookies only); and `/img/a%3Fb.png` or `/img/C%23.png` even with an `allow` rule on a `.png` suffix, as a backend could read them as `/img/a` and `/img/C`. Out of scope are overlong UTF-8, Unicode normalisation and case folding beyond ASCII, and the trailing-whitespace trimming of Windows-style backends.

   Because the lowercase reading of the path is one of those checked, for the sake of case-insensitive backends such as ASP.NET Core and IIS, a `Path` or `PathPrefix` rule written with capitals refuses its own requests: with an `allow` rule on ``PathPrefix(`/Account/Login`)``, a request for `/Account/Login` gets a `400`, as its lowercase reading `/account/login` falls to another rule, which the service cannot tell apart from a bypass. Write such rules case-insensitively instead, e.g. ``PathRegexp(`(?i)^/account/login`)``, which works on case-sensitive and case-insensitive backends alike.

   Do not make an `allow` rule depend on `Query` or `QueryRegexp`. The service evaluates the query it was forwarded, but a backend that decodes the path and parses it again can find a query the service never saw, as in `/public/report%3Fadmin=1`, so a query condition on an `allow` rule is not something it can enforce. Query matchers remain safe in `auth` rules only where a request that fails them falls to a rule at least as strict, such as the default `auth` rule: a query condition narrowing an `auth` rule placed over a `soft-auth` or `allow` rule can be sidestepped the same way, with `/report%3Fadmin=1` reaching a backend that parses the path again.

   No gateway can enumerate every backend's normalisation, so keep `auth` as the default rule, make `allow` rules narrow and exact (``Path(`/healthz`)`` rather than ``PathPrefix(`/`)``), and never place an `allow` rule broader than an `auth` rule under it, such as an `allow` on ``PathPrefix(`/api`)`` over an `auth` on ``PathPrefix(`/api/admin`)``.

   Default: `rules.default.action: auth`, `rules.default.priority: -10000`, plus the built-in `callback` rule, and a `health` rule that allows `/healthz` for requests without `X-Forwarded-Host`, that is, not sent by traefik, both at priority 1048576. A rule you name `default`, `callback` or `health` replaces the built-in one.

   Because of the `health` rule, `callback-path` cannot be `/healthz`: the service refuses to start with it, as the callback rule would take the health probe.

- `rules.default.action`

  Specifies the behavior when a request does not match any additionally defined `rules`.

  Valid options: `auth`, `auth-no-redirect`, `soft-auth`, `allow`, `login`, `logout`, `callback`

  Default: `auth` (i.e. all requests require authentication)

  If you set it, or any other `rules.default.*` key, also set `rules.default.priority: -10000`. A `default` rule you define replaces the built-in one and is ranked like any other rule: without a priority, it gets the length of its route-rule, 15 for the implicit ``PathPrefix(`/`)``, and outranks every rule of yours with a shorter one, such as ``Path(`/x`)``, instead of catching only what no other rule matches.

- `headers`

   Dynamically specify which userinfo values to map into passed headers. Has a similar syntax to `rules`: `headers.<name>.<param>: <value>`.

   - `<name>` can be any string and is only used to group config together.
   - `<param>` can be:
      - `name` - Name of the header to pass on.
      - `source` - Dot notation path of userinfo values to source the header value from.

   Every header named here must also be listed in the forward-auth middleware's `authResponseHeaders`, or clients can send it themselves, see [Deployment requirements](#deployment-requirements). Defining any entry replaces the default `X-Forwarded-User` one, so keep `authResponseHeaders` in step with the entries you define.

   Default: `headers.default.name: X-Forwarded-User`, `headers.default.source: email`

- `info-fields`

   List of dot notation of userinfo fields to save to the token.
   Note that fields not specified here will NOT be saved to the token to avoid bloating token size.
   Since traefik-forward-auth is a stateless application, fields not specified here cannot be referenced from `rules.<name>.auth-rule` or `headers.<name>.source`.
   A login whose userinfo lacks one of these fields fails with a `500`.

   Default: `email`

- `trusted-ip-addresses`

  A list of IP addresses, or IP networks in CIDR notation, to trust. Requests originating from a trusted network are
  considered authenticated and are never redirected to an OAuth IDP. In an environment variable the list is comma
  separated (`TRUSTED_IP_ADDRESSES=2.3.4.5,30.1.0.0/16`).

  ```yaml
  trusted-ip-addresses:
    - 2.3.4.5       # a single IPv4 address
    - 30.1.0.0/16   # the range from 30.1.0.0 to 30.1.255.255
    - 2001:db8::1   # a single IPv6 address
  ```

  The list of trusted networks is initially empty. The key is plural: `trusted-ip-address`, as earlier versions of this
  README spelled it, is not an option and is silently ignored, leaving the list empty.

  Only the right-most `X-Forwarded-For` entry is checked, and trusted requests skip `auth-rule` and get none of the
  `headers`: read [Deployment requirements](#deployment-requirements) before trusting an address.

## Concepts

### Deployment requirements

This service makes every decision from the `X-Forwarded-*` headers of the requests it receives, and trusts them absolutely: they tell it which host, path, method and client address to check. That is only safe while those headers come from traefik's forward-auth middleware and from nothing else:

- **Only traefik may reach the service.** Do not publish its port, and keep it on a network that only traefik shares, as the [examples](#advanced) do. Whoever can send it requests directly can claim any host, path or client address.
- **Traefik must not pass on forwarded headers from clients.** Leave `forwardedHeaders.insecure` off on the entrypoints, and set `trustForwardHeader=false` explicitly on the forward-auth middleware, as the examples do: traefik treats it unset differently, and warns about it. `forwardedHeaders.insecure` lets clients set the `X-Forwarded-*` headers the applications see and, together with `trustForwardHeader`, those this service checks, so a client could send its own `X-Forwarded-Uri` or `X-Forwarded-Host` and have its request checked against the rules of a path or host it is not asking for.
- **Behind a load balancer that terminates TLS, and only there, trust that load balancer.** With `trustForwardHeader` off, traefik derives `X-Forwarded-Proto` from its own connection, which is plain http there, so the service sends the provider `http://` redirect URIs, which do not match the registered ones, and warns at every login that it sets `Secure` cookies on a request not received via https; do not answer that with `insecure-cookie`. Such a deployment must set `trustForwardHeader=true` on the middleware and restrict the entrypoint's `forwardedHeaders.trustedIPs` to the load balancer's addresses (e.g. `--entrypoints.web.forwardedHeaders.trustedIPs=10.0.1.0/24`), never `forwardedHeaders.insecure`, so that only the load balancer can supply `X-Forwarded-*`. Traefik then passes on every forwarded header the load balancer sends, `X-Forwarded-Uri`, `X-Forwarded-Host` and `X-Forwarded-Method` included, so the load balancer must drop any that clients send and set `X-Forwarded-Proto` itself. `trusted-ip-addresses` still sees the load balancer as the right-most `X-Forwarded-For` entry. Every other deployment keeps both settings off.
- **List every header of `headers` in the middleware's `authResponseHeaders`.** Traefik then drops the client's copy of each and passes on the value this service returned. A header missing from that list reaches the backend exactly as the client sent it. With `soft-auth`, which lets unauthenticated requests through, anyone can then pass as anyone with a single `X-Forwarded-User: admin@example.com`; with `auth`, any logged-in user can pass as another.
- **Drop aliases of those headers at the entrypoint.** Traefik strips only the exact names listed in `authResponseHeaders`, so a client's `X_Forwarded_User` or `X.Forwarded.User` reaches the backend, and backends that derive variable names from header names (CGI, PHP, WSGI, Rack) read either one as `HTTP_X_FORWARDED_USER`, the variable they use for `X-Forwarded-User`. On traefik releases that have it, set `--entrypoints.<name>.http.aliasHeadersStrategy=delete` (or `reject`) on every entrypoint carrying the middleware, as the examples do; traefik warns when it is left unset.
- **`trusted-ip-addresses` checks the right-most `X-Forwarded-For` entry**, which the middleware sets to the address of traefik's direct peer. If traefik sits behind another proxy or load balancer, that peer is the proxy, so trusting its address trusts every client behind it. Trusted requests are let through without a login, skip `auth-rule`, and get none of the `headers`.

### Forwarded Headers

The authenticated user is set in the `X-Forwarded-User` header (see `headers`). To pass it on, add it to the `authResponseHeaders` option of the forward-auth middleware in traefik, as in the [quick start](#simple). That is not optional, see [Deployment requirements](#deployment-requirements).

### Cookies

The service sets two kinds of cookie: the auth cookie (`cookie-name`), a signed token carrying the `info-fields` for `lifetime` seconds, and one CSRF cookie per login in progress (`csrf-cookie-name`, an underscore and 6 characters), which lasts an hour unless the callback consumes it. All of them are `HttpOnly`, `SameSite=Lax` and `Path=/`, and `Secure` unless `insecure-cookie` is set.

- **Scope.** The auth cookie is host-only, sent back to the exact host that set it, unless one of the `cookie-domains` matches that host, in which case it is scoped to that domain. The CSRF cookie is host-only too, except in [Auth Host Mode](#auth-host-mode), where the login starts on one host and ends on the auth host, so it is scoped to the cookie domain they share.
- **The `__Host-` prefix.** A cookie that is both `Secure` and host-only is named with the `__Host-` prefix, e.g. `__Host-_forward_auth`; for the CSRF cookie, that is the case outside auth host mode. Browsers only accept such a cookie from the exact host, over HTTPS, so neither a sibling host under the same domain nor a plain-http origin, a network attacker's included, can plant one: a planted CSRF cookie would log the victim in as the attacker, and a planted auth cookie would fix their session. `insecure-cookie` removes the prefix along with `Secure`. As the prefix is added automatically, a configured name starting with `__Host-` or `__Secure-`, in any case, is rejected at startup.
- **Domain-wide cookies.** A cookie scoped to a cookie domain, as in the `cookie-domains` and auth host modes, cannot carry the prefix: every host under that domain receives it, and any of them can plant one under the same name. Only use a cookie domain whose every host you trust. The purge of excess CSRF cookies (see [below](#authenticating-requests-that-cannot-follow-a-redirect)) is not a hard bound there either, since such a host can set any number of cookies under the CSRF name, scoped so that the purge does not clear them.

### Applying Authentication

Authentication can be applied in a variety of ways, either globally across all requests, or selectively to specific containers/ingresses.

#### Global Authentication

This can be achieved by enabling forward authentication for an entire entrypoint, for example:

```ini
--entryPoints.web.address=:80
--entryPoints.web.http.redirections.entryPoint.to=websecure
--entryPoints.web.http.redirections.entryPoint.scheme=https
--entryPoints.websecure.address=:443
--entryPoints.websecure.http.tls=true
--entryPoints.websecure.http.aliasHeadersStrategy=delete
--entrypoints.websecure.http.middlewares=traefik-forward-auth # "default-traefik-forward-auth" on kubernetes
```

Do not put the middleware on a plain-http entrypoint: browsers do not store `Secure` cookies set over plain http, so logins there fail at the callback (see `insecure-cookie`).

Note: Traefik prepends the namespace to the name of middleware defined via a kubernetes resource. This is handled automatically when referencing the middleware from another resource in the same namespace (so the namespace does not need to be prepended when referenced). However the full name, including the namespace, must be used when referenced from static configuration (e.g. command arguments or config file), hence you must prepend the namespace to your traefik-forward-auth middleware reference, as shown in the comments above (e.g. `default-traefik-forward-auth` if your middleware is named `traefik-forward-auth` and is defined in the `default` namespace).

#### Selective Ingress Authentication in Kubernetes

If you choose not to enable forward authentication for a specific entrypoint, you can apply the middleware to selected ingressroutes:

```yaml
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata:
  name: whoami
  labels:
    app: whoami
spec:
  entryPoints:
    - websecure
  routes:
  - match: Host(`whoami.example.com`)
    kind: Rule
    services:
      - name: whoami
        port: 80
    middlewares:
      - name: traefik-forward-auth
```

The examples directory has no Kubernetes manifests; the middleware settings of the [compose examples](#advanced) carry over to the `forwardAuth` of a `Middleware` resource as they are.

#### Selective Container Authentication with Docker

You can apply labels to selected containers:

```yaml
whoami:
  image: traefik/whoami
  labels:
    - "traefik.enable=true"
    - "traefik.http.routers.whoami.rule=Host(`whoami.example.com`)"
    - "traefik.http.routers.whoami.middlewares=traefik-forward-auth"
```

See the [compose examples](#advanced) for complete files. With Docker Swarm, use traefik's `swarm` provider instead, and put the labels under `deploy.labels`.

#### Rules Based Authentication

You can also leverage the `rules` config to selectively apply authentication via traefik-forward-auth. For example if you enabled global authentication by enabling forward authentication for an entire entrypoint, you can still exclude some patterns from requiring authentication:

```yaml
rules:
  # Allow requests to 'dash.example.com'
  "1":
    action: allow
    route-rule: 'Host(`dash.example.com`)'
  # Allow requests to `app.example.com/public`
  two:
    action: allow
    route-rule: 'Host(`app.example.com`) && Path(`/public`)'
```

### Operation Modes

In both modes, every redirect of the login flow (to the provider, from the callback back to the application, and from the `login` and `logout` actions) is a `303 See Other`, which the browser follows with a `GET`, so an unauthenticated `POST` to a protected route is not replayed, body included, to the provider.

#### Overlay Mode

Overlay is the default operation mode, in this mode the authorisation endpoint is overlaid onto any domain. By default the `/_oauth` path is used, this can be customised using the `callback-path` option.

The user flow will be:

1. Request to `www.myapp.com/home`
2. User redirected to Google login
3. After Google login, user is redirected to `www.myapp.com/_oauth`
4. Token, user and CSRF cookie is validated (this request in intercepted and is never passed to your application)
5. User is redirected to `www.myapp.com/home`
6. Request is allowed

As the hostname in the `redirect_uri` is dynamically generated based on the original request, every hostname must be permitted in the Google OAuth console (e.g. `www.myapp.com` would need to be added in the above example)

#### Auth Host Mode

This is an optional mode of operation that is useful when dealing with a large number of subdomains, it is activated by using the `auth-host` config option (see [docker-compose-auth-host.yml](examples/docker-compose/docker-compose-auth-host.yml)).

For example, if you have a few applications: `app1.test.com`, `app2.test.com`, `appN.test.com`, adding every domain to Google's console can become laborious.
To utilise an auth host, permit domain level cookies by setting the cookie domain to `test.com` then set the `auth-host` to: `auth.test.com`.

The user flow will then be:

1. Request to `app10.test.com/home/page`
2. User redirected to Google login
3. After Google login, user is redirected to `auth.test.com/_oauth`
4. Token, user and CSRF cookie is validated, auth cookie is set to `test.com`
5. User is redirected to `app10.test.com/home/page`
6. Request is allowed

With this setup, only `auth.test.com` must be permitted in the Google console.

In this mode, the auth cookie and the CSRF cookie are both scoped to the cookie domain, so they carry no `__Host-` prefix, and every host under `test.com` receives them and can set them, see [Cookies](#cookies).

Two criteria must be met for an `auth-host` to be used:

1. Request matches one of the `cookie-domains`
2. `auth-host` is also a subdomain of that same cookie domain (setup refuses an `auth-host` that matches none of them)

Please note: For Auth Host mode to work, you must ensure that requests to your auth-host are routed to the traefik-forward-auth container, with the forward-auth middleware applied, as the labels of `traefik-forward-auth` in [docker-compose-auth-host.yml](examples/docker-compose/docker-compose-auth-host.yml) do: the callback reaches the service through the middleware, like any other request.

### Authenticating requests that cannot follow a redirect

The default `auth` action answers an unauthenticated request with a redirect to the provider, which starts an
interactive login. That is the right behaviour for a browser navigation, but not for a background or XHR
request: the caller cannot complete a login, so the redirect is at best useless. It is also harmful: each
redirect leaves a CSRF cookie in the browser for its full hour, for a login that will never complete, and past
five of them the oldest are evicted. A login in flight in another tab survives a few such requests, but a flood
of abandoned flows still evicts its CSRF cookie once enough of them have started after it, and that login then
fails at the callback.

`soft-auth` is not a substitute. It answers `200` for unauthenticated requests, merely blanking the
configured headers (which only works if they are listed in `authResponseHeaders`), and so lets the request reach
the upstream service. That is only safe when the upstream performs its own authentication.

Use `auth-no-redirect` for these routes. It applies exactly the same checks as `auth` — a valid auth cookie
and a passing `auth-rule` — but answers `401` instead of redirecting, and never touches the CSRF cookie:

```yaml
rules:
  api:
    action: auth-no-redirect
    route-rule: 'PathPrefix(`/api/`)'
    priority: 100
```

### Logging in

The service provides an endpoint to allow users to explicitly login.
This behavior is achieved by setting "rules.<name>.action" option to `login`.

This action only makes sense for the `soft-auth` mode.

You can set `redirect` query parameter to redirect on login (defaults to `/`). It must be an absolute path, or an absolute URL with the same scheme and host as the request; anything else is answered `400`.

### Logging Out

The service provides additional "mode" to clear a users session and "log them out".
This behavior is achieved by setting "rules.<name>.action" option to `logout`.

You can set `redirect` query parameter to redirect on logout (defaults to `/`), under the same constraints as for login.
Note that the user will not have a valid auth cookie after being logged out.

Logout also clears the auth cookies that earlier versions set, under the plain `cookie-name` or scoped to the request host, so that users who logged in before an upgrade are logged out too.

Note: This only clears the auth cookie from the users browser and as this service is stateless, it does not invalidate the cookie against future use. So if the cookie was recorded, for example, it could continue to be used for the duration of the cookie lifetime.

## Copyright

2018 Thom Seddon

## License

[MIT](LICENCE)
