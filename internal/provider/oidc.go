package provider

import (
	"context"
	"errors"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// ErrNonceMismatch is the error GetUser returns for an ID token whose nonce is
// not that of the login flow, as when the authorization code it was issued
// for came from another flow
var ErrNonceMismatch = errors.New("id_token nonce does not match the login flow")

// OIDC provider
type OIDC struct {
	IssuerURL    string `mapstructure:"issuer-url"`
	ClientID     string `mapstructure:"client-id"`
	ClientSecret string `mapstructure:"client-secret"`

	OAuthProvider `mapstructure:",squash"`

	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
}

// Name returns the name of the provider
func (o *OIDC) Name() string {
	return "oidc"
}

// Setup performs validation and setup
func (o *OIDC) Setup() error {
	// Check parms
	if o.IssuerURL == "" || o.ClientID == "" || o.ClientSecret == "" {
		return errors.New("providers.oidc.issuer-url, providers.oidc.client-id, providers.oidc.client-secret must be set")
	}

	var err error
	o.ctx = context.Background()

	// Try to initiate provider
	o.provider, err = oidc.NewProvider(o.ctx, o.IssuerURL)
	if err != nil {
		return err
	}

	// Create oauth2 config
	o.Config = &oauth2.Config{
		ClientID:     o.ClientID,
		ClientSecret: o.ClientSecret,
		Endpoint:     o.provider.Endpoint(),

		// "openid" is a required scope for OpenID Connect flows.
		Scopes: append([]string{oidc.ScopeOpenID}, o.Scopes...),
	}

	// Create OIDC verifier
	o.verifier = o.provider.Verifier(&oidc.Config{
		ClientID: o.ClientID,
	})

	return nil
}

// GetLoginURL provides the login url for the given redirect uri and state,
// with the nonce of the flow, for the ID token to carry back, see GetUser
func (o *OIDC) GetLoginURL(redirectURI, state string, flow FlowParams, allowPrompt bool) string {
	var extra []oauth2.AuthCodeOption
	if flow.Nonce != "" {
		extra = append(extra, oidc.Nonce(flow.Nonce))
	}
	return o.OAuthGetLoginURL(redirectURI, state, flow, allowPrompt, extra...)
}

// ExchangeCode exchanges the given redirect uri and code for a token
func (o *OIDC) ExchangeCode(redirectURI, code string, flow FlowParams) (string, error) {
	token, err := o.OAuthExchangeCode(redirectURI, code, flow)
	if err != nil {
		return "", err
	}

	// Extract ID token
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		return "", errors.New("missing id_token")
	}

	return rawIDToken, nil
}

// GetUser verifies the given ID token and returns its claims. It returns
// ErrNonceMismatch unless the nonce of the token is that of the flow.
func (o *OIDC) GetUser(token string, flow FlowParams) (any, error) {
	ctx, cancel := context.WithDeadline(o.ctx, time.Now().Add(5*time.Second))
	defer cancel()

	// Parse & Verify ID Token
	idToken, err := o.verifier.Verify(ctx, token)
	if err != nil {
		return nil, err
	}

	// Verify leaves the nonce to the caller. Compare it whatever the flow
	// holds, so that a token without one is refused where one was sent, and a
	// token with one where none was: either way, it was not issued for this
	// flow.
	if idToken.Nonce != flow.Nonce {
		return nil, ErrNonceMismatch
	}

	// Extract custom claims
	var claims any
	if err := idToken.Claims(&claims); err != nil {
		return nil, err
	}
	return claims, nil
}
