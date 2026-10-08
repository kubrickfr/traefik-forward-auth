package main

import (
	"net"
	"net/http"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	tfa "github.com/traPtitech/traefik-forward-auth/internal"
	"github.com/traPtitech/traefik-forward-auth/internal/provider"
)

func TestNewHTTPServer(t *testing.T) {
	assert := assert.New(t)

	server := newHTTPServer(&tfa.Config{Port: 4181}, http.NewServeMux())

	assert.Equal(":4181", server.Addr)
	assert.NotZero(server.ReadHeaderTimeout, "read header timeout should be bounded")
	assert.NotZero(server.ReadTimeout, "read timeout should be bounded")
	assert.NotZero(server.WriteTimeout, "write timeout should be bounded")
	assert.NotZero(server.IdleTimeout, "idle timeout should be bounded")
	// Every provider bounds the auth callback's two provider calls, OIDC at 5
	// seconds each and Google and generic-oauth at provider.CallTimeout at
	// most, and the write timeout must outlast the slowest pair back to back
	assert.Greater(server.WriteTimeout, 2*provider.CallTimeout, "write timeout should outlast the provider calls")
	// Every header is the client's to choose, and Go's default is 1 MiB
	assert.Equal(64<<10, server.MaxHeaderBytes, "request headers should be bounded below Go's default")
}

func TestListenAndServeExitsOnError(t *testing.T) {
	assert := assert.New(t)

	// Hold the port so that the server cannot bind it
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()

	exitCode := 0
	log := logrus.New()
	log.ExitFunc = func(code int) { exitCode = code }

	listenAndServe(log, &http.Server{Addr: listener.Addr().String()})

	assert.Equal(1, exitCode, "a bind failure should not look like a clean shutdown")
}
