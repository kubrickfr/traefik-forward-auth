package main

import (
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	tfa "github.com/traPtitech/traefik-forward-auth/internal"
)

func TestNewHTTPServer(t *testing.T) {
	assert := assert.New(t)

	server := newHTTPServer(&tfa.Config{Port: 4181}, http.NewServeMux())

	assert.Equal(":4181", server.Addr)
	assert.NotZero(server.ReadHeaderTimeout, "read header timeout should be bounded")
	assert.NotZero(server.ReadTimeout, "read timeout should be bounded")
	assert.NotZero(server.WriteTimeout, "write timeout should be bounded")
	assert.NotZero(server.IdleTimeout, "idle timeout should be bounded")
	// The auth callback makes two provider calls, capped at 5 seconds each
	assert.Greater(server.WriteTimeout, 10*time.Second, "write timeout should outlast the provider calls")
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
