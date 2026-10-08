package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/samber/lo"
	"github.com/sirupsen/logrus"
	tfa "github.com/traPtitech/traefik-forward-auth/internal"
	"github.com/traPtitech/traefik-forward-auth/internal/token"
)

func initConfigs(args []string) (*tfa.Config, *logrus.Logger) {
	// Parse flags
	_ = flag.CommandLine.Parse(args)

	// Parse options
	cfg := tfa.NewGlobalConfig(*config)

	// Setup logger
	log := tfa.NewDefaultLogger(cfg)

	return cfg, log
}

// newHTTPServer builds the http server used in serve mode.
//
// Timeouts are deliberately tight: this endpoint is called by a local proxy
// for every request it forwards, it never reads a body and never writes one
// beyond a redirect, and the only slow thing a handler does is the auth
// callback's two provider calls. Every provider bounds those itself, OIDC at
// 5 seconds per call and Google and generic-oauth at 10 seconds per call at
// most, and the write timeout has to outlast both calls back to back. It
// could not bound them on the providers' behalf: once it expires the response
// fails, but the handler keeps waiting on the provider. Without these
// timeouts a single stalled client holds a goroutine and its connection
// forever, which is a free denial of service against the gateway that fronts
// every protected service.
//
// The request headers are bounded too. Traefik forwards every header of the
// client's request, and X-Forwarded-Uri is the client's URI, so all of them
// are the client's to choose, and Go's default limit is 1 MiB. Each rule is
// matched once for every reading of the path the gateway checks, so under a
// HeaderRegexp rule a header of that size is scanned again and again, for
// seconds of work per request. 64 KiB leaves room for large cookies. Past it,
// give or take the few KiB of slack Go allows, Go answers 431, which Traefik
// hands back to the client instead of passing the request on, so the limit
// fails closed.
func newHTTPServer(cfg *tfa.Config, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.Port),
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

// listenAndServe serves until the server stops, and exits non-zero if it
// stopped because of an error
func listenAndServe(log *logrus.Logger, server *http.Server) {
	log.Fatal(server.ListenAndServe())
}

// serve mode
func serve() {
	cfg, log := initConfigs(os.Args[1:])

	// Build server
	server := tfa.NewServer()

	// Attach router
	mux := http.NewServeMux()
	mux.HandleFunc("/", server.RootHandler)

	// Start
	log.WithField("config", cfg.Redacted()).Debug("Starting with config")
	log.Infof("Listening on :%d", cfg.Port)
	listenAndServe(log, newHTTPServer(cfg, mux))
}

// sign mode
func sign() {
	// Check arg counts
	if len(os.Args) < 4 {
		fmt.Printf("Usage: %v sign <userinfo json> <ttl-in-seconds> [options...]\n", os.Args[0])
		os.Exit(1)
	}

	cfg, _ := initConfigs(os.Args[4:])

	userinfoStr := os.Args[2]
	ttlStr := os.Args[3]

	var userinfo any
	err := json.Unmarshal([]byte(userinfoStr), &userinfo)
	if err != nil {
		fmt.Printf("Error parsing userinfo json: %v\n", err)
		return
	}
	// Check that all info-fields exist
	for _, field := range cfg.InfoFields {
		_, ok := token.GetPathStr(userinfo, field)
		if !ok {
			fmt.Printf("Passed JSON does not contain field \"%v\", which is required from the \"info-fields\" config. Check the passed JSON or \"info-fields\" config?\n", field)
			return
		}
	}

	ttl, err := strconv.Atoi(ttlStr)
	if err != nil {
		fmt.Printf("TTL needs to be an integer: %s\n", ttlStr)
		return
	}

	expiry := time.Now().Unix() + int64(ttl)
	tok := lo.Must(token.SignToken(userinfo, expiry, []byte(cfg.Secret)))
	fmt.Println(tok)
}

var config = flag.String("config", "", "Path to config file")

func main() {
	if len(os.Args) >= 2 && os.Args[1] == "sign" {
		// Manual token sign mode
		sign()
	} else {
		// Normal server mode
		serve()
	}
}
