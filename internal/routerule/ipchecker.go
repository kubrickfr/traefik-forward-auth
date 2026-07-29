package routerule

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
)

// ipChecker tests addresses against a set of trusted IPs and CIDR ranges.
// Ported from github.com/traefik/traefik/v3/pkg/ip.
type ipChecker struct {
	authorizedIPs    []*net.IP
	authorizedIPsNet []*net.IPNet
}

// newIPChecker builds a checker from a list of IPs or CIDR strings.
func newIPChecker(trustedIPs []string) (*ipChecker, error) {
	if len(trustedIPs) == 0 {
		return nil, errors.New("no trusted IPs provided")
	}

	checker := &ipChecker{}

	for _, ipMask := range trustedIPs {
		if ipAddr := net.ParseIP(ipMask); ipAddr != nil {
			checker.authorizedIPs = append(checker.authorizedIPs, &ipAddr)
			continue
		}

		_, ipAddr, err := net.ParseCIDR(ipMask)
		if err != nil {
			return nil, fmt.Errorf("parsing CIDR trusted IPs %s: %w", ipMask, err)
		}
		checker.authorizedIPsNet = append(checker.authorizedIPsNet, ipAddr)
	}

	return checker, nil
}

// contains reports whether addr is among the trusted IPs.
func (c *ipChecker) contains(addr string) (bool, error) {
	if len(addr) == 0 {
		return false, errors.New("empty IP address")
	}

	ipAddr, err := parseIP(addr)
	if err != nil {
		return false, fmt.Errorf("unable to parse address: %s: %w", addr, err)
	}

	return c.containsIP(ipAddr), nil
}

func (c *ipChecker) containsIP(addr net.IP) bool {
	for _, authorizedIP := range c.authorizedIPs {
		if authorizedIP.Equal(addr) {
			return true
		}
	}

	for _, authorizedNet := range c.authorizedIPsNet {
		if authorizedNet.Contains(addr) {
			return true
		}
	}

	return false
}

func parseIP(addr string) (net.IP, error) {
	parsedAddr, err := netip.ParseAddr(addr)
	if err != nil {
		return nil, fmt.Errorf("can't parse IP from address %s", addr)
	}

	ip := parsedAddr.As16()
	return ip[:], nil
}

// remoteAddr returns the request's remote address without its port. This is
// Traefik's RemoteAddrStrategy; note that behind a reverse proxy this is the
// proxy's address, not the client's.
func remoteAddr(req *http.Request) string {
	ip, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		return req.RemoteAddr
	}

	return ip
}
