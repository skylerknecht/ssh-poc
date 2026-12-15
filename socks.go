package main

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

type socksConfig struct {
	address   string
	remoteDNS bool
	auth      *proxy.Auth
}

func parseSocks(value string) (*socksConfig, error) {
	if value == "" {
		return nil, nil
	}
	u, err := url.Parse(value)
	if err != nil || u == nil || (u.Scheme != "socks5" && u.Scheme != "socks5h") || u.Hostname() == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("--socks requires socks5://[USER:PASS@]HOST:PORT or socks5h://[USER:PASS@]HOST:PORT")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("--socks requires a port between 1 and 65535")
	}
	cfg := &socksConfig{address: net.JoinHostPort(u.Hostname(), strconv.Itoa(port)), remoteDNS: u.Scheme == "socks5h"}
	if u.User != nil {
		password, _ := u.User.Password()
		if len(u.User.Username()) == 0 || len(u.User.Username()) > 255 || len(password) > 255 {
			return nil, fmt.Errorf("invalid SOCKS username or password length")
		}
		cfg.auth = &proxy.Auth{User: u.User.Username(), Password: password}
	}
	return cfg, nil
}

func (s *socksConfig) dial(ctx context.Context, address string) (net.Conn, error) {
	d, err := proxy.SOCKS5("tcp", s.address, s.auth, &net.Dialer{Timeout: 10 * time.Second})
	if err != nil {
		return nil, err
	}
	return d.(proxy.ContextDialer).DialContext(ctx, "tcp", address)
}

func dialTarget(ctx context.Context, req request, resolver *net.Resolver, network, address string) (net.Conn, error) {
	cfg, err := parseSocks(req.Socks)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return (&net.Dialer{Resolver: resolver}).DialContext(ctx, network, address)
	}
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("SOCKS transport requires TCP")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if !cfg.remoteDNS && net.ParseIP(host) == nil {
		addresses, err := resolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(addresses) == 0 {
			return nil, fmt.Errorf("%s resolved to no addresses", host)
		}
		host = addresses[0].IP.String()
		for _, a := range addresses {
			if a.IP.To4() != nil {
				host = a.IP.String()
				break
			}
		}
	}
	conn, err := cfg.dial(ctx, net.JoinHostPort(host, port))
	if err != nil {
		return nil, fmt.Errorf("SOCKS connection to %s: %w", address, err)
	}
	return conn, nil
}

func remoteSOCKSDNS(req request) bool { return strings.HasPrefix(req.Socks, "socks5h://") }
