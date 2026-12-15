package main

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

func dnsServerAddress(req request) (string, error) {
	server := req.NameServer
	if server == "" && req.Auth == "kerberos" {
		server = req.KDC
		if host, _, err := net.SplitHostPort(server); err == nil {
			server = host
		}
	}
	if server == "" {
		return "", nil
	}
	host, port := server, "53"
	if ip := net.ParseIP(strings.Trim(server, "[]")); ip != nil {
		host = ip.String()
	} else if h, p, err := net.SplitHostPort(server); err == nil {
		host, port = h, p
	} else if strings.Contains(server, ":") {
		return "", fmt.Errorf("invalid DNS server %q; use HOST or HOST:PORT", server)
	}
	n, err := strconv.Atoi(port)
	if host == "" || strings.ContainsAny(host, " /\\\t\r\n") || err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("invalid DNS server %q", server)
	}
	return net.JoinHostPort(host, strconv.Itoa(n)), nil
}

func resolverFor(req request) (*net.Resolver, error) {
	server, err := dnsServerAddress(req)
	if err != nil {
		return nil, err
	}
	cfg, err := parseSocks(req.Socks)
	if err != nil {
		return nil, err
	}
	if server == "" && cfg == nil {
		return net.DefaultResolver, nil
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, defaultServer string) (net.Conn, error) {
			address := server
			if address == "" {
				address = defaultServer
			}
			if cfg != nil {
				// net.Resolver detects the stream connection and uses DNS-over-TCP.
				return cfg.dial(ctx, address)
			}
			// A hostname used for the DNS server itself is bootstrapped through
			// the system resolver. Supplying an IP avoids that dependency.
			dialer := net.Dialer{Timeout: 5 * time.Second}
			return dialer.DialContext(ctx, network, address)
		},
	}, nil
}

func resolveHost(resolver *net.Resolver, host string) (*net.IPAddr, error) {
	if ip := net.ParseIP(host); ip != nil {
		return &net.IPAddr{IP: ip}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addresses, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("%s resolved to no addresses", host)
	}
	for _, address := range addresses {
		if address.IP.To4() != nil {
			return &address, nil
		}
	}
	return &addresses[0], nil
}

func kerberosTargetName(host string) (string, error) {
	name := strings.TrimSuffix(host, ".")
	if name == "" || net.ParseIP(name) != nil || strings.ContainsAny(name, ":/\\[]\t\r\n") {
		return "", fmt.Errorf("--auth kerberos requires a hostname for --host, such as DC01.LUDUS.DOMAIN; IP targets are not supported")
	}
	return name, nil
}

func dialSSH(req request, target string, config *ssh.ClientConfig) (*ssh.Client, error) {
	resolver, err := resolverFor(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), config.Timeout)
	defer cancel()
	socket, err := dialTarget(ctx, req, resolver, "tcp", target)
	if err != nil {
		return nil, err
	}
	conn, channels, requests, err := ssh.NewClientConn(socket, target, config)
	if err != nil {
		socket.Close()
		return nil, err
	}
	return ssh.NewClient(conn, channels, requests), nil
}
