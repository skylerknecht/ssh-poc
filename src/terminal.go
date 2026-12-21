package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/term"
)

func parseAutoTarget(target string) (string, string, error) {
	at := strings.LastIndexByte(target, '@')
	bad := func() (string, string, error) {
		return "", "", fmt.Errorf("--auto must be USER@HOST or USER@HOST:PORT")
	}
	if at <= 0 || at == len(target)-1 || strings.ContainsAny(target, "\x00\r\n\t ") {
		return bad()
	}
	user, host, port := target[:at], target[at+1:], "22"
	if h, p, err := net.SplitHostPort(host); err == nil {
		host, port = h, p
	} else if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		host = ip.String()
	} else if strings.Contains(host, ":") {
		return bad()
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || host == "" || strings.ContainsAny(host, "/\\[]") {
		return bad()
	}
	return user, net.JoinHostPort(host, strconv.Itoa(n)), nil
}

func validateAutoTarget(target string) error {
	_, _, err := parseAutoTarget(target)
	return err
}

func acceptSSHHost(_ string, _ net.Addr, _ ssh.PublicKey) error {
	return nil
}
func automaticSSH(ctx context.Context, req request, remote agent.Agent) error {
	user, address, err := parseAutoTarget(req.Auto)
	if err != nil {
		return err
	}
	resolver, err := resolverFor(req)
	if err != nil {
		return err
	}
	dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	conn, err := dialTarget(dialCtx, req, resolver, "tcp", address)
	cancel()
	if err != nil {
		return fmt.Errorf("connect to SSH at %s: %w", address, err)
	}
	defer conn.Close()
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	config := &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeysCallback(remote.Signers)}, HostKeyCallback: acceptSSHHost}
	connection, channels, requests, err := ssh.NewClientConn(conn, address, config)
	if err != nil {
		return fmt.Errorf("SSH handshake with %s: %w", address, err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		connection.Close()
		return err
	}
	client := ssh.NewClient(connection, channels, requests)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	return interactiveShell(ctx, session)
}

func interactiveShell(ctx context.Context, session *ssh.Session) error {
	fd := int(os.Stdin.Fd())
	interactive := term.IsTerminal(fd)
	width, height := 80, 24
	if interactive {
		if w, h, err := term.GetSize(fd); err == nil && w > 0 && h > 0 {
			width, height = w, h
		}
		terminal := os.Getenv("TERM")
		if terminal == "" || terminal == "dumb" {
			terminal = "xterm-256color"
		}
		if err := session.RequestPty(terminal, height, width, ssh.TerminalModes{ssh.ECHO: 1, ssh.ICANON: 1, ssh.ISIG: 1, ssh.TTY_OP_ISPEED: 14400, ssh.TTY_OP_OSPEED: 14400}); err != nil {
			return fmt.Errorf("request SSH terminal: %w", err)
		}
		state, err := term.MakeRaw(fd)
		if err != nil {
			return err
		}
		defer term.Restore(fd, state)
	}
	session.Stdin, session.Stdout, session.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := session.Shell(); err != nil {
		return err
	}
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				_ = session.Close()
				return
			case <-ticker.C:
				if interactive {
					w, h, err := term.GetSize(fd)
					if err == nil && w > 0 && h > 0 && (w != width || h != height) {
						if session.WindowChange(h, w) != nil {
							return
						}
						width, height = w, h
					}
				}
			}
		}
	}()
	err := session.Wait()
	close(done)
	<-stopped
	return err
}
