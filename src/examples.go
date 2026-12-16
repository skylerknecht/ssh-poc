package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

func shellQuote(value string) string {
	if value != "" && strings.IndexFunc(value, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_@%+=:,./-", r))
	}) == -1 {
		return value
	}
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func exploitExample(req request, user accessibleUser, credential, program string, timeout time.Duration, provided map[string]bool) string {
	target := req.SSHHost
	if target == "" {
		target = req.Host
	}
	args := []string{program, "exploit", credential, "--host", displayHost(req.Host), "--target-host", displayHost(target), "--pid", strconv.FormatUint(uint64(user.PID), 10)}
	if req.Auth == "kerberos" || provided["auth"] {
		args = append(args, "--auth", req.Auth)
	}
	if req.KDC != "" {
		args = append(args, "--kdc", displayHost(req.KDC))
	}
	if req.NameServer != "" {
		args = append(args, "--ns", req.NameServer)
	}
	if req.Socks != "" {
		args = append(args, "--socks", req.Socks)
	}
	sshUser := req.SSHUser
	if sshUser == "" && user.Name != user.Fingerprint && !strings.HasPrefix(user.Name, "SHA256:") {
		sshUser = user.Name
	}
	if sshUser != "" {
		args = append(args, "--ssh-user", sshUser)
	}
	if provided["ssh-port"] {
		args = append(args, "--ssh-port", strconv.Itoa(req.SSHPort))
	}
	if req.HostKey != "" {
		args = append(args, "--host-key", req.HostKey)
	}
	if provided["timeout"] {
		args = append(args, "--timeout", timeout.String())
	}
	if provided["command"] && req.Command != "" {
		args = append(args, "--command", req.Command)
	}
	for i := range args {
		args[i] = shellQuote(args[i])
	}
	lines := []string{strings.Join(args[:3], " ")}
	for i := 3; i < len(args); i += 2 {
		lines = append(lines, "  "+strings.Join(args[i:i+2], " "))
	}
	if req.CCache != "" {
		lines[0] = "KRB5CCNAME=" + shellQuote("FILE:"+req.CCache) + " " + lines[0]
	}
	return strings.Join(lines, " \\\n")
}

func printVulnerableUsers(req request, users []accessibleUser, credential, program string, timeout time.Duration, provided map[string]bool) {
	if len(users) == 0 {
		return
	}
	statusln("[+] Vulnerable User(s):")
	for i, user := range users {
		if i > 0 {
			fmt.Println()
		}
		fmt.Printf("%d.) %s via PID %d\n", i+1, displayIdentity(user.Name), user.PID)
		fmt.Println("# Exploit command:")
		fmt.Println(exploitExample(req, user, credential, program, timeout, provided))
	}
}
