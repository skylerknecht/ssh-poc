package main

import (
	"fmt"
	"net"
	"sort"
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
	return formatExploitExample(req, user, credential, program, timeout, provided, "")
}

func formatExploitExample(req request, user accessibleUser, credential, program string, timeout time.Duration, provided map[string]bool, indent string) string {
	args := []string{program, "exploit", credential, "--host", displayHost(req.Host)}
	pids := req.PIDs
	if len(pids) == 0 {
		pids = []uint32{user.PID}
	}
	args = append(args, "--pids", joinPIDs(pids))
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
	if req.Socket != "" {
		args = append(args, "--socket", req.Socket)
	}
	if provided["timeout"] {
		args = append(args, "--timeout", timeout.String())
	}
	if req.Auto != "" {
		args = append(args, "--auto", req.Auto)
	}
	for i := range args {
		args[i] = shellQuote(args[i])
	}
	lines := []string{strings.Join(args[:3], " ")}
	for i := 3; i < len(args); i += 2 {
		lines = append(lines, indent+strings.Join(args[i:i+2], " "))
	}
	if req.CCache != "" {
		lines[0] = "KRB5CCNAME=" + shellQuote("FILE:"+req.CCache) + " " + lines[0]
	}
	return strings.Join(lines, " \\\n")
}

func accessiblePIDs(users []accessibleUser) []uint32 {
	groups := accessGroups(keyCatalogue(users))
	var pids []uint32
	for _, group := range groups {
		pids = append(pids, group.PIDs...)
	}
	sort.Slice(pids, func(i, j int) bool { return pids[i] < pids[j] })
	return pids
}

func accessibleKeysSummary(host string, users []accessibleUser) string {
	catalogue := keyCatalogue(users)
	pids := accessiblePIDs(catalogue)
	return fmt.Sprintf("[+] Host %s exposes %d distinct SSH %s through %d accessible %s", displayHost(host), len(catalogue), plural(len(catalogue), "key", "keys"), len(pids), plural(len(pids), "PID", "PIDs"))
}

func formatAccessibleKeys(req request, users []accessibleUser, credential, program string, timeout time.Duration, provided map[string]bool) string {
	catalogue := keyCatalogue(users)
	var out strings.Builder
	out.WriteString(formatKeyCatalogue(catalogue))
	req.PIDs = coveringPIDs(catalogue)
	fmt.Fprintln(&out, "Exploit Command:")
	writeCommand := func(r request) {
		command := formatExploitExample(r, accessibleUser{}, credential, program, timeout, provided, "  ")
		fmt.Fprintln(&out, "  "+strings.ReplaceAll(command, "\n", "\n  "))
	}
	req.Auto = ""
	writeCommand(req)
	var targets []string
	for _, comment := range findingComments(catalogue) {
		if target := commentAutoTarget(comment); target != "" {
			targets = append(targets, target)
		}
	}
	for _, target := range uniqueStrings(targets) {
		fmt.Fprintln(&out)
		req.Auto = target
		writeCommand(req)
	}
	return out.String()
}

func commentAutoTarget(comment string) string {
	comment = strings.TrimSpace(comment)
	if strings.LastIndexByte(comment, '@') <= 0 {
		return ""
	}
	user, address, err := parseAutoTarget(comment)
	if err != nil || loginHint(comment) == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return ""
	}
	if net.ParseIP(host) == nil {
		name := strings.TrimSuffix(host, ".")
		if len(name) == 0 || len(name) > 253 {
			return ""
		}
		for _, label := range strings.Split(name, ".") {
			if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
				return ""
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
					return ""
				}
			}
		}
	}
	host = displayHost(host)
	if port != "22" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return displayIdentity(user) + "@" + host
}

func formatKeyCatalogue(keys []accessibleUser) string {
	var out strings.Builder
	for i, key := range keys {
		fmt.Fprintf(&out, "Key %d:\n", i+1)
		pids := findingPIDs(key)
		fmt.Fprintf(&out, "  Accessible via %s:\n", plural(len(pids), "PID", "PIDs"))
		for start := 0; start < len(pids); start += 10 {
			end := start + 10
			if end > len(pids) {
				end = len(pids)
			}
			suffix := ","
			if end == len(pids) {
				suffix = ""
			}
			fmt.Fprintf(&out, "    %s%s\n", strings.ReplaceAll(joinPIDs(pids[start:end]), ",", ", "), suffix)
		}
		comments := findingComments([]accessibleUser{key})
		if len(comments) == 0 {
			comments = []string{"(none)"}
		}
		for _, comment := range comments {
			fmt.Fprintf(&out, "  Comment: %s\n", strconv.Quote(comment))
		}
		fmt.Fprintf(&out, "  Fingerprint: %s\n", key.Fingerprint)
		fmt.Fprintf(&out, "  Public key: %s\n", key.PublicKey)
	}
	return out.String()
}

func printAccessibleKeys(req request, users []accessibleUser, credential, program string, timeout time.Duration, provided map[string]bool) {
	if len(users) == 0 {
		return
	}
	statusln(accessibleKeysSummary(req.Host, users))
	for _, line := range strings.SplitAfter(formatAccessibleKeys(req, users, credential, program, timeout, provided), "\n") {
		statusf("%s", line)
	}
}
