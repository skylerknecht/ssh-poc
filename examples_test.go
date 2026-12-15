package main

import (
	"strings"
	"testing"
	"time"
)

func TestShellQuote(t *testing.T) {
	for _, tt := range []struct{ input, want string }{
		{"", "''"},
		{"DC01.LUDUS.DOMAIN", "DC01.LUDUS.DOMAIN"},
		{"abc'def", "'abc'\"'\"'def'"},
		{"$(command)`command`!", "'$(command)`command`!'"},
	} {
		if got := shellQuote(tt.input); got != tt.want {
			t.Errorf("shellQuote(%q) = %q; want %q", tt.input, got, tt.want)
		}
	}
}

func TestExploitExampleOptions(t *testing.T) {
	req := request{Host: "dc01.ludus.domain", Auth: "kerberos", KDC: "10.2.10.10", NameServer: "10.2.10.10:53", CCache: "/tmp/cache with spaces", SSHHost: "ssh.ludus.domain", SSHUser: "CaseSensitive", SSHPort: 2222, Command: "printf '%s' value", HostKey: "SHA256:test"}
	got := exploitExample(req, accessibleUser{Name: `LUDUS\admin`, PID: 2500}, `LUDUS\user`, "./ssh-poc", 30*time.Second, map[string]bool{"ssh-port": true, "timeout": true, "command": true})
	if strings.HasPrefix(got, " ") || !strings.Contains(got, " \\\n  --host ") || strings.HasSuffix(got, "\\") {
		t.Fatalf("invalid multiline command: %q", got)
	}
	got = strings.ReplaceAll(got, " \\\n  ", " ")
	for _, part := range []string{"KRB5CCNAME='FILE:/tmp/cache with spaces' ./ssh-poc exploit 'LUDUS\\user'", "--host DC01.LUDUS.DOMAIN --target-host SSH.LUDUS.DOMAIN --pid 2500", "--auth kerberos --kdc 10.2.10.10 --ns 10.2.10.10:53", "--ssh-user CaseSensitive", "--ssh-port 2222", "--host-key SHA256:test", "--timeout 30s", "--command 'printf '\"'\"'%s'\"'\"' value'"} {
		if !strings.Contains(got, part) {
			t.Errorf("example missing %q: %s", part, got)
		}
	}
	if strings.Contains(got, "--scan-pids") || strings.Contains(got, "--hosts ") {
		t.Errorf("analysis-only options leaked into example: %s", got)
	}
}
