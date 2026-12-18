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
	req := request{Host: "dc01.ludus.domain", Auth: "kerberos", KDC: "10.2.10.10", NameServer: "10.2.10.10:53", CCache: "/tmp/cache with spaces", Socket: "/tmp/agent socket"}
	got := exploitExample(req, accessibleUser{Name: `LUDUS\admin`, PID: 2500}, `LUDUS\user`, "./ssh-poc", 30*time.Second, map[string]bool{"timeout": true})
	if strings.HasPrefix(got, " ") || !strings.Contains(got, " \\\n  --host ") || strings.HasSuffix(got, "\\") {
		t.Fatalf("invalid multiline command: %q", got)
	}
	got = strings.ReplaceAll(got, " \\\n  ", " ")
	for _, part := range []string{"KRB5CCNAME='FILE:/tmp/cache with spaces' ./ssh-poc exploit 'LUDUS\\user'", "--host DC01.LUDUS.DOMAIN --pid 2500", "--auth kerberos --kdc 10.2.10.10 --ns 10.2.10.10:53", "--socket '/tmp/agent socket'", "--timeout 30s"} {
		if !strings.Contains(got, part) {
			t.Errorf("example missing %q: %s", part, got)
		}
	}
	for _, removed := range []string{"--scan-pids", "--hosts ", "--target-host", "--ssh-user", "--ssh-port", "--host-key", "--command"} {
		if strings.Contains(got, removed) {
			t.Errorf("removed option leaked into example: %s", got)
		}
	}
}

func TestUnknownUserExample(t *testing.T) {
	user := accessibleUser{Name: "SHA256:example", Fingerprint: "SHA256:example", PID: 2500}
	if accessibleUserName(user) != unknownUser {
		t.Fatal("unlabelled key was displayed as a username")
	}
	got := exploitExample(request{Host: "10.2.10.10", Auth: "ntlm"}, user, `LAB\user:password`, "./ssh-poc", time.Minute, nil)
	if !strings.Contains(got, "--pid 2500") || strings.Contains(got, "SHA256:") || strings.Contains(got, "--ssh-user") || strings.Contains(got, "--target-host") {
		t.Fatalf("invalid unknown-user command: %s", got)
	}
}
