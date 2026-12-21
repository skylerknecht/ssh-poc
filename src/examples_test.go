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
	if strings.HasPrefix(got, " ") || !strings.Contains(got, " \\\n--host ") || strings.HasSuffix(got, "\\") {
		t.Fatalf("invalid multiline command: %q", got)
	}
	got = strings.ReplaceAll(got, " \\\n", " ")
	for _, part := range []string{"KRB5CCNAME='FILE:/tmp/cache with spaces' ./ssh-poc exploit 'LUDUS\\user'", "--host DC01.LUDUS.DOMAIN --pids 2500", "--auth kerberos --kdc 10.2.10.10 --ns 10.2.10.10:53", "--socket '/tmp/agent socket'", "--timeout 30s"} {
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
	if !strings.Contains(got, "--pids 2500") || strings.Contains(got, "SHA256:") || strings.Contains(got, "--ssh-user") || strings.Contains(got, "--target-host") {
		t.Fatalf("invalid unknown-user command: %s", got)
	}
}

func TestAccessibleKeysGroupsByPID(t *testing.T) {
	keys := []accessibleUser{
		{Name: `LAB\bob`, PID: 4200, Fingerprint: "SHA256:keyC", PublicKey: "public-C"},
		{Name: `LAB\alice`, PID: 2500, Fingerprint: "SHA256:keyB", PublicKey: "public-B"},
		{Name: `LAB\alice`, PID: 2500, Fingerprint: "SHA256:keyA", PublicKey: "public-A"},
		{Name: `LAB\bob`, PID: 2500, Fingerprint: "SHA256:keyE", PublicKey: "public-E"},
		{PID: 2500, Fingerprint: "SHA256:keyD", PublicKey: "public-D"},
	}
	got := formatAccessibleKeys(request{Host: "10.2.10.10", Auth: "ntlm"}, keys, `LAB\user:password`, "./ssh-poc", time.Minute, nil)
	for _, want := range []string{
		"Key 1:\n  Accessible via PID:\n    2500\n",
		"Key 3:\n  Accessible via PID:\n    4200\n",
		`Comment: "(none)"`,
		"Fingerprint: SHA256:keyA\n  Public key: public-A",
		"Fingerprint: SHA256:keyB\n  Public key: public-B",
		"Fingerprint: SHA256:keyC\n  Public key: public-C",
		"Fingerprint: SHA256:keyD\n  Public key: public-D",
		"Fingerprint: SHA256:keyE\n  Public key: public-E",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q from:\n%s", want, got)
		}
	}
	if strings.Count(got, "\nExploit Command:\n  ./ssh-poc exploit ") != 1 || !strings.Contains(got, "\n    --pids 2500,4200") {
		t.Fatalf("expected one combined exploit command:\n%s", got)
	}
	if summary := accessibleKeysSummary("dc01.ludus.domain", keys); summary != "[+] Host DC01.LUDUS.DOMAIN exposes 5 distinct SSH keys through 2 accessible PIDs" {
		t.Fatalf("unexpected host summary: %s", summary)
	}
	if summary := accessibleKeysSummary("10.2.10.10", keys[:1]); summary != "[+] Host 10.2.10.10 exposes 1 distinct SSH key through 1 accessible PID" {
		t.Fatalf("unexpected singular host summary: %s", summary)
	}
}

func TestPIDListWrapsAfterTenEntries(t *testing.T) {
	key := accessibleUser{PID: 4, Fingerprint: "A", PublicKey: "public-A"}
	for pid := uint32(4); pid <= 60; pid += 4 {
		key.PIDs = append(key.PIDs, pid)
	}
	got := formatKeyCatalogue([]accessibleUser{key})
	want := "Accessible via PIDs:\n    4, 8, 12, 16, 20, 24, 28, 32, 36, 40,\n    44, 48, 52, 56, 60\n"
	if !strings.Contains(got, want) {
		t.Fatalf("PID list was truncated or wrapped incorrectly:\n%s", got)
	}
}

func TestSingleAccessPathUsesCompactReport(t *testing.T) {
	keys := []accessibleUser{
		{PID: 2500, Fingerprint: "SHA256:keyA", PublicKey: "public-A", Comments: []string{`LAB\alice@HOST`}},
		{PID: 2500, Fingerprint: "SHA256:keyA", PublicKey: "public-A", Comments: []string{`LAB\bob@HOST`}},
	}
	got := formatAccessibleKeys(request{Host: "host.example", Auth: "ntlm"}, keys, `LAB\user:password`, "./ssh-poc", time.Minute, nil)
	if strings.Count(got, "Key 1:") != 1 || strings.Contains(got, "Key 2:") || strings.Contains(got, "PIDs with this key set:") || strings.Contains(got, "Available keys:") || strings.Count(got, "  Comment: ") != 2 || !strings.Contains(got, "Public key: public-A\nExploit Command:\n  ./ssh-poc exploit") || !strings.Contains(got, "\n    --host ") {
		t.Fatalf("unexpected compact report:\n%s", got)
	}
}

func TestCombinedExampleUsesKnownPID(t *testing.T) {
	req := request{Host: "host.example", Auth: "ntlm", PIDs: steppedPIDs(2496, 2504, 1)}
	out := formatAccessibleKeys(req, []accessibleUser{{PID: 2500, Fingerprint: "A", PublicKey: "public-A"}}, `LAB\user:password`, "./ssh-poc", time.Minute, map[string]bool{"pids": true})
	if strings.Contains(out, "--scan-pids") || !strings.Contains(out, "--pids 2500") {
		t.Fatal(out)
	}
}

func TestCommentAutoTargets(t *testing.T) {
	for _, tt := range []struct{ comment, want string }{
		{`ludus\DOMAINADMIN@dc01`, `LUDUS\domainadmin@DC01`},
		{"Alice@server.example:2222", "alice@SERVER.EXAMPLE:2222"},
		{"alice@example.test@server.example", "alice@example.test@SERVER.EXAMPLE"},
		{"alice@[::1]:2222", "alice@[::1]:2222"},
		{"alice", ""}, {"alice@", ""}, {"@server", ""}, {"work laptop alice@server", ""},
		{"alice@server/path", ""}, {"alice@$(command)", ""}, {"alice@server:0", ""}, {"alice@server..example", ""},
	} {
		if got := commentAutoTarget(tt.comment); got != tt.want {
			t.Errorf("commentAutoTarget(%q)=%q; want %q", tt.comment, got, tt.want)
		}
	}
}

func TestAutoExamplesPreserveInputsAndDeduplicateDestinations(t *testing.T) {
	keys := []accessibleUser{
		{PID: 2500, Fingerprint: "A", PublicKey: "key-A", Comments: []string{`lab\ALICE@host`, `LAB\alice@HOST`}},
		{PID: 4200, Fingerprint: "B", PublicKey: "key-B", Comments: []string{"bob@other:2222", "work laptop"}},
	}
	req := request{Host: "dc.example.test", Auth: "kerberos", KDC: "10.2.10.10", NameServer: "10.2.10.10:53", Socks: "socks5h://127.0.0.1:1080", CCache: "/tmp/user.ccache"}
	got := formatAccessibleKeys(req, keys, `LAB\user`, "./ssh-poc", 30*time.Second, map[string]bool{"timeout": true})
	for _, part := range []string{"--pids 2500,4200", "--auth kerberos", "--kdc 10.2.10.10", "--ns 10.2.10.10:53", "--socks socks5h://127.0.0.1:1080", "--timeout 30s", "KRB5CCNAME=FILE:/tmp/user.ccache"} {
		if strings.Count(got, part) != 3 {
			t.Errorf("expected %q in all three commands:\n%s", part, got)
		}
	}
	if strings.Count(got, "--auto ") != 2 || !strings.Contains(got, "\n    --auto 'LAB\\alice@HOST'") || !strings.Contains(got, "\n    --auto bob@OTHER:2222") {
		t.Fatalf("unexpected auto examples:\n%s", got)
	}
}
