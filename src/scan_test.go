package main

import (
	"crypto/ed25519"
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestConfigureAnalysis(t *testing.T) {
	for _, tt := range []struct {
		name               string
		findUsers, exploit bool
		provided           map[string]bool
		rangeText          string
		wantPIDs           []uint32
		wantErr            bool
	}{
		{name: "quick default"},
		{name: "find users default", findUsers: true, wantPIDs: steppedPIDs(4, 10000, 4)},
		{name: "custom range", findUsers: true, provided: map[string]bool{"pids": true}, rangeText: "2499-2501", wantPIDs: []uint32{2499, 2500, 2501}},
		{name: "range requires find users", provided: map[string]bool{"pids": true}, rangeText: "4-10000", wantErr: true},
		{name: "invalid range", findUsers: true, provided: map[string]bool{"pids": true}, rangeText: "100-4", wantErr: true},
		{name: "exploit", exploit: true, rangeText: "4-10000"},
		{name: "analysis rejects pids", provided: map[string]bool{"pids": true}, rangeText: "4-10000", wantErr: true},
		{name: "exploit rejects find users", exploit: true, findUsers: true, provided: map[string]bool{"find-ssh-keys": true}, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := request{FindSSHKeys: tt.findUsers}
			err := configureAnalysis(&req, tt.exploit, tt.rangeText, tt.provided)
			if (err != nil) != tt.wantErr || !reflect.DeepEqual(req.PIDs, tt.wantPIDs) {
				t.Fatalf("pids=%v error=%v", req.PIDs, err)
			}
		})
	}
}

func TestPIDBatchesAreAnnouncedBeforeTheirFirstProbe(t *testing.T) {
	var batches []string
	var last scanUpdate
	req := request{PIDs: steppedPIDs(4, 2004, 4)}
	_, err := scanSelectedPIDs(req.PIDs, func(pid uint32) ([]accessibleUser, error) {
		if pid == 4 && len(batches) != 1 {
			t.Fatal("first batch was not announced")
		}
		if pid == 1004 && (len(batches) != 2 || last.Done != 250) {
			t.Fatal("second batch was not announced before its first probe")
		}
		if pid == 2004 && len(batches) != 3 {
			t.Fatal("final batch was not announced")
		}
		return nil, nil
	}, func(update scanUpdate) {
		last = update
		if text, ok := nextPIDBatch(req, update); ok {
			batches = append(batches, text)
		}
	})
	want := []string{"PIDs 4 through 1000", "PIDs 1004 through 2000", "PID 2004"}
	if err != nil || !reflect.DeepEqual(batches, want) {
		t.Fatalf("batches=%v err=%v", batches, err)
	}
}

func TestVulnerabilityResult(t *testing.T) {
	for _, tt := range []struct {
		name   string
		result result
		want   string
	}{
		{"opened", result{Host: "win01.example.test", Status: "opened", PipeAccessible: true}, "[+] Vulnerable"},
		{"missing", result{Host: "10.2.10.21", Stage: "pipe_open", Status: "failed", Error: `create "openssh-ssh-agent" failed: OBJECT_NAME_NOT_FOUND (0xc0000034)`}, "[-] Not Vulnerable"},
		{"no such file", result{Host: "10.2.10.21", Stage: "pipe_open", Error: `create "openssh-ssh-agent" failed: NO_SUCH_FILE (0xc000000f)`}, "[-] Not Vulnerable"},
		{"path missing", result{Host: "10.2.10.21", Stage: "pipe_open", Error: `create "openssh-ssh-agent" failed: OBJECT_PATH_NOT_FOUND (0xc000003a)`}, "[-] Not Vulnerable"},
		{"denied", result{Host: "10.2.10.21", Stage: "pipe_open", Error: `create "openssh-ssh-agent" failed: ACCESS_DENIED (0xc0000022)`}, "[-] Not Vulnerable"},
		{"busy", result{Host: "10.2.10.21", Stage: "pipe_open", Error: `create "openssh-ssh-agent" failed: PIPE_BUSY (0xc00000ae)`}, `[-] 10.2.10.21: The OpenSSH agent named pipe could not be opened. The reported error was: create "openssh-ssh-agent" failed: PIPE_BUSY (0xc00000ae).`},
		{"pipe transport error", result{Host: "10.2.10.21", Stage: "pipe_open", Error: "read tcp: connection reset"}, "[-] 10.2.10.21: The OpenSSH agent named pipe could not be opened. The reported error was: read tcp: connection reset."},
		{"scan failed after opening", result{Host: "10.2.10.10", Stage: "timeout", Status: "failed", PipeAccessible: true}, "[+] Vulnerable"},
		{"authentication failed", result{Host: "win01.example.test", Stage: "authenticate", Status: "failed", Error: "session setup failed: ACCESS_DENIED (0xc0000022)"}, "[-] WIN01.EXAMPLE.TEST: SMB authentication failed. The reported error was: session setup failed: ACCESS_DENIED (0xc0000022)."},
		{"resolution failed", result{Host: "win01.example.test", Stage: "resolve", Status: "failed", Error: "lookup win01.example.test: no such host"}, "[-] WIN01.EXAMPLE.TEST: The target hostname could not be resolved. The reported error was: lookup win01.example.test: no such host."},
		{"missing error detail", result{Host: "10.2.10.10", Stage: "smb_connect", Status: "failed"}, "[-] 10.2.10.10: The SMB connection could not be established. No additional error details were returned."},
		{"timeout", result{Host: "10.2.10.10", Stage: "timeout", TimeoutStage: "pipe_open", Status: "failed", Error: "Timed out while opening the OpenSSH agent named pipe. The per-target timeout was 3m."}, "[-] 10.2.10.10: Timed out while opening the OpenSSH agent named pipe. The per-target timeout was 3m."},
		{"multiline error", result{Host: "10.2.10.10", Error: "first line\r\n\tsecond line"}, "[-] 10.2.10.10: The vulnerability check could not be completed. The reported error was: first line second line."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := vulnerabilityResult(tt.result); got != tt.want {
				t.Fatalf("got %q; want %q", got, tt.want)
			}
		})
	}
}

func TestTimeoutPreservesOperationAndFindings(t *testing.T) {
	for _, stage := range []string{"worker_start", "target", "credentials", "resolve", "kerberos_tgt", "kerberos_tgs", "smb_connect", "smb_negotiate", "authenticate", "ipc_tree_connect", "pipe_open", "pipe_close", "accessible_users", "session_close"} {
		t.Run(stage, func(t *testing.T) {
			res := result{Host: "10.2.10.10", Stage: stage, Status: "failed", PipeAccessible: true, Scanned: 3, Total: 2500, Users: []accessibleUser{{Name: "alice", PID: 8}}}
			markTimeout(&res, 3*time.Minute)
			if res.Stage != "timeout" || res.TimeoutStage != stage || !strings.HasPrefix(res.Error, "Timed out while "+stageOperation(stage)+".") || !strings.Contains(res.Error, "3 of 2500 probes") {
				t.Fatalf("timeout lost stage or progress: %+v", res)
			}
			if !res.PipeAccessible || len(res.Users) != 1 || analysisOutcome(res) != "vulnerable" || !strings.Contains(failureResult(res), "Timed out while ") {
				t.Fatalf("timeout lost findings: %+v", res)
			}
		})
	}
}

func TestScanPIDRangeReportsFindingsImmediately(t *testing.T) {
	var visited []uint32
	var events []scanUpdate
	users, err := scanPIDRange(4, 15, func(pid uint32) ([]accessibleUser, error) {
		visited = append(visited, pid)
		if pid == 8 {
			return []accessibleUser{{Name: "alice", PID: pid, Fingerprint: "SHA256:keyA"}}, nil
		}
		if pid == 12 {
			if len(events) != 2 || len(events[1].Users) != 1 || events[1].Done != 2 {
				t.Fatal("finding was not emitted before the next probe")
			}
			return []accessibleUser{{Name: "ALICE", PID: pid, Fingerprint: "SHA256:keyA"}}, nil
		}
		return nil, nil
	}, func(update scanUpdate) { events = append(events, update) })
	if err != nil || !reflect.DeepEqual(visited, []uint32{4, 8, 12}) || len(users) != 1 || users[0].PID != 8 {
		t.Fatalf("visited=%v users=%v error=%v", visited, users, err)
	}
	last := events[len(events)-1]
	if last.Done != 3 || last.Total != 3 || last.PID != 12 {
		t.Fatalf("unexpected final progress: %+v", last)
	}
}

func TestScanPIDRangeRetainsUsersOnNetworkError(t *testing.T) {
	var last scanUpdate
	users, err := scanPIDRange(4, 20, func(pid uint32) ([]accessibleUser, error) {
		if pid == 4 {
			return []accessibleUser{{Name: "alice", PID: pid, Fingerprint: "SHA256:keyA"}}, nil
		}
		return nil, &net.OpError{Op: "read", Net: "tcp", Err: fmt.Errorf("connection lost")}
	}, func(update scanUpdate) { last = update })
	if err == nil || len(users) != 1 || len(last.Users) != 1 || last.Done != 1 || last.Total != 5 {
		t.Fatalf("users=%v progress=%+v error=%v", users, last, err)
	}
}

func TestScanPIDRangeDeduplicatesPublicKeys(t *testing.T) {
	var final scanUpdate
	discoveries := map[uint32][]accessibleUser{}
	known := map[uint32]int{}
	users, err := scanPIDRange(4, 16, func(pid uint32) ([]accessibleUser, error) {
		switch pid {
		case 4:
			return []accessibleUser{
				{Name: "alice", PID: pid, Fingerprint: "SHA256:keyB"},
				{Name: "alice", PID: pid, Fingerprint: "SHA256:keyA"},
			}, nil
		case 8:
			return []accessibleUser{
				{Name: "different label", PID: pid, Fingerprint: "SHA256:keyA"},
				{Name: "alice", PID: pid, Fingerprint: "SHA256:keya"},
			}, nil
		default:
			return []accessibleUser{{Name: "alice", PID: pid, Fingerprint: "SHA256:keyB"}}, nil
		}
	}, func(update scanUpdate) {
		final = update
		if update.KnownKeys != 0 {
			known[update.PID] = update.KnownKeys
		}
		if len(update.Found) != 0 {
			discoveries[update.PID] = update.Found
		}
	})
	want := []accessibleUser{
		{Name: "alice", PID: 4, Fingerprint: "SHA256:keyA", PIDs: []uint32{4, 8}, LoginHints: []string{"alice"}},
		{Name: "alice", PID: 4, Fingerprint: "SHA256:keyB", PIDs: []uint32{4, 12, 16}, LoginHints: []string{"alice"}},
		{Name: "alice", PID: 8, Fingerprint: "SHA256:keya", PIDs: []uint32{8}, LoginHints: []string{"alice"}},
	}
	if err != nil || !reflect.DeepEqual(users, want) || !reflect.DeepEqual(final.Users, want) || final.Done != 4 {
		t.Fatalf("users=%v progress=%+v error=%v; want %v", users, final, err, want)
	}
	if len(discoveries) != 2 || len(discoveries[4]) != 2 || len(discoveries[8]) != 2 || discoveries[8][0].Fingerprint != "SHA256:keyA" || len(final.Found) != 0 || !reflect.DeepEqual(known, map[uint32]int{8: 1, 12: 1, 16: 1}) {
		t.Fatalf("live discoveries lost the full PID key list or repeated a duplicate: %v", discoveries)
	}
}

func TestDuplicateKeyStatus(t *testing.T) {
	if got := duplicateKeysResult(2500, 1); got != "PID 2500 exposes an already identified key" {
		t.Fatal(got)
	}
	if got := duplicateKeysResult(2500, 2); got != "PID 2500 exposes 2 already identified keys" {
		t.Fatal(got)
	}
	if got := colorStatus("[!] known key"); got != "\x1b[33m[!]\x1b[0m known key" {
		t.Fatal(got)
	}
}

func TestImpersonationResultGroupsKeysAndUsers(t *testing.T) {
	users := []accessibleUser{
		{Name: `lab\bob`, Fingerprint: "SHA256:keyB", Comments: []string{`lab\bob@HOST`}},
		{Name: `LAB\alice`, Fingerprint: "SHA256:keyA", Comments: []string{`LAB\alice@HOST`}},
		{Name: `LAB\alice`, Fingerprint: "SHA256:keyC", Comments: []string{`LAB\alice@HOST`}},
		{Name: `LAB\BOB`, Fingerprint: "SHA256:keyB", Comments: []string{`lab\bob@HOST`}},
	}
	want := `PID 2500 exposes 3 SSH keys`
	if got := impersonationResult(2500, users); got != want {
		t.Fatalf("got %q; want %q", got, want)
	}
	if got := impersonationResult(8, []accessibleUser{{Fingerprint: "SHA256:keyA"}}); got != "PID 8 exposes 1 SSH key" {
		t.Fatalf("unexpected unnamed-key result: %s", got)
	}
}

func TestAgentIdentitiesKeepsEveryPublicKey(t *testing.T) {
	var keys []*agent.Key
	var expected []string
	for _, seedByte := range []byte{1, 2} {
		seed := make([]byte, ed25519.SeedSize)
		seed[0] = seedByte
		public, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed).Public())
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, &agent.Key{Blob: public.Marshal(), Comment: `LAB\alice@HOST`})
		expected = append(expected, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public))))
	}
	users, err := agentIdentities(keys, 2500)
	if err != nil || len(users) != 2 {
		t.Fatalf("users=%v error=%v", users, err)
	}
	for i, user := range users {
		if user.Name != `LAB\alice` || user.PID != 2500 || user.PublicKey != expected[i] || user.Fingerprint == "" {
			t.Fatalf("key %d lost identity or public material: %+v", i, user)
		}
	}
	if users[0].Fingerprint == users[1].Fingerprint {
		t.Fatal("different public keys share a finding")
	}
}
