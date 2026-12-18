package main

import (
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestConfigureAnalysis(t *testing.T) {
	for _, tt := range []struct {
		name               string
		findUsers, exploit bool
		provided           map[string]bool
		rangeText          string
		wantStart, wantEnd uint32
		wantErr            bool
	}{
		{name: "quick default", rangeText: "4-10000"},
		{name: "find users default", findUsers: true, rangeText: "4-10000", wantStart: 4, wantEnd: 10000},
		{name: "custom range", findUsers: true, provided: map[string]bool{"scan-pids": true}, rangeText: "2500-2500", wantStart: 2500, wantEnd: 2500},
		{name: "range requires find users", provided: map[string]bool{"scan-pids": true}, rangeText: "4-10000", wantErr: true},
		{name: "invalid range", findUsers: true, rangeText: "100-4", wantErr: true},
		{name: "exploit", exploit: true, rangeText: "4-10000"},
		{name: "exploit rejects find users", exploit: true, findUsers: true, provided: map[string]bool{"find-users": true}, wantErr: true},
		{name: "exploit rejects range", exploit: true, provided: map[string]bool{"scan-pids": true}, rangeText: "4-10000", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := request{FindUsers: tt.findUsers}
			err := configureAnalysis(&req, tt.exploit, tt.rangeText, tt.provided)
			if (err != nil) != tt.wantErr || req.ScanStart != tt.wantStart || req.ScanEnd != tt.wantEnd {
				t.Fatalf("range=%d-%d error=%v", req.ScanStart, req.ScanEnd, err)
			}
		})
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
			return []accessibleUser{{Name: "alice", PID: pid}}, nil
		}
		if pid == 12 {
			if len(events) != 2 || len(events[1].Users) != 1 || events[1].Done != 2 {
				t.Fatal("finding was not emitted before the next probe")
			}
			return []accessibleUser{{Name: "ALICE", PID: pid}}, nil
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
			return []accessibleUser{{Name: "alice", PID: pid}}, nil
		}
		return nil, &net.OpError{Op: "read", Net: "tcp", Err: fmt.Errorf("connection lost")}
	}, func(update scanUpdate) { last = update })
	if err == nil || len(users) != 1 || len(last.Users) != 1 || last.Done != 1 || last.Total != 5 {
		t.Fatalf("users=%v progress=%+v error=%v", users, last, err)
	}
}
