package main

import (
	"fmt"
	"net"
	"reflect"
	"testing"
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
		{"opened", result{Host: "win01.example.test", Status: "opened", PipeAccessible: true}, "[+] WIN01.EXAMPLE.TEST: vulnerable"},
		{"missing", result{Host: "10.2.10.21", Stage: "pipe_open", Status: "failed"}, "[-] 10.2.10.21: not vulnerable"},
		{"scan failed after opening", result{Host: "10.2.10.10", Stage: "timeout", Status: "failed", PipeAccessible: true}, "[+] 10.2.10.10: vulnerable"},
		{"authentication failed", result{Host: "win01.example.test", Stage: "authenticate", Status: "failed"}, "[-] WIN01.EXAMPLE.TEST: not vulnerable"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := vulnerabilityResult(tt.result); got != tt.want {
				t.Fatalf("got %q; want %q", got, tt.want)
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
