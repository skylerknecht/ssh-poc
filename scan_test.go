package main

import (
	"fmt"
	"net"
	"reflect"
	"testing"
)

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
