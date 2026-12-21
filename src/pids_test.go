package main

import (
	"reflect"
	"testing"
)

func TestParsePIDs(t *testing.T) {
	for _, tt := range []struct {
		input string
		want  []uint32
	}{
		{"9050,10250", []uint32{9050, 10250}},
		{"1000-1100", steppedPIDs(1000, 1100, 1)},
		{"9-11,4,10-12, 5-8,4", steppedPIDs(4, 12, 1)},
		{"65535-65537", []uint32{65535, 65536, 65537}},
		{"4294967294-4294967295,4294967295", []uint32{4294967294, 4294967295}},
	} {
		got, err := parsePIDs(tt.input)
		if err != nil || !reflect.DeepEqual(got, tt.want) {
			t.Fatalf("%q: got %v, error %v", tt.input, got, err)
		}
	}
	for _, input := range []string{"", "0", "-1", "1,", "1,,2", "1-", "1-2-3", "2-1", "1.5", "0x10", "4294967296", "1-4294967295", "1-1000001"} {
		if _, err := parsePIDs(input); err == nil {
			t.Errorf("accepted invalid selection %q", input)
		}
	}
}

func TestSelectedPIDScanHasNoGaps(t *testing.T) {
	pids, err := parsePIDs("1000-1251,9050,10250")
	if err != nil {
		t.Fatal(err)
	}
	req := request{PIDs: pids}
	var visited []uint32
	var batches []string
	_, err = scanSelectedPIDs(pids, func(pid uint32) ([]accessibleUser, error) { visited = append(visited, pid); return nil, nil }, func(update scanUpdate) {
		if label, ok := nextPIDBatch(req, update); ok {
			batches = append(batches, label)
		}
	})
	if err != nil || !reflect.DeepEqual(visited, pids) {
		t.Fatalf("visited=%v error=%v", visited, err)
	}
	want := []string{"PIDs 1000 through 1249", "PIDs 1250 through 1251, 9050, 10250"}
	if !reflect.DeepEqual(batches, want) {
		t.Fatalf("batches=%v", batches)
	}
	var exploit request
	if err := configureExploitPIDs(&exploit, "2501,2499-2501"); err != nil || exploit.PID != 2499 || !reflect.DeepEqual(exploit.PIDs, []uint32{2499, 2500, 2501}) {
		t.Fatalf("exploit=%+v error=%v", exploit, err)
	}
}
