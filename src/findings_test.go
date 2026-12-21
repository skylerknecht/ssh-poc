package main

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestFindingsPreserveOverlappingAccessPaths(t *testing.T) {
	observations := []accessibleUser{
		{PID: 4, Fingerprint: "A", PublicKey: "public-A", Comments: []string{"alice@one"}},
		{PID: 8, Fingerprint: "A", PublicKey: "public-A", Comments: []string{"bob@two"}},
		{PID: 8, Fingerprint: "B", PublicKey: "public-B", Comments: []string{"alice@one"}},
		{PID: 12, Fingerprint: "A", PublicKey: "public-A", Comments: []string{"alice@one"}},
		{PID: 12, Fingerprint: "B", PublicKey: "public-B", Comments: []string{"alice@one"}},
		{PID: 16, Fingerprint: "C", PublicKey: "public-C", Comments: []string{"work laptop"}},
		{PID: 12, Fingerprint: "B", PublicKey: "public-B", Comments: []string{"alice@one"}},
	}
	catalogue := keyCatalogue(observations)
	if len(catalogue) != 3 || !reflect.DeepEqual(catalogue[0].PIDs, []uint32{4, 8, 12}) || !reflect.DeepEqual(catalogue[0].LoginHints, []string{"alice", "bob"}) || !reflect.DeepEqual(catalogue[0].Comments, []string{"alice@one", "bob@two"}) {
		t.Fatalf("lost observations: %+v", catalogue)
	}
	want := []accessGroup{{PIDs: []uint32{4}, KeyNumbers: []int{1}}, {PIDs: []uint32{8, 12}, KeyNumbers: []int{1, 2}}, {PIDs: []uint32{16}, KeyNumbers: []int{3}}}
	if got := accessGroups(catalogue); !reflect.DeepEqual(got, want) {
		t.Fatalf("groups=%+v; want %+v", got, want)
	}
	out := formatAccessibleKeys(request{Host: "host.example", Auth: "ntlm"}, observations, `LAB\user:password`, "./ssh-poc", time.Minute, nil)
	for _, public := range []string{"public-A", "public-B", "public-C"} {
		if strings.Count(out, public) != 1 {
			t.Fatalf("repeated or lost public key %s:\n%s", public, out)
		}
	}
	if strings.Count(out, "./ssh-poc exploit") != 3 || !strings.Contains(out, "Key 1:\n  Accessible via PIDs:\n    4, 8, 12\n") || !strings.Contains(out, "Key 2:\n  Accessible via PIDs:\n    8, 12\n") || !strings.Contains(out, "--pids 8,16") {
		t.Fatalf("incorrect access commands:\n%s", out)
	}
	if got := accessibleKeysSummary("host.example", observations); got != "[+] Host HOST.EXAMPLE exposes 3 distinct SSH keys through 4 accessible PIDs" {
		t.Fatal(got)
	}
}

func TestFindingMergePreservesSnapshotsAndHints(t *testing.T) {
	byKey := map[string]accessibleUser{}
	mergeFinding(byKey, accessibleUser{PID: 4, Fingerprint: "A", Name: "alice"})
	before := byKey["A"]
	mergeFinding(byKey, accessibleUser{PID: 8, Fingerprint: "A", Comments: []string{"bob@host"}})
	if !reflect.DeepEqual(before.PIDs, []uint32{4}) || !reflect.DeepEqual(before.LoginHints, []string{"alice"}) {
		t.Fatalf("old snapshot changed: %+v", before)
	}
	if !reflect.DeepEqual(byKey["A"].LoginHints, []string{"alice", "bob"}) {
		t.Fatalf("lost earlier hint: %+v", byKey["A"])
	}
}

func TestLoginHintsAreConservative(t *testing.T) {
	for _, comment := range []string{"", "   ", "work laptop", "alice\nadmin", "SHA256:abc", "-oProxyCommand=command", "../../key", "$(command)"} {
		if got := loginHint(comment); got != "" {
			t.Errorf("loginHint(%q)=%q", comment, got)
		}
	}
	if got := loginHint(`lab\ALICE@HOST`); got != `LAB\alice` {
		t.Fatal(got)
	}
}

func TestScanPreservesNewCommentsWithoutRepeatingKnownKeys(t *testing.T) {
	var discoveries []uint32
	keys, err := scanPIDRange(4, 12, func(pid uint32) ([]accessibleUser, error) {
		comment := "alice@host"
		if pid >= 8 {
			comment = "bob@host"
		}
		return []accessibleUser{{PID: pid, Fingerprint: "A", Comments: []string{comment}}}, nil
	}, func(update scanUpdate) {
		if len(update.Found) != 0 {
			discoveries = append(discoveries, update.PID)
		}
	})
	if err != nil || !reflect.DeepEqual(discoveries, []uint32{4}) || len(keys) != 1 || !reflect.DeepEqual(keys[0].PIDs, []uint32{4, 8, 12}) || !reflect.DeepEqual(keys[0].Comments, []string{"alice@host", "bob@host"}) {
		t.Fatalf("discoveries=%v keys=%+v error=%v", discoveries, keys, err)
	}
}
