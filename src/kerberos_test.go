package main

import "testing"

func TestMatchingRealm(t *testing.T) {
	for _, tt := range []struct {
		requested, actual string
		want              bool
	}{
		{"ludus", "LUDUS.DOMAIN", true},
		{"ludus.domain", "LUDUS.DOMAIN", true},
		{"ludus.other", "LUDUS.DOMAIN", false},
		{"other", "LUDUS.DOMAIN", false},
		{"", "LUDUS.DOMAIN", false},
	} {
		if got := matchingRealm(tt.requested, tt.actual); got != tt.want {
			t.Errorf("matchingRealm(%q, %q) = %v", tt.requested, tt.actual, got)
		}
	}
}

func TestKerberosCachePath(t *testing.T) {
	for _, tt := range []struct {
		name, want string
		invalid    bool
	}{
		{"FILE:/tmp/user.ccache", "/tmp/user.ccache", false},
		{"/tmp/user.ccache", "/tmp/user.ccache", false},
		{"relative.ccache", "relative.ccache", false},
		{"", "", true},
		{"FILE:", "", true},
		{"KEYRING:persistent:1000", "", true},
		{"KCM:", "", true},
	} {
		got, err := kerberosCachePath(tt.name)
		if got != tt.want || (err != nil) != tt.invalid {
			t.Errorf("kerberosCachePath(%q) = %q, %v", tt.name, got, err)
		}
	}
}
