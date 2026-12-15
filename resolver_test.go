package main

import "testing"

func TestKerberosTargetName(t *testing.T) {
	for _, tt := range []struct {
		host, want string
		invalid    bool
	}{
		{"DC01.ludus.domain", "DC01.ludus.domain", false},
		{"DC01.ludus.domain.", "DC01.ludus.domain", false},
		{"DC01", "DC01", false},
		{"10.2.10.10", "", true},
		{"10.2.10.10.", "", true},
		{"2001:db8::1", "", true},
		{"[2001:db8::1]", "", true},
		{"", "", true},
	} {
		got, err := kerberosTargetName(tt.host)
		if got != tt.want || (err != nil) != tt.invalid {
			t.Errorf("kerberosTargetName(%q) = %q, %v", tt.host, got, err)
		}
	}
}

func TestDNSServerAddress(t *testing.T) {
	for _, tt := range []struct {
		name    string
		req     request
		want    string
		invalid bool
	}{
		{"system resolver", request{Auth: "ntlm"}, "", false},
		{"KDC default", request{Auth: "kerberos", KDC: "10.2.10.10"}, "10.2.10.10:53", false},
		{"KDC with port", request{Auth: "kerberos", KDC: "dc.example.test:88"}, "dc.example.test:53", false},
		{"explicit override", request{Auth: "kerberos", KDC: "dc.example.test", NameServer: "10.2.10.11:5353"}, "10.2.10.11:5353", false},
		{"IPv6", request{Auth: "kerberos", KDC: "2001:db8::1"}, "[2001:db8::1]:53", false},
		{"IPv6 with port", request{NameServer: "[2001:db8::1]:5353"}, "[2001:db8::1]:5353", false},
		{"empty host", request{NameServer: ":53"}, "", true},
		{"invalid port", request{NameServer: "10.2.10.10:65536"}, "", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := dnsServerAddress(tt.req)
			if got != tt.want || (err != nil) != tt.invalid {
				t.Fatalf("dnsServerAddress = %q, %v; want %q, invalid=%v", got, err, tt.want, tt.invalid)
			}
		})
	}
}
