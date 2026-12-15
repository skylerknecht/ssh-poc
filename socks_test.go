package main

import (
	"strings"
	"testing"
	"time"
)

func TestSocksURL(t *testing.T) {
	cfg, err := parseSocks("socks5h://alice:p%40ss%3Aword@[::1]:1080")
	if err != nil || cfg == nil || !cfg.remoteDNS || cfg.address != "[::1]:1080" || cfg.auth.User != "alice" || cfg.auth.Password != "p@ss:word" {
		t.Fatalf("URL parsing failed: %v", err)
	}
	cfg, err = parseSocks("socks5://127.0.0.1:1080")
	if err != nil || cfg.remoteDNS || cfg.auth != nil {
		t.Fatalf("plain SOCKS URL: %v", err)
	}
	for _, value := range []string{"http://proxy:1080", "socks5://proxy", "socks5://proxy:0", "socks5://proxy:65536", "socks5://proxy:1080/path", "socks5://proxy:1080?secret=value", "socks5://:secret@proxy:1080", "socks5://user:secret@proxy:bad"} {
		_, err := parseSocks(value)
		if err == nil {
			t.Errorf("accepted invalid URL %q", value)
		} else if strings.Contains(err.Error(), "secret") {
			t.Errorf("proxy credentials leaked in error")
		}
	}
}

func TestExploitExampleSocks(t *testing.T) {
	req := request{Host: "dc.example.test", Socks: "socks5h://user:p%40ss@127.0.0.1:1080"}
	got := exploitExample(req, accessibleUser{Name: `EXAMPLE\admin`, PID: 2500}, `EXAMPLE\user:password`, "./ssh-poc", time.Minute, nil)
	if !strings.Contains(got, "\n  --socks "+req.Socks+" \\\n") {
		t.Fatalf("proxy missing from example: %s", got)
	}
}
