package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestAutoSSHDestination(t *testing.T) {
	for _, target := range []string{`LAB\alice@host`, "alice@example.test@host", "alice@[::1]"} {
		if err := validateAutoTarget(target); err != nil {
			t.Fatal(err)
		}
	}
	for _, target := range []string{"", "host", "@host", "user@", "user@host\n-oProxyCommand=x", "user@host command"} {
		if err := validateAutoTarget(target); err == nil {
			t.Fatalf("accepted invalid destination %q", target)
		}
	}
	user, address, err := parseAutoTarget(`LAB\alice@[::1]:2222`)
	if err != nil || user != `LAB\alice` || address != "[::1]:2222" {
		t.Fatalf("destination parsed as %q %q: %v", user, address, err)
	}
}

func TestAgentBridgeProtocolAndCleanup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket permissions are tested on Linux")
	}
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(&private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: private, Comment: `LAB\alice@HOST`}); err != nil {
		t.Fatal(err)
	}
	listener, path, cleanup, err := listenAgentSocket("", 2500)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("socket permissions: %v %v", info, err)
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil || dirInfo.Mode().Perm() != 0700 {
		t.Fatalf("directory permissions: %v %v", dirInfo, err)
	}
	if !strings.HasSuffix(path, "agent-2500.sock") {
		t.Fatalf("socket label: %s", path)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serveAgentBridge(ctx, listener, signingAgent{keyring.(agent.ExtendedAgent)}, false) }()
	for i := 0; i < 2; i++ {
		conn, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		remote := agent.NewClient(conn)
		keys, err := remote.List()
		if err != nil || len(keys) != 1 {
			t.Fatalf("identities=%v error=%v", keys, err)
		}
		sig, err := remote.SignWithFlags(public, []byte("bridge protocol test"), agent.SignatureFlagRsaSha256)
		if err != nil {
			t.Fatal(err)
		}
		if sig.Format != ssh.KeyAlgoRSASHA256 {
			t.Fatalf("signature format: %s", sig.Format)
		}
		if err := public.Verify([]byte("bridge protocol test"), sig); err != nil {
			t.Fatal(err)
		}
		if err := remote.RemoveAll(); err == nil {
			t.Fatal("bridge allowed key removal")
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("bridge did not stop")
	}
	cleanup()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("socket remains: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatalf("private directory remains: %v", err)
	}
}

func TestAgentSocketDoesNotOverwriteExistingPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket test")
	}
	path := filepath.Join(t.TempDir(), "existing")
	if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, cleanup, err := listenAgentSocket(path, 2500); err == nil {
		cleanup()
		t.Fatal("existing file was replaced")
	}
	contents, err := os.ReadFile(path)
	if err != nil || string(contents) != "keep" {
		t.Fatalf("existing file changed: %q %v", contents, err)
	}
}
