package main

import (
	"crypto/ed25519"
	"net"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestAutoAcceptsDifferentHostKeys(t *testing.T) {
	remote := &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 2222}
	for _, seedByte := range []byte{1, 2, 1} {
		seed := make([]byte, ed25519.SeedSize)
		seed[0] = seedByte
		key, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed).Public())
		if err != nil {
			t.Fatal(err)
		}
		if err := acceptSSHHost("host.example.test:2222", remote, key); err != nil {
			t.Fatalf("host key was rejected: %v", err)
		}
	}
}
