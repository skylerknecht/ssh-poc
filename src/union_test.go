package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestCombinedAgentRoutesEveryKeyAndFallsBack(t *testing.T) {
	_, privateA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privateB, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	one := agent.NewKeyring().(agent.ExtendedAgent)
	two := agent.NewKeyring().(agent.ExtendedAgent)
	if err := one.Add(agent.AddedKey{PrivateKey: privateA, Comment: "alice@one"}); err != nil {
		t.Fatal(err)
	}
	if err := two.Add(agent.AddedKey{PrivateKey: privateA, Comment: "other-label"}); err != nil {
		t.Fatal(err)
	}
	if err := two.Add(agent.AddedKey{PrivateKey: privateB, Comment: "bob@two"}); err != nil {
		t.Fatal(err)
	}
	var observations []accessibleUser
	for pid, backend := range map[uint32]agent.ExtendedAgent{4: one, 8: two} {
		keys, e := backend.List()
		if e != nil {
			t.Fatal(e)
		}
		found, e := agentIdentities(keys, pid)
		if e != nil {
			t.Fatal(e)
		}
		observations = append(observations, found...)
	}
	var active atomic.Int32
	var visits []uint32
	u, err := newUnionAgent(observations, func(pid uint32, key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
		if active.Add(1) != 1 {
			active.Add(-1)
			return nil, errors.New("concurrent SMB operation")
		}
		defer active.Add(-1)
		visits = append(visits, pid)
		if pid == 4 {
			return nil, errors.New("PID exited")
		}
		if pid != 8 {
			return nil, fmt.Errorf("unexpected PID %d", pid)
		}
		return two.SignWithFlags(key, data, flags)
	})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := u.List()
	if err != nil || len(keys) != 2 {
		t.Fatalf("keys=%v err=%v", keys, err)
	}
	publicA, err := ssh.NewPublicKey(privateA.Public())
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("combined agent routing test")
	sig, err := u.Sign(publicA, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := publicA.Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(visits, []uint32{4, 8}) {
		t.Fatalf("fallback=%v", visits)
	}
	publicB, err := ssh.NewPublicKey(&privateB.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	signers, err := u.Signers()
	if err != nil {
		t.Fatal(err)
	}
	for _, signer := range signers {
		if string(signer.PublicKey().Marshal()) == string(publicB.Marshal()) {
			sig, e := signer.(ssh.AlgorithmSigner).SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA512)
			if e != nil || sig.Format != ssh.KeyAlgoRSASHA512 {
				t.Fatalf("RSA flags: %v %v", sig, e)
			}
			if e := publicB.Verify(data, sig); e != nil {
				t.Fatal(e)
			}
		}
	}
	var wg sync.WaitGroup
	failures := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, e := u.Sign(publicA, data); failures <- e }()
	}
	wg.Wait()
	close(failures)
	for e := range failures {
		if e != nil {
			t.Fatal(e)
		}
	}
	server, client := net.Pipe()
	defer client.Close()
	go func() { defer server.Close(); _ = agent.ServeAgent(u, server) }()
	remote := agent.NewClient(client)
	listed, err := remote.List()
	if err != nil || len(listed) != 2 {
		t.Fatalf("wire identities=%v error=%v", listed, err)
	}
	for _, key := range listed {
		public, e := ssh.ParsePublicKey(key.Blob)
		if e != nil {
			t.Fatal(e)
		}
		sig, e := remote.Sign(public, data)
		if e != nil {
			t.Fatal(e)
		}
		if e := public.Verify(data, sig); e != nil {
			t.Fatal(e)
		}
	}
	if err := remote.RemoveAll(); err == nil {
		t.Fatal("combined agent allowed key removal")
	}
}
