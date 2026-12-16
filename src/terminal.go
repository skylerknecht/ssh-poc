package main

import (
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

func interactiveShell(session *ssh.Session, onStarted func()) error {
	fd := int(os.Stdin.Fd())
	width, height, err := term.GetSize(fd)
	if err != nil || width <= 0 || height <= 0 {
		width, height = 80, 24
	}
	terminal := os.Getenv("TERM")
	if terminal == "" || terminal == "dumb" {
		terminal = "xterm-256color"
	}
	if err := session.RequestPty(terminal, height, width, ssh.TerminalModes{
		ssh.ECHO: 1, ssh.ICANON: 1, ssh.ISIG: 1,
		ssh.TTY_OP_ISPEED: 14400, ssh.TTY_OP_OSPEED: 14400,
	}); err != nil {
		return fmt.Errorf("SSH PTY: %w", err)
	}
	statusln("[*] Opening interactive SSH shell")
	session.Stdin, session.Stdout, session.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := session.Shell(); err != nil {
		return fmt.Errorf("SSH shell: %w", err)
	}
	onStarted()
	state, err := term.MakeRaw(fd)
	if err != nil {
		return fmt.Errorf("local terminal: %w", err)
	}
	defer term.Restore(fd, state)

	// Raw mode forwards typed control keys to the remote shell. External
	// termination signals close the session so deferred restoration still runs.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	done := make(chan struct{})
	var resize sync.WaitGroup
	resize.Add(1)
	go func() {
		defer resize.Done()
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-signals:
				_ = session.Close()
				return
			case <-ticker.C:
				w, h, err := term.GetSize(fd)
				if err == nil && w > 0 && h > 0 && (w != width || h != height) {
					if session.WindowChange(h, w) != nil {
						return
					}
					width, height = w, h
				}
			}
		}
	}()
	err = session.Wait()
	close(done)
	resize.Wait()
	return err
}
