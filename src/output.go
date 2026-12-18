package main

import (
	"fmt"
	"net"
	"os"
	"strings"

	"golang.org/x/term"
)

func colorStatus(message string) string {
	for _, marker := range []struct{ text, color string }{
		{"[+]", "32"},
		{"[*]", "36"},
		{"[-]", "31"},
		{"->", "34"},
	} {
		if strings.HasPrefix(message, marker.text) {
			return "\x1b[" + marker.color + "m" + marker.text + "\x1b[0m" + message[len(marker.text):]
		}
	}
	return message
}

func printStatus(out *os.File, format string, args ...any) {
	message := fmt.Sprintf(format, args...)
	if os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && term.IsTerminal(int(out.Fd())) {
		message = colorStatus(message)
	}
	fmt.Fprint(out, message)
}

func statusf(format string, args ...any) { printStatus(os.Stdout, format, args...) }
func statusln(message string)            { statusf("%s\n", message) }
func errorf(format string, args ...any)  { printStatus(os.Stderr, format, args...) }
func errorln(message string)             { errorf("%s\n", message) }

func displayHost(host string) string {
	if net.ParseIP(host) != nil {
		return host
	}
	return strings.ToUpper(strings.TrimSuffix(host, "."))
}

func displayIdentity(name string) string {
	if strings.HasPrefix(name, "SHA256:") {
		return name
	}
	if domain, username, ok := strings.Cut(name, `\`); ok {
		return strings.ToUpper(domain) + `\` + strings.ToLower(username)
	}
	return strings.ToLower(name)
}

func vulnerabilityResult(res result) string {
	if res.PipeAccessible {
		return fmt.Sprintf("[+] %s: vulnerable", displayHost(res.Host))
	}
	return fmt.Sprintf("[-] %s: not vulnerable", displayHost(res.Host))
}

func printProgress(stage string) {
	switch stage {
	case "authenticated":
		statusln("[+] Authentication succeeded")
		statusf("[*] Checking for %s named pipe\n", pipeName)
	case "pipe_opened":
		statusln("[+] Named pipe exists")
	case "accessible_users":
		statusln("[*] Checking for accessible users")
	default:
		if strings.HasPrefix(stage, "[*] ") || strings.HasPrefix(stage, "[+] ") {
			statusln(stage)
		}
	}
}
