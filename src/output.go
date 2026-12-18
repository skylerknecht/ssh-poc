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

func analysisOutcome(res result) string {
	if res.PipeAccessible {
		return "vulnerable"
	}
	// Manticore reports SMB CREATE statuses as plain errors. Only a definite
	// missing/denied response for this pipe is a negative result.
	detail := strings.ToLower(res.Error)
	if res.Stage == "pipe_open" && strings.HasPrefix(detail, fmt.Sprintf("create %q failed: ", pipeName)) {
		for _, code := range []string{
			"(0xc000000f)", // STATUS_NO_SUCH_FILE
			"(0xc0000034)", // STATUS_OBJECT_NAME_NOT_FOUND
			"(0xc000003a)", // STATUS_OBJECT_PATH_NOT_FOUND
			"(0xc0000022)", // STATUS_ACCESS_DENIED
		} {
			if strings.HasSuffix(detail, code) {
				return "not_vulnerable"
			}
		}
	}
	return "error"
}

func stageOperation(stage string) string {
	operation := map[string]string{
		"worker_start":     "starting the process that checks the target",
		"target":           "validating the target for the selected authentication method",
		"credentials":      "preparing the supplied credentials",
		"resolve":          "resolving the target hostname",
		"kerberos_tgt":     "obtaining or loading the Kerberos ticket-granting ticket",
		"kerberos_tgs":     "obtaining the Kerberos service ticket for SMB",
		"smb_connect":      "connecting to the SMB service on TCP port 445",
		"smb_negotiate":    "negotiating the SMB protocol",
		"authenticate":     "authenticating to SMB",
		"ipc_tree_connect": "connecting to the IPC$ share",
		"pipe_open":        "opening the OpenSSH agent named pipe",
		"pipe_close":       "closing the OpenSSH agent named pipe",
		"accessible_users": "scanning process IDs for accessible SSH agent users",
		"session_close":    "closing the authenticated SMB session",
	}[stage]
	if operation == "" {
		return "waiting for the target check to finish"
	}
	return operation
}

func analysisFailure(res result) string {
	detail := strings.Join(strings.Fields(res.Error), " ")
	if res.Stage == "timeout" && res.TimeoutStage != "" && detail != "" {
		return detail
	}
	message := map[string]string{
		"target":           "The supplied target could not be used for this authentication method.",
		"credentials":      "The supplied credentials could not be prepared.",
		"resolve":          "The target hostname could not be resolved.",
		"kerberos_tgt":     "The Kerberos ticket-granting ticket could not be obtained or loaded.",
		"kerberos_tgs":     "The Kerberos service ticket for SMB could not be obtained.",
		"smb_connect":      "The SMB connection could not be established.",
		"smb_negotiate":    "SMB protocol negotiation failed.",
		"authenticate":     "SMB authentication failed.",
		"ipc_tree_connect": "The authenticated SMB session could not connect to the IPC$ share.",
		"pipe_open":        "The OpenSSH agent named pipe could not be opened.",
		"pipe_close":       "The OpenSSH agent named pipe could not be closed.",
		"session_close":    "The authenticated SMB session could not be closed.",
		"accessible_users": "The search for accessible agent users could not be completed.",
		"timeout":          "The vulnerability check exceeded its configured timeout.",
		"worker":           "The process performing the vulnerability check could not complete.",
	}[res.Stage]
	if message == "" {
		message = "The vulnerability check could not be completed."
	}
	if detail == "" {
		return message + " No additional error details were returned."
	}
	return message + " The reported error was: " + strings.TrimRight(detail, ".") + "."
}

func failureResult(res result) string {
	return fmt.Sprintf("[-] %s: %s", displayHost(res.Host), analysisFailure(res))
}

func vulnerabilityResult(res result) string {
	switch analysisOutcome(res) {
	case "vulnerable":
		return "[+] Vulnerable"
	case "not_vulnerable":
		return "[-] Not Vulnerable"
	default:
		return failureResult(res)
	}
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
