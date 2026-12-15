# ssh-poc

A standalone Linux Go proof of concept for the OpenSSH-for-Windows 8.6 agent PID research involving [`GetNamedPipeClientProcessId`](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnamedpipeclientprocessid). It sends a selected PID in SMB2 requests, accesses the Windows SSH agent named pipe, and can use an accessible agent to authenticate to an SSH server. No private-key export is required.

## Credits

- [The Manticore Project](https://github.com/TheManticoreProject/Manticore): the SMB, NTLM, and native Kerberos implementation. This repository uses Manticore v1.1.6 with the small vendored transport and PID changes described below. Its [MIT license](vendor/github.com/TheManticoreProject/Manticore/LICENSE) is retained.
- [OpenAI Codex](https://openai.com/codex/): implementation, CLI refinement, tests, documentation, and live lab validation, guided by the repository author's research and requirements.
- The Go project: [`x/crypto/ssh`](https://pkg.go.dev/golang.org/x/crypto/ssh), [`x/net/proxy`](https://pkg.go.dev/golang.org/x/net/proxy), and [`x/term`](https://pkg.go.dev/golang.org/x/term).

## Usage

The standalone executable uses Manticore v1.1.6 for SMB and authentication. `analyze` authenticates to SMB, checks `openssh-ssh-agent`, and enumerates accessible agent identities over the selected PID range. Reported user names are derived from key comments. Each result includes a usable PID.

The default range is `4-10000`, inclusive, in steps of four. That makes 2,500 PID probes through one authenticated SMB session per host. Set `--scan-pids START-END` to change it.

After each terminal result with accessible identities, `analyze` prints shell-quoted `exploit` commands using the supplied credential, relevant options, and each discovered PID. Commands use backslash line continuations so they remain readable and can be pasted into a shell. The SSH destination defaults to the analyzed host. Cached-ticket commands include `KRB5CCNAME`. JSON output remains machine-readable and does not include these credential-bearing commands.

Successful impersonations are printed immediately with the user, PID, and retrieved agent public-key fingerprint, with a progress count every five seconds. The final `Vulnerable User(s)` list numbers each `user via PID n` and places its exploit command directly underneath. These names come from key comments; SSH authentication is confirmed by the `exploit` command. A timed-out scan retains users already found in both terminal and JSON output. The default per-host timeout is three minutes. For a broad search, use `--scan-pids 4-65535 --timeout 30m`; this covers 16,383 candidate PIDs.

The `exploit` command requires `--host` for the Windows SMB agent host, `--target-host` for the SSH destination, and `--pid` for one known process on the agent host. It opens that PID directly without scanning and retains one authenticated SMB session for agent requests and SSH authentication signatures. The SSH username comes from the selected agent's key comments unless `--ssh-user` overrides it. If the comments are missing or name multiple users, supply `--ssh-user` explicitly. By default, it opens an interactive SSH shell with a PTY, terminal resize handling, and no time limit after the session opens. Run it from a terminal, or use `--command whoami` for one-off execution. `--ssh-port` defaults to 22. `--host-key` pins the destination's SHA256 fingerprint. An omitted fingerprint is printed and accepted on first use.

```sh
./ssh-poc exploit 'LAB\testuser:example-password' --host labhost.example.test \
    --target-host sshserver.example.test --pid 4200 --command whoami
./ssh-poc exploit 'LAB\testuser:example-password' --host labhost.example.test \
    --target-host sshserver.example.test --pid 4200 --ssh-user 'LAB\victim'
```

The vendored Manticore SMB client exposes `ProcessID` and inserts it into the synchronous header before signing and encryption. It also accepts a UNC server hostname for proxy-resolved connections. The Kerberos client has a custom TCP dialer for proxied KDC exchanges. Build with the supplied vendor directory to retain these changes.

Build from this directory with Go 1.24 or newer. The checked-in vendor directory is required because it contains the Manticore changes. Regenerating it from upstream will discard those changes.

```sh
go test -mod=vendor ./...
go vet -mod=vendor ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=vendor -trimpath -o ssh-poc .
```

Provide the positional credential as `'DOMAIN\user:password'` before the flags. Quote the whole value so the shell preserves its backslash and special characters. NTLM is the default.

```sh
./ssh-poc analyze 'LAB\testuser:example-password' --host labhost.example.test
./ssh-poc analyze 'LAB\testuser:example-password' --hosts hosts.txt
./ssh-poc analyze 'EXAMPLE.TEST\testuser:example-password' --host labhost.example.test \
    --auth kerberos --kdc dc.example.test --json
```

Kerberos requires `--kdc` and a hostname for the SMB target. That hostname is used for its `cifs/` service principal. IP targets are rejected before network activity; NTLM continues to accept IP addresses. Supplying a password obtains fresh tickets from the specified KDC. To use an existing TGT, set `KRB5CCNAME` to a `FILE:` cache or bare file path and omit `:password` from the positional credential. The cached username must match, and the domain can be the full realm or its first label, such as `LUDUS` for `LUDUS.DOMAIN`. Both `analyze` and `exploit` show target resolution, TGT acquisition, TGS acquisition, and SMB authentication in order. Displayed hostnames and domains are uppercase, and usernames are lowercase.

`--ns SERVER` selects the DNS server for SMB, Kerberos, and SSH hostname resolution. With Kerberos, it defaults to the host named by `--kdc` on DNS port 53. Use an IP address for `--kdc` or `--ns` when the system resolver cannot resolve the domain controller. An explicit DNS port is accepted as `--ns SERVER:PORT`.

Use `--socks socks5://127.0.0.1:1080` to resolve destination names in the tool, or `--socks socks5h://127.0.0.1:1080` to send destination hostnames to the proxy. Both modes route SMB, SSH, Kerberos, and DNS through SOCKS5; Kerberos and DNS use TCP. `--ns` still chooses the DNS server for lookups performed by the tool, while `socks5h` leaves ordinary destination resolution to the proxy. The proxy's own hostname uses the system resolver. Proxy username/password authentication is accepted as `socks5h://user:password@proxy:1080`; URL-encode reserved characters in either value. A proxy failure does not fall back to a direct connection. Generated exploit commands retain `--socks`.

```sh
KRB5CCNAME=FILE:/path/to/user.ccache ./ssh-poc analyze 'EXAMPLE.TEST\testuser' \
    --host labhost.example.test --auth kerberos --kdc 10.2.10.10 \
    --socks socks5h://127.0.0.1:1080
```

```sh
export KRB5CCNAME=FILE:/path/to/user.ccache
./ssh-poc analyze 'EXAMPLE.TEST\testuser' --host labhost.example.test \
    --auth kerberos --kdc dc.example.test
```

A hosts file contains one hostname or IP address per line. Blank lines and text after `#` are ignored. Each target gets its own timeout and result. A failed check does not stop the batch.

Terminal output shows the target, authentication result, and pipe result. Status markers use green for success, cyan for progress, red for failure, and blue for the target heading. Redirected output and JSON stay plain. Set `NO_COLOR=1` to disable terminal colors. Use `--json` for one JSON object per target. Exit codes are `0` when all requested pipe opens succeed, `1` when any check fails, and `2` for a CLI error.

## Validation

The implementation was exercised against an existing OpenSSH-for-Windows lab. Live tests covered NTLM, password-based Kerberos, FILE credential caches, agent-backed SSH command execution, interactive terminal handling, and both SOCKS5 DNS modes. Proxy logs confirmed IP destinations for `socks5` and hostname destinations for `socks5h`; failed proxy authentication did not fall back to a direct connection. Agent comments identify candidate usernames; a successful SSH login is the confirmation that the selected identity can authenticate to that destination.
