# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-21

### Added
- `--auto USER@HOST` opens an interactive session with the SSH client embedded
  in the binary, driven through the agent bridge. No local `ssh` executable is
  required. It accepts any host key automatically, does not read or update
  `~/.ssh/known_hosts`, honors `--socks`/`--ns`, and supports `USER@HOST:PORT`.
  The bridge and its socket close when the session exits.
- `--pids` selects PIDs by individual ID, inclusive range, or a mixture
  (for example `9050,10250,1000-1100`). IDs must be `1`–`4294967295`;
  duplicates are removed and at most `1000000` distinct IDs may be selected.
- Exploit mode combines several PIDs into one union agent on a single socket,
  exposing every discovered key. Signing requests route to a PID that exposed
  the requested key, with fallback to another supplied PID that also exposed it.
- Findings report now lists each distinct public key once with all accessible
  PIDs, its fingerprint, and its comments, plus a ready-to-run exploit command
  that covers all discovered keys. A completed scan with no findings prints
  guidance to try a different `--pids` range.
- Cross-compilation instructions and the four published release binaries
  (`amd64`, `386`, `arm64`, `armv7`) are documented in the README.

### Changed
- Renamed `--find-users` to `--find-ssh-keys`.
- The analyze review line is now prefixed with `#` instead of `->`.

### Removed
- `--scan-pids` (replaced by `--pids`) and the single-PID `--pid` flag.

## [0.2.0] - 2026-12-18

### Added
- `--find-ssh-keys` (originally `--find-users`): analyze defaults to a single
  PID-4 pipe open as a quick remote-access check, and only scans the PID range
  when this flag is supplied.
- `--debug`: analyze defaults to a concise `Vulnerable` / `Not Vulnerable` line
  per host; `--debug` restores the full step-by-step output. `--json` gained an
  `outcome`, failure stage, and `timeout_stage`.
- `--socket PATH` chooses the exploit-mode Unix socket; an existing file or
  socket is never overwritten.

### Changed
- Reworked `exploit` from an interactive SSH shell into an SSH agent socket
  bridge: the victim's agent is exposed through a local Unix socket
  (`SSH_AUTH_SOCK`) that standard SSH clients can use for identity and signing.
- Source moved into `src/`; CI build and release paths updated accordingly.

### Removed
- `exploit` flags `--target-host`, `--ssh-user`, `--ssh-port`, `--host-key`,
  and `--command` (superseded by the socket bridge).

## [0.1.0] - 2026-12-15

### Added
- Initial proof of concept for OpenSSH-for-Windows agent named-pipe PID
  spoofing. `analyze` authenticated over SMB and scanned PIDs for accessible
  agent identities; `exploit` opened a known PID and used the accessible agent
  to authenticate to an SSH destination.

[0.3.0]: https://github.com/skylerknecht/ssh-poc/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/skylerknecht/ssh-poc/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/skylerknecht/ssh-poc/releases/tag/v0.1.0
