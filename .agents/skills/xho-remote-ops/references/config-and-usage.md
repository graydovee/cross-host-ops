# xho Configuration & Usage Reference

## Table of Contents

- [Config File Locations](#config-file-locations)
- [Main Config (config.toml)](#main-config)
- [Server List (server.toml)](#server-list)
- [Transparent SSH Proxy](#transparent-ssh-proxy)
- [File Copy](#file-copy)
- [Jump Host Types](#jump-host-types)
- [Target Resolution Rules](#target-resolution)
- [Connection Pool](#connection-pool)
- [Command Review](#command-review)
- [Troubleshooting](#troubleshooting)

## Config File Locations

| File | Path | Purpose |
|------|------|---------|
| Main config | `~/.xho/config.toml` | Daemon, SSH, gateways, review |
| Server list | `~/.xho/server.toml` | Target server definitions |
| Known hosts | `~/.xho/known_hosts` | xhod host key verification |
| Host key | `~/.xho/host_key` | Server-side identity (auto-generated) |
| Control-plane authorized keys | `~/.xho/authorized_keys` | Machine pubkeys for daemon↔daemon auth (port 12222) |
| Proxy authorized keys | `~/.xho/proxy_authorized_keys` | Human pubkeys for the transparent SSH proxy (port 2222) |
| Local control endpoint | `~/.xho/xhod.sock` (Unix) / `~/.xho/xhod.tcp` (Windows) | CLI ↔ daemon gRPC socket or authenticated loopback TCP lock file |

## Main Config

```toml
[server]
log_path = "~/.xho/xhod.log"
log_level = "info"  # trace|debug|info|warn|error

[server.local]
enable = true
socket_path = "~/.xho/xhod.sock"

# Control plane: daemon↔daemon xho-rpc/xho-reverse subsystems + OpenSession
# multi-hop. v0.4.0 moved 2222 → 12222 to free 2222 for the proxy below.
[server.remote]
enable = true
listen_addr = "0.0.0.0:12222"
user = "xho"
host_key_path = "~/.xho/host_key"
authorized_keys_path = "~/.xho/authorized_keys"
# Optional long-lived token accepted by SSH password auth as a fallback
# when no dynamic token from `xho token gen` matches. Accepts plaintext or
# any secret reference (vault:NAME, env:VAR, file:PATH). Leave unset to
# only accept short-lived tokens issued via `xho token gen`.
bootstrap_token = "vault:bootstrap_token"

# Transparent SSH proxy: human-facing ssh/scp/sftp/rsync (v0.4.0). The SSH
# username is the target node; auth via a separate proxy_authorized_keys so a
# human key can't be reused for control-plane access. Enabled by default on
# loopback ("127.0.0.1:2222"); set "0.0.0.0:2222" on remote jump hosts.
[server.proxy]
enable = true
listen_addr = "127.0.0.1:2222"
host_key_path = "~/.xho/host_key"
authorized_keys_path = "~/.xho/proxy_authorized_keys"
# sftp_server_path = "/usr/lib/openssh/sftp-server"  # auto-detected when unset

[ssh]
ssh_config_path = "~/.ssh/config"
server_config_path = "~/.xho/server.toml"
host_key_policy = "ask"        # "ask" | "accept-new" | "strict"
known_hosts_path = "~/.xho/known_hosts"
fallback = ["local", "prod-xhod"]
tty = false
stdin = false
auto_tty_detect = true
connect_timeout = "10s"
keepalive_interval = "30s"
max_idle_time = "10m"
max_connections_per_ip = 10

[[gateways]]
kind = "xhod"
name = "prod-xhod"
address = "xho@bastion.example.com:12222"
identity_file = "~/.ssh/id_ed25519"
known_hosts_path = "~/.xho/known_hosts"

[[gateways]]
kind = "jumpserver"
name = "corp-jump"
host = "jumpserver.example.com"
port = 20221
user = "user@example.com"
identity_file = "~/.ssh/id_rsa"
totp_secret_base32 = "YOUR_SECRET"
totp_digits = 6
totp_period = 30
```

## Server List

```toml
[defaults]
identity_file = "~/.ssh/id_ed25519"
shell = "bash"

[servers.web1]
host = "10.0.1.10"
port = 22
user = "deploy"

[servers.db1]
host = "10.0.1.20"
user = "dba"
password = "secret"
shell = "zsh"

# Windows OpenSSH target (also auto-detected from OpenSSH_for_Windows banner)
[servers.win1]
host = "10.0.1.30"
user = "admin"
os = "windows"        # "posix" | "windows" (inferred when shell is powershell/pwsh/cmd)
shell = "powershell"  # "powershell" | "pwsh" | "cmd"
```

Auth priority: `password > identity_file > defaults.identity_file`

## Transparent SSH Proxy

xhod's second SSH server (default port **2222**) lets humans connect with plain
`ssh`/`scp`/`sftp`/`rsync` — no `xho` client and no per-target client config.
The SSH **username is the target** (a `server.toml` alias, an IP, or `_self` for
the xhod host itself); auth is by public key against a **separate**
`proxy_authorized_keys`. xhod brokers each target's real credentials (key or
vault-resolved password), so a human needs just one key to reach every target.

```bash
ssh web1@bastion.example.com -p 2222                 # interactive shell
ssh web1@bastion.example.com -p 2222 -- uname -a     # one-off exec
scp -P 2222 file.txt web1@bastion.example.com:/tmp/  # upload (scp uses -P)
scp -P 2222 web1@bastion.example.com:/etc/hosts .    # download
sftp -P 2222 web1@bastion.example.com
ssh _self@bastion.example.com -p 2222                # the xhod host itself
```

Config: `[server.proxy]` (see [Main Config](#main-config)), enabled by default.
It is deliberately separate from the control-plane `[server.remote]` (port
12222) so a human key can't grant daemon-to-daemon access. Multi-hop —
`ssh node@xhod` reaching a machine *behind another xhod* — works via the
`OpenSession` tunnel.

> **scp gotcha:** `user@host:path` makes the first colon ambiguous for a
> multi-hop username containing a colon (`gateway:server`). Pass it separately:
> `ssh -p 2222 -o User=gateway:server bastion.example.com`.

## File Copy

`xho cp` follows scp semantics: directories need `-r`, and a directory
destination places files inside it under their source name. Windows remote paths
(`win1:C:\Users\me\file.txt`, `win1:C:/Users/me/`, and relative paths) are
supported natively.

| Flag | Short | Meaning |
|------|-------|---------|
| `--recursive` | `-r` | Directory recursion |
| `--resume` | `-c` | Resume an interrupted single-file transfer |
| `--quiet` | `-q` | No progress bar / non-error messages |
| `--timeout <dur>` | | Abort after duration |

### Resume (`--resume`)

Opt-in per invocation; without the flag a failed copy cleans up its partial
file. With it, an interrupted attempt keeps the data and re-running the same
command continues from the recorded offset:

- Downloads keep `<dest>.part` plus a `.meta` sidecar; uploads keep the remote
  temp file. Successful completion publishes atomically and removes them.
- The source must be unchanged (size + mtime) and the remote partial must hash
  identically (full sha256 of its length), otherwise the transfer restarts from
  scratch — append-grown sources resume correctly, rewrites sharing old headers
  restart instead of corrupting.
- Single files in both directions; recursive copies are not resumable (re-run
  restarts them).

### Jumpserver transport

Targets behind a `jumpserver` gateway have no sftp subsystem, so file copy runs
over the interactive PTY shell with payloads encoded as line-wrapped base64 —
structured raw binary can wedge some bastions' content inspection mid-channel.
The target only needs coreutils/busybox `base64`/`head`/`tail`. Stall-class
failures invalidate the bastion connection and retry once on a fresh session;
an upload whose remote receiver dies fails fast and keeps its partial for
`--resume`.

## Jump Host Types

### xhod (remote daemon)

Routes through a remote xhod instance over its custom SSH protocol.

```toml
[[gateways]]
kind = "xhod"
name = "prod"
address = "xho@bastion.example.com:12222"
identity_file = "~/.ssh/id_ed25519"
known_hosts_path = "~/.xho/known_hosts"
```

### jumpserver (interactive with MFA)

Routes through an interactive jumpserver requiring menu navigation and TOTP.

```toml
[[gateways]]
kind = "jumpserver"
name = "corp"
host = "jump.example.com"
port = 20221
user = "user@example.com"
identity_file = "~/.ssh/id_rsa"
totp_secret_base32 = "BASE32SECRET"
totp_digits = 6
totp_period = 30
```

### direct (named SSH entry)

Explicit SSH routing without fallback logic.

```toml
[[gateways]]
kind = "direct"
name = "lab"
host = "10.0.1.50"
port = 22
user = "admin"
```

## Target Resolution

1. If format is `jump:server` → route through named gateway
2. If alias exists in server.toml → use that server's config
3. If IP derivable from hostname → try fallback sources in order
4. IP derivation: `foo-192-0-2-163` → `192.0.2.163`

Fallback order defined by `ssh.fallback`:
- `"local"` = try `~/.ssh/config` direct connection
- `"<name>"` = try via named gateway

## Connection Pool

| Parameter | Default | Description |
|-----------|---------|-------------|
| `max_connections_per_ip` | 10 | Max SSH connections per target |
| `max_idle_time` | 10m | Idle connection reap time |
| `connect_timeout` | 10s | Connection establishment timeout |
| `keepalive_interval` | 30s | SSH keepalive ping interval |

Behavior: reuse idle → create new → wait at limit → auto-reconnect on transport error.

## Command Review

Optional LLM-based safety review before execution, configured **per operation
kind** (`[review.exec]`, `[review.copy]`) under shared LLM connection settings.
All reviews are disabled by default.

```toml
[review]
endpoint = "https://api.openai.com/v1/chat/completions"
model = "gpt-4.1-mini"
timeout = "10s"
failure_action = "deny"

[review.exec]
enable = true

[review.exec.fast_allowlist]
enable = true
commands = ["ls", "ls *", "cat *", "grep *"]

[review.copy]
enable = true
blocklist = [".ssh", ".aws", ".gnupg", "/etc/shadow"]
allowlist = ["/var/log/*", "/tmp/*"]

[review.exec.policy]        # same shape for [review.copy.policy]
safe = "allow"
risky = "confirm"
dangerous = "deny"
```

API key: `[review].api_key` accepts a secret reference (`vault:` / `env:` /
`file:`); when omitted, xho tries `XHO_REVIEW_API_KEY` then `OPENAI_API_KEY`.

Related: every machine operation also lands in the JSON-Lines audit log
(`~/.xho/audit.jsonl`; see the `[audit]` section of `config.example.toml`)
with caller identity — peer address, SSH user, key fingerprint.

## Troubleshooting

### Daemon won't start

```bash
ps aux | grep xhod          # Check existing process
ls -la ~/.xho/xhod.sock    # Check socket file
tail -50 ~/.xho/xhod.log   # Check logs
```

### Connection failures

```bash
xho status                           # Pool and gateway status
xho exec --no-tty <target> -- echo ok  # Minimal connectivity test
```

### Common errors

| Error | Cause | Fix |
|-------|-------|-----|
| "text file busy" | Daemon running during binary update | `xho daemon stop` first |
| "target not found" | Server not in any source | Add to server.toml or check fallback |
| "auth failure" | Wrong key or missing authorized_keys entry | Run `xho host login --token <T>` or add key manually |
| "host key" refusal (exit 126) | Key unknown under the policy, or it changed | `xho host trust <target>` (`--replace` after a verified change); adjust `[ssh] host_key_policy` if desired |
| "transport error" | SSH connection dropped | Auto-retries; check network |
| "token rejected" | Token expired, already consumed, or unknown | Run `xho token gen` for a fresh token |
| Upload fails fast with "receiver exited early" / "stalled" (jumpserver path) | Remote side couldn't create/write its temp file, e.g. unwritable destination | Fix permissions; re-run with `--resume` to continue from the partial |

### Terminal not restored after interactive session

Run `reset` to manually restore terminal state.

## Token-based bootstrap

Token-based key bootstrap — generating a token, `xho host add --token`, the
`xho token` subcommands, and the fixed `[server.remote].bootstrap_token`
fallback — is a one-time setup task covered in
[setup-and-deploy.md](setup-and-deploy.md). The `bootstrap_token` config field
itself is shown under [Main Config](#main-config).
