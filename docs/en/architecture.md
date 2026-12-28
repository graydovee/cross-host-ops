# Cross Host Ops Architecture

## Overview

Cross Host Ops (xho) is a Rust-based remote command execution and file copy tool with a **CLI + Daemon separation** architecture:

- **`xho`** (`src/bin/xho.rs`) — The client, responsible for user interaction, argument parsing, terminal raw mode, and streaming output display.
- **`xhod`** (`src/bin/xhod.rs`) — The daemon, responsible for target resolution, command review, connection pool management, command execution, and file transfer.

The CLI does not connect to target machines directly. Instead, it submits requests to the local daemon via gRPC, and the daemon handles all scheduling. The daemon has **three listeners** sharing the same RPC handling logic:

- **Local entry**: Unix Socket (`~/.xho/xhod.sock`) on Unix, or authenticated loopback TCP (`~/.xho/xhod.tcp` + `x-xho-local-token`) on Windows, used by the local `xho` client.
- **Control plane**: SSH Server (default TCP:**12222**), used by another machine's `xhod` as a stepping stone, by reverse-proxy node registration, and by multi-hop tunnels.
- **Transparent proxy**: SSH Server (default `127.0.0.1:2222`), used directly by humans with plain `ssh`/`scp`/`sftp` (see the Transparent SSH Proxy section below).

The daemon uses the **Gateway** abstraction to unify three ways of reaching targets: direct SSH, remote xhod (SSH subsystem + gRPC), and jumpserver (interactive menu bastion).

## System Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              用户终端                                         │
│  xho exec host1 -- ls                                                       │
│  xho cp local.txt host1:/tmp/                                               │
│  xho ls                                                                    │
└──────────────────────────────────┬──────────────────────────────────────────┘
                                   │ gRPC over Unix Socket
                                   ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                         xhod (本地 Daemon)                                  │
│                                                                             │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌────────────────────────────┐ │
│  │ Resolver │  │ Reviewer │  │ Gateways │  │ Remote SSH Server          │ │
│  │ 目标解析  │  │ 命令审查  │  │ 网关管理  │  │ (接受远程 xhod 连接)       │ │
│  └─────┬────┘  └────┬─────┘  └─────┬────┘  └────────────────────────────┘ │
│        │             │              │                                       │
│        │             │     ┌────────┼────────────┐                          │
│        │             │     ▼        ▼            ▼                          │
│        │             │  Local    Xhod      Jumpserver                      │
│        │             │  Gateway  Gateway    Gateway                         │
│        │             │     │        │            │                          │
└────────┼─────────────┼─────┼────────┼────────────┼──────────────────────────┘
         │             │     │        │            │
         │             │     │SSH     │SSH sub     │SSH+PTY
         │             │     │        │system      │
         │             │     ▼        ▼            ▼
         │             │  End      远程         End
         │             │  Target   xhod        Target
         │             │           Daemon       (via menu)
         │             │              │
         │             │              │SSH
         │             │              ▼
         │             │           End Target
         │             │
         ▼             ▼
    Vec<Route>     allow/warn/confirm/deny
```

## Core Components

### 1. CLI (`src/cli/`)

The entry point for user interaction with xho.

- `mod.rs` — Main dispatch (`exec` / `cp` / `status` / `ls` / `host` / `daemon` subcommands), TTY/stdin intent resolution, timeout validation, `--` separator handling.
- `args.rs` — Clap argument definitions (`ArunCli` / `ArunCommand` / `DaemonCommand` / `HostCommand`).
- `exec.rs` / `copy.rs` / `host.rs` — Implementation of each operation: establishing RPC clients, streaming send/receive, interactive mode (raw mode, SIGWINCH forwarding), copy progress, host trust (trust-on-first-use).
- `client.rs` / `output.rs` / `progress.rs` / `prompt.rs` — RPC client wrapper, output formatting, progress bar, interactive prompts.

**Communication**: Connects to the local daemon via `~/.xho/xhod.sock` Unix Socket, using the gRPC bidirectional stream protocol defined in the proto. The CLI handles interactions for authentication prompts (`AuthPrompt`) and command confirmation (`ConfirmRequired`).

### 2. Daemon (`src/daemon/mod.rs`)

The core execution engine, listening for both local and remote connections, sharing the same `XhoRpcService` — only the transport layer differs.

**`DaemonState`** holds:
- `config: Arc<RwLock<AppConfig>>` — Hot-reloadable configuration
- `gateways: Vec<(String, Arc<dyn Gateway>)>` — Gateway list in declaration order (the first is always `"local"`)
- `oversight` — Unified review + audit facade
- `shutdown_tx` — Shutdown signal

**Startup flow**:
1. Load configuration → `gateway::build_gateways()` constructs all Gateways (no connections established during construction)
2. (Optional) Bind local Unix Socket listener
3. (Optional) Start remote SSH Server listener
4. Start idle connection reaper task (periodically calls each gateway's `prune_idle`)
5. Register SIGHUP handler (configuration hot-reload + log rotation)
6. Serve gRPC via `XhoRpcService`

**`XhoRpcService`** implements all RPCs defined in the proto (Execute / Copy / Status / ListServers / Shutdown / UpdateConfig / ListGateways / TokenGen / TokenList / TokenInvalidate / BootstrapAuthorize, plus the `OpenSession` streaming RPC).

### 3. Resolver (`src/daemon/resolver.rs`)

Parses the user-supplied target string into an ordered list of route candidates `Vec<Route>`.

**`Route`**:
```rust
pub struct Route {
    pub gateway_name: String,  // "local", "remote-xhod", "corp-jump" ...
    pub end_target: String,    // Final target alias or IP
}
```

**Resolution priority**:
1. **Explicit qualifier** `<gateway_name>:<server_alias>` — split at the first colon, route directly to the specified gateway. Example: `remote-xhod:sub-gw:server1` → gateway=`remote-xhod`, end_target=`sub-gw:server1`. Rejects port-like inputs (`host:22`) and IPv6 addresses.
2. **Merged view lookup** — Search for a bare alias across the aggregated `list_servers` results from all Gateways, requiring a unique match.
3. **Fallback list** — Generate candidates according to the `ssh.fallback` configuration order.

**`derive_target_ip`**: Derives an IP address from a hostname suffix, e.g., `foo-192-0-2-163` → `192.0.2.163` (takes the last 4 numeric segments joined by `.`).

### 4. Oversight (`src/oversight/`) — v0.5.5

A unified layer combining two concerns behind one facade, routing every
machine operation — exec, copy, OpenSession tunnel, transparent proxy — through it:

1. **Audit logging** (`oversight/audit.rs`) — always-on JSON-Lines trail with caller identity (peer address, SSH user, key fingerprint). See its config in `[audit]`.
2. **AI command review** (`oversight/review.rs`) — optional, configured per operation kind, intercepting before execution.

**Two-layer filtering**:
1. **Local fast allowlist / copy blocklists** — glob pattern matching (e.g., `ls *`, `cat *`; copy paths against blocklist/allowlist patterns); complex scripts (bash/python etc.) go directly to the LLM.
2. **LLM semantic review** — Sent to an OpenAI-compatible API, classifying the risk level.

**Risk levels and actions** (defined in `src/config/review.rs`, shared connection settings under `[review]`, per-operation sub-tables `[review.exec]` / `[review.copy]`):

| `RiskLevel` | Description | Default `ReviewAction` |
|-------------|-------------|------------------------|
| `Safe` | Safe | `Allow` |
| `Risky` | Risky | `Confirm` |
| `Dangerous` | Dangerous | `Deny` |

There are four `ReviewAction` variants: `Allow` / `Warn` / `Confirm` / `Deny`. Each operation's `[review.*.policy]` maps each risk level to its corresponding action.

The reviewer only reviews the raw command (`build_remote_command(argv)`), not the shell-wrapped command.

## Gateway Layer (`src/daemon/gateway/`)

Unified abstraction over all ways of reaching targets. Each Gateway manages its own connections, authentication, and reconnection internally.

### Gateway trait (`mod.rs`)

The sole interface for callers (daemon). All dispatch lives inside each implementation — callers are fully generic. A `Gateway` knows how to open sessions and build kind-aware commands; it advertises which high-level operations it supports via `Capabilities`.

```rust
bitflags! {
    pub struct Capabilities: u32 {
        const EXEC   = 1 << 0;  // open_exec_session
        const COPY   = 1 << 1;  // open_session + sftp subsystem
        const PROXY  = 1 << 2;  // open_session (transparent proxy)
        const LIST   = 1 << 3;  // list_servers
    }
}

#[async_trait]
pub trait Gateway: Send + Sync {
    fn name(&self) -> &str;
    fn kind(&self) -> GatewayKind;
    fn capabilities(&self) -> Capabilities;

    /// Open a session for the CLI exec path + the kind-aware command string.
    async fn open_exec_session(&self, target: &str, argv: &[String],
        shell: &str, no_shell: bool) -> Result<(Box<dyn TargetSession>, String), GatewayError>;

    /// Open a bare session (proxy / multi-hop / copy).
    async fn open_session(&self, target: &str) -> Result<Box<dyn TargetSession>, GatewayError>;

    async fn list_servers(&self) -> Result<Vec<ServerListRow>, GatewayError> { /* Unsupported default */ }
    async fn pool_status(&self) -> Vec<ConnectionStatusSnapshot> { Vec::new() }
    async fn prune_idle(&self) {}
}
```

Key notes:
- `open_exec_session` builds the command inside the gateway (each backend resolves its shell differently: Direct resolves from server.toml, Xhod/ReverseProxy sends raw argv, Jumpserver resolves from server.toml defaults).
- `open_session` is used by the transparent proxy, the `OpenSession` tunnel, and `xho cp` (which then drives the sftp subsystem).
- Callers gate on `Gateway::capabilities()` — e.g. `capabilities.contains(Capabilities::COPY)` before invoking copy. Partial backends (e.g. Jumpserver without `LIST`) report clear `Unsupported` errors from their trait defaults.

**`GatewayKind`** enum: `Direct` / `Jumpserver` / `Xhod` / `ReverseProxy` / `Localhost`.

**`GatewayError`** carries an `ErrorKind` classification that drives error handling:
- `Resolution` — Target not found
- `Transport` — Network failure (Gateway retries once internally)
- `Execution` — Command execution failure
- `Unsupported` — Operation not supported

### `build_gateways` (`mod.rs`)

Factory function that constructs the Gateway list according to the following rules:
1. **Always first** `"local"` → `DirectGateway` (reads `server.toml`, direct SSH with pooled handles).
2. Each `[[gateways]]` entry creates one Gateway in declaration order:
   - `kind = "xhod"` → `XhodGateway`
   - `kind = "jumpserver"` → `JumpserverGateway`
   - `kind = "direct"` → **`DirectGateway`** (uses the entry's own name, shares `server.toml` resolution logic)
3. `_self` (localhost) is registered as `LocalhostGateway` when `server.proxy.enable` or `reverse_proxy.allow_host_access` is set.
4. **Reverse-proxy nodes are not configured statically**: when a NAT-ed xhod dials out via the `xho-reverse:<node_name>` subsystem, the hub's `ReverseProxyRegistry` (`src/daemon/reverse_proxy.rs`) wraps the pre-established gRPC client in a `ReverseProxyGateway` and registers it under `<node_name>`, so targets on that node resolve as `<gateway>:<node>:<target>`.

### Five Gateway implementations

| Gateway | Capabilities | Connection method | Pool strategy |
|---------|-------------|------------------|---------------|
| **DirectGateway** (`direct.rs`) | EXEC\|COPY\|PROXY\|LIST | Direct SSH | `ManagedPool<key, PooledHandle>` — pools authenticated `client::Handle` by host/port/user/auth; one SSH handshake, many session channels |
| **LocalhostGateway** (`localhost.rs`) | EXEC\|COPY\|PROXY\|LIST | Local PTY + sftp-server | No pooling (fresh local proc per session) |
| **XhodGateway** (`xhod.rs`) | EXEC\|COPY\|PROXY\|LIST | SSH subsystem → gRPC | `ManagedSingleton<XhoRpcClient>` — single shared client. `open_session` builds `TunneledSession` |
| **ReverseProxyGateway** (`src/daemon/reverse_proxy.rs`) | EXEC\|COPY\|PROXY\|LIST | Node-initiated SSH connection carrying the `xho-reverse` subsystem | gRPC client over the pre-established channel, registered dynamically at runtime. `open_session` builds `TunneledSession` |
| **JumpserverGateway** (`jumpserver.rs`) | EXEC\|COPY\|PROXY | SSH + PTY shell + menu | `ManagedSingleton<JumpserverTransport>` — navigates to the asset per-session; `open_session` returns `JumpserverSession` |

### Authentication (`auth.rs`)

Authentication is handled during internal connection establishment within each Gateway, transparent to the exec/copy caller.

## Session Layer (`src/daemon/session/`)

The **unified `TargetSession` abstraction** is the single low-level contract every operation drives through — CLI `xho exec`/`cp`, the transparent SSH proxy, and the multi-hop `OpenSession` tunnel. Each session splits into independent **writer / event-stream halves**, and every streaming consumer runs one task per direction so flow-control backpressure can no longer deadlock a session.

```rust
#[async_trait]
pub trait TargetSession: Send {
    async fn request_pty(&mut self, term: &str, cols: u32, rows: u32, modes: &[(Pty, u32)]) -> Result<()>;
    async fn set_env(&mut self, key: &str, value: &str) -> Result<()>;
    async fn exec(&mut self, command: &str) -> Result<()>;
    async fn shell(&mut self) -> Result<()>;
    async fn subsystem(&mut self, name: &str) -> Result<()>;      // "sftp"
    async fn window_change(&mut self, cols: u32, rows: u32) -> Result<()>;
    async fn signal(&mut self, signal: &str) -> Result<()>;
    async fn write_stdin(&mut self, data: &[u8]) -> Result<()>;
    async fn eof(&mut self) -> Result<()>;
    async fn next_event(&mut self) -> Option<SessionEvent>;        // Stdout / Stderr / ExitStatus / Eof
}
```

Four implementations (one per transport, not per feature):

| Implementation | Transport | Notes |
|---|---|---|
| `DirectSshSession` (`direct.rs`) | Raw russh client channel | Byte-perfect scp/sftp/exec/pty. Exit status via `Handler::exit_status` callback (russh drops it from `channel.wait()`). |
| `LocalSession` (`local/`) | Local PTY (`unix.rs` openpty / `windows.rs` ConPTY + Job Objects) + spawned `sftp-server` | Full shell/exec/sftp for `_self` targets on both Unix and Windows. |
| `TunneledSession` (`tunnel.rs`) | OpenSession RPC over control plane | Multi-hop: `ssh → local proxy → control plane → remote xhod → machine`. Recursive. |
| `JumpserverSession` (`jumpserver.rs`) | Wraps `JumpserverGateway` menu engine | Exec streams via prompt detection (exit code = 0); file copy over the PTY shell uses UUID-sentinel framing with **line-wrapped base64 payloads only** (`shell_copy.rs` + `b64.rs`) — structured raw binary can wedge bastion content inspection; copy exit codes travel in the END marker. |

**Factory**: `open_target_session(state, route)` → delegates to `gateway.open_session(end_target)`. All dispatch lives inside the Gateway impl; the free function checks `Capabilities::PROXY` generically.  
**Copy**: `copy_via_session(state, route, spec)` → checks `Capabilities::COPY`, calls `gateway.open_session()` → `subsystem("sftp")` + `russh-sftp` client over a duplex bridge (`sftp_copy.rs`).

## Transparent SSH Proxy (`src/daemon/proxy_server.rs`) — v0.4.0

A second russh server (`ProxySshServer`) on port **2222**. Human-facing: `ssh node@xhod -p 2222`.

- **Auth**: publickey via `proxy_authorized_keys` (separate from control plane's `authorized_keys`). SSH username = target node name.
- **Mechanism**: `ProxySshHandler` bridges inbound SSH requests (pty/exec/shell/subsystem/data/resize/signal) ↔ `TargetSession` obtained via `open_target_session`. Session events are written back via the inbound `Channel`'s `data()`/`exit_status()`/`eof()`/`close()` methods.
- **Full compatibility**: scp (sftp-mode + legacy `-O`), sftp subsystem, exec, interactive PTY, window resize — all transparent because the payload is never interpreted (raw bridge for direct targets).

## OpenSession Multi-hop Tunnel — v0.4.0

New bidirectional streaming RPC added to `XhoRpc`:

```proto
rpc OpenSession(stream SessionRequest) returns (stream SessionResponse);
```

Enables transparent `ssh`/`scp` to reach machines **behind another xhod**: `ssh node@xhod` → local proxy → control-plane `OpenSession` → remote xhod → `open_target_session` (recursive).

- **Transport**: `TunneledSession` is constructed directly by `XhodGateway`/`ReverseProxyGateway` from their pooled gRPC client.
- **Server handler** (`daemon/mod.rs`): resolves the target, opens a `TargetSession`, and bridges the RPC stream ↔ session events.
- **Recursive**: each xhod can serve `OpenSession`, so arbitrary-depth hops are uniform.

## Port Layout (v0.4.0)

| Port | Service | Auth | Purpose |
|------|---------|------|---------|
| **2222** (default `127.0.0.1:2222`) | `ProxySshServer` | `proxy_authorized_keys` (human pubkey, username=target) | Transparent `ssh`/`scp`/`sftp` |
| **12222** | `RemoteSshServer` (control plane) | `authorized_keys` (machine pubkey, user=xho) | `xho-rpc` + `xho-reverse` subsystems + `OpenSession` RPC |
| Unix socket / loopback TCP | gRPC | Unix file perms / `x-xho-local-token` | CLI ↔ daemon |

## Authentication (`auth.rs`)

Authentication is handled during internal connection establishment within each Gateway, transparent to the exec/copy caller.

**`AuthPrompter`** callback signature:
```rust
pub type AuthPrompter = dyn Fn(AuthPrompt) -> Pin<Box<dyn Future<Output = Result<String>> + Send>> + Send + Sync;

pub struct AuthPrompt {
    pub prompt_id: String,
    pub target_label: String,
    pub kind: AuthPromptKind,
    pub secret: bool,
    pub message: String,
}
```

**Authentication modes**:

| Scenario | Handling |
|----------|----------|
| `identity_file` configured | SSH key authentication (automatic) |
| `password` configured | Password authentication (automatic) |
| Password not configured | Prompt user via `AuthPrompter` |
| `totp_secret_base32` configured | Auto-generate TOTP code (jumpserver MFA) |
| TOTP secret not configured | Prompt user for MFA code via `AuthPrompter` |

**Authentication data flow**: Gateway needs input → `(auth_prompter)(prompt)` → daemon forwards `AuthPrompt` to CLI via gRPC → CLI displays prompt and reads input → sends back to daemon via gRPC → passes to Gateway to complete authentication.

`auth.rs` also provides shared utilities: `parse_remote_target()` (parses `[user@]host[:port]`), host-key verification under `[ssh] host_key_policy` (default `ask`: the interactive command confirms the fingerprint, `accept-new` records at handshake, `strict` refuses), and host-key retrieval/recording for `xho host trust`.

## Backend-agnostic Utilities

### `shell.rs` (`src/daemon/shell.rs`)

Pure command-building utilities, reused by every backend:
- `ShellDialect` (`Posix` / `PowerShell` / `Cmd`) — adapts quoting & invocation for POSIX targets and Windows OpenSSH targets (auto-detected via `OpenSSH_for_Windows` banner or `server.toml` `os`/`shell`)
- `shell_quote()` / `build_remote_command()` / `build_final_command()` — argv quoting + shell wrapping (PowerShell uses `-NoProfile -OutputFormat Text -EncodedCommand`)
- `wrap_in_shell()` — Wraps as `<shell> -ic '…'` (bash/zsh) or `<shell> -c '…'` (other POSIX shells)
- `resolve_shell()` — Shell resolution priority: --no-shell > --shell > server.toml > defaults

### `jumpserver_engine/` (`src/daemon/jumpserver_engine/`)

Jumpserver-specific PTY engine (`mod.rs`, `pty_shell.rs`, `menu.rs`, `sentinel.rs`) — owns the `PtyShell`, menu navigation, asset table parsing, prompt detection, and sentinel-free streaming. Used only by `JumpserverGateway` and `JumpserverSession`; no other backend sees it.

## Connection Management (`src/daemon/connection_manager.rs`)

Centralized connection pool/singleton management, reused by each Gateway:

- **`ManagedPool<K, T>`** — Reuses connections by key, with capacity semaphore, idle pruning, and automatic retry on transport errors. Used by DirectGateway (keyed by `DirectPoolKey`, pooling authenticated `client::Handle`).
- **`ManagedSingleton<T>`** — Single shared connection, with generation-based invalidation and maximum lifetime pruning. Used by XhodGateway (shared gRPC client) and JumpserverGateway (shared SSH transport).
- **`RetryDecision`** — Connection establishment is phased (`Connect` / `Prepare` / `Started`); failures during the first two phases are retryable, failures after `Started` are not.

## Remote SSH Server (`src/daemon/ssh_server.rs`)

xhod can act as an SSH server to accept connections from remote xhod instances.

- **Listen**: default `TCP:12222` (configurable via `server.remote.listen_addr`).
- **Authentication**: two paths are accepted —
  - `auth_publickey()` validates against `~/.xho/authorized_keys` (the normal path)
  - `auth_password()` validates a dynamic token (issued by `xho token gen`, in-memory) or the configured `bootstrap_token` (resolved via SecretResolver, supports `vault:`/`env:`/`file:`). After token auth the client can call the `BootstrapAuthorize` RPC on the same SSH session to have the daemon auto-append its public key to `authorized_keys`, avoiding manual key distribution.
- **Accepted subsystems**: `xho-rpc` — treats the SSH channel's byte stream as a gRPC connection and passes it to the tonic Server (the same `XhoRpcService`) — and `xho-reverse[:<node_name>]`, which registers the connecting node as a dynamic reverse-proxy gateway (see below).
- **Rejected operations**: `shell_request`, `exec_request`, `tcpip_forward` / `streamlocal_forward` (no shell login, direct exec, or port forwarding allowed).

Connections enter RPC processing via `IncomingConn::Remote` (carrying peer addr / user / key fingerprint — the identity later recorded in audit events).

## Communication Protocol (`proto/xho.proto`)

CLI ↔ daemon and daemon ↔ remote daemon share the same protocol.

| RPC | Type | Function |
|-----|------|----------|
| `Execute` | Bidirectional stream | Command execution (including interactive mode) |
| `Copy` | Bidirectional stream | File copy |
| `Status` | Unary | Query daemon status |
| `ListServers` | Unary | Retrieve server list (including merged view) |
| `Shutdown` | Unary | Shut down daemon |
| `UpdateConfig` | Unary | Hot-reload configuration |
| `ListGateways` | Unary | List configured Gateways |
| `TokenGen` / `TokenList` / `TokenInvalidate` | Unary | Manage short-lived bootstrap tokens |
| `BootstrapAuthorize` | Unary | Append the authenticated client's public key to `authorized_keys` (token bootstrap) |
| `OpenSession` | Bidirectional stream | Multi-hop session tunnel |

**Execute stream messages**:
- Client → Daemon: `StartRequest`, `ConfirmRequest`, `AuthInputRequest`, `StdinData`, `WindowResize`
- Daemon → Client: `Stdout` / `Stderr`, `ExitStatus`, `ReviewResult`, `ConfirmRequired`, `AuthPrompt`, `Error`

## Error Classification & Retry

```
tonic::Status?
├─ NotFound                       → Resolution (try next route candidate)
├─ Unavailable/Cancelled/Unknown  → Transport (Gateway retries once internally)
└─ Other                          → Continue checking
russh::Error                      → Transport
Message contains "not found"                → Resolution
Message contains "channel closed"           → Transport
Default                           → Execution (return directly)
```

| Error Type | Handling |
|------------|----------|
| **Resolution** | Daemon tries the next route candidate |
| **Transport** | Gateway retries once internally; propagates upward on failure |
| **Execution** | Returns directly to CLI, no retry |
| **Unsupported** | Skip this Gateway during `list_servers` |

## Interactive Mode

Automatically activated when `--tty` + stdin is a TTY + stdout is a TTY:

```
┌─────────┐     StdinData      ┌────────┐    exec_interactive    ┌────────┐
│ Terminal │ ──────────────────▶│ Daemon │ ─────────────────────▶│ Remote │
│ (raw)   │                    │        │                        │  PTY   │
│         │ ◀──────────────────│        │ ◀───────────────────── │        │
└─────────┘     Stdout          └────────┘                        └────────┘
     │                              │
     │ SIGWINCH                     │ WindowResize
     └──────────────────────────────┘
```

The CLI puts the terminal into raw mode, forwards stdin byte-by-byte, synchronizes window size changes (SIGWINCH → `WindowResize`), and restores the terminal on exit.

## Shell Wrapping

Optional shell wrapping that executes remote commands within an interactive shell (loading `.bashrc`, aliases, `LS_COLORS`).

**Configuration priority** (resolved on the daemon side, `daemon/shell.rs`):
1. CLI `--shell <name>` / `--no-shell` (highest)
2. `server.toml` per-server `shell = "zsh"`
3. `server.toml` `[defaults]` `shell = "bash"` (lowest)

**Wrapping format**:
- bash/zsh: `<shell> -ic '<escaped_command>'`
- sh/fish/others: `<shell> -c '<escaped_command>'`

Command names are not quoted (`build_interactive_shell_command`), ensuring alias expansion.

## Configuration Files

### `~/.xho/config.toml` — Main configuration (`AppConfig`)

```toml
[server]
log_path = "~/.xho/xhod.log"
log_level = "info"

[server.local]
enable = true
socket_path = "~/.xho/xhod.sock"

[server.remote]
enable = true
listen_addr = "0.0.0.0:12222"
user = "xho"
host_key_path = "~/.xho/host_key"
authorized_keys_path = "~/.xho/authorized_keys"

[server.proxy]
enable = true
listen_addr = "127.0.0.1:2222"

[ssh]
server_config_path = "~/.xho/server.toml"
fallback = ["local", "corp-jump"]
tty = false
connect_timeout = "10s"
max_idle_time = "10m"
max_connections_per_ip = 10

[[gateways]]
kind = "xhod"
name = "remote-xhod"
address = "xho@203.0.113.10:12222"
identity_file = "~/.ssh/id_ed25519"
known_hosts_path = "~/.xho/known_hosts"

[[gateways]]
kind = "jumpserver"
name = "corp-jump"
host = "bastion.example.com"
port = 20221
user = "user@example.com"
identity_file = "~/.ssh/id_rsa"

[review]
endpoint = "https://api.deepseek.com/v1/chat/completions"
model = "deepseek-v4-flash"

[review.exec]
enable = true
```

`AppConfig` fields: `server` (`ServerConfig`), `ssh` (`SshConfig`), `copy` (`CopyConfig`), `review` (`ReviewConfig`), `audit` (`AuditConfig`), `secret` (`SecretConfig`), `reverse_proxy` (`ReverseProxyClientConfig`), `gateways` (`Vec<GatewayConfig>`).

### `~/.xho/server.toml` — Server inventory (`src/config/inventory.rs`)

```toml
[defaults]
identity_file = "~/.ssh/id_ed25519"
shell = "bash"

[servers.host1]
host = "203.0.113.10"
port = 22
user = "root"

[servers.host2]
host = "192.0.2.200"
user = "admin"
shell = "zsh"  # Overrides defaults
```

Each `ServerEntry` contains `alias` / `host` / `port` / `user` / `auth` (`DirectAuth::Key { identity_file }` or `DirectAuth::Password { password }`). When `password` is omitted, the user is prompted at connection time. Authentication priority: password > identity_file > defaults.identity_file.

`GatewayConfig` is a tag-discriminated enum: `Xhod` / `Jumpserver` / `Direct` (see `src/config/gateway.rs`).

## Directory Structure

```
src/
├── bin/
│   ├── xho.rs              # CLI entrypoint
│   └── xhod.rs             # Daemon entrypoint
├── cli/                    # CLI logic (argument parsing, interactive mode, raw mode, copy/exec)
│   ├── mod.rs  args.rs  bootstrap.rs  client.rs  copy.rs  daemon.rs
│   ├── exec.rs  host.rs  local_conn.rs  output.rs  progress.rs  prompt.rs
│   ├── secret.rs  token.rs  tty.rs  tty_unix.rs  tty_windows.rs
├── config.rs               # AppConfig (shared library entry)
├── config/                 # Configuration types
│   ├── audit.rs  client.rs  copy.rs  duration.rs  gateway.rs
│   ├── inventory.rs  mfa.rs  path.rs  review.rs  reverse_proxy.rs
│   ├── secret.rs  server.rs  ssh.rs
├── oversight/              # Unified oversight layer
│   ├── mod.rs              # Oversight facade over all operation surfaces
│   ├── audit.rs            # JSON-Lines audit trail (identity + result per op)
│   └── review.rs           # LLM command/copy review (per-operation configs)
├── secret/                 # Encrypted secret vault (XChaCha20-Poly1305 + HKDF)
│   ├── mod.rs              # SecretResolver (vault:/env:/file:)
│   └── vault.rs            # Vault read/write/rekey
├── daemon/                 # Daemon business logic
│   ├── mod.rs              # Startup, listeners, SIGHUP reload, shutdown orchestration
│   ├── state.rs            # DaemonState + gateway lifecycle state
│   ├── lock.rs             # Exclusive cross-platform InstanceLock + lock metadata
│   ├── supervisor.rs       # Supervised background task tracking & graceful drain
│   ├── rpc_service.rs      # XhoRpcService gRPC wiring
│   ├── exec_handler.rs     # Execute streaming RPC handler
│   ├── copy_handler.rs     # Copy streaming RPC handler
│   ├── session_handler.rs  # OpenSession multi-hop tunnel RPC handler
│   ├── admin_handler.rs    # Status / ListServers / Shutdown / UpdateConfig / Token RPCs
│   ├── rpc.rs              # Gateway dispatch, process_list_servers
│   ├── rpc_auth.rs         # Caller-role RPC authorization checks
│   ├── config_store.rs     # Hot-reloadable config persistence
│   ├── resolver.rs         # target → Vec<Route>
│   ├── ssh_server.rs       # RemoteSshServer (control plane), IncomingConn
│   ├── ssh_transport.rs    # CancellableStream, OS SO_KEEPALIVE, phased SSH connect timeouts
│   ├── proxy_server.rs     # ProxySshServer (transparent proxy, default 127.0.0.1:2222)
│   ├── authorized_keys.rs  # authorized_keys parsing/matching (both stores)
│   ├── host_key.rs         # Outbound known_hosts verification + host-key inspection
│   ├── bootstrap.rs        # BootstrapAuthorize RPC helper
│   ├── oversight_glue.rs   # Bridge between daemon RPC handlers and Oversight
│   ├── token_store.rs      # In-memory short-lived bootstrap tokens
│   ├── reverse_client.rs   # Node side: dials hub via xho-reverse subsystem (backoff + jitter)
│   ├── reverse_proxy.rs    # Hub side: generation-tagged ReverseProxyRegistry + ReverseProxyGateway
│   ├── connection_manager.rs  # ManagedPool / ManagedSingleton
│   ├── gateway/            # Gateway abstraction and implementations
│   │   ├── mod.rs          # Gateway trait, Capabilities, GatewayKind, Route, GatewayError, build_gateways
│   │   ├── direct.rs       # DirectGateway (pooled client::Handle + DirectSshSession)
│   │   ├── localhost.rs    # LocalhostGateway (_self, LocalSession)
│   │   ├── xhod.rs         # XhodGateway (SSH subsystem + gRPC + ManagedSingleton → TunneledSession)
│   │   ├── jumpserver.rs   # JumpserverGateway (PTY shell + menu navigation → JumpserverSession)
│   │   └── auth.rs         # AuthPrompter, AuthPrompt, TOTP, known_hosts
│   ├── session/            # TargetSession trait (per-operation SSH channel contract)
│   │   ├── mod.rs          # TargetSession trait, SessionEvent, drive_exec, drive_interactive, copy_via_session
│   │   ├── direct.rs       # DirectSshSession (pooled byte-perfect SSH bridge)
│   │   ├── local/          # LocalSession for _self (mod.rs, unix.rs openpty, windows.rs ConPTY + Job Objects)
│   │   ├── tunnel.rs       # TunneledSession (OpenSession RPC multi-hop tunnel)
│   │   ├── jumpserver.rs   # JumpserverSession (navigated PTY + raw/shell/sftp)
│   │   ├── sftp_copy.rs    # SFTP copy driver over subsystem("sftp")
│   │   ├── shell_copy.rs   # Jumpserver shell copy: base64 payloads, resume ledger
│   │   └── b64.rs          # Incremental base64 codec for shell copy
│   ├── shell.rs            # Pure shell quoting/building utilities (Posix / PowerShell / Cmd)
│   └── jumpserver_engine/  # Jumpserver-specific PtyShell, menu navigation, prompt detection
│       ├── mod.rs  pty_shell.rs  menu.rs  sentinel.rs
├── copy_frames.rs          # File copy frame encode/decode (shared library)
├── filepath.rs             # Cross-platform remote/local path normalization (POSIX + Windows)
├── fs_meta.rs              # Cross-platform file permissions & mtime helpers
├── secure_fs.rs            # Atomic owner-only file ops (Unix 0600/0700, Windows SDDL DACLs)
├── protocol.rs             # gRPC types / internal protocol types (shared library)
├── exit_codes.rs           # Exit code handling (shared library)
├── output.rs               # Output formatting / NDJSON helpers (shared library)
├── logging.rs              # Log configuration & SIGHUP rotation (shared library)
├── types.rs                # Shared types (shared library)
└── lib.rs                  # Module declarations
proto/
└── xho.proto               # gRPC protocol definition
```

Files at the `src/` root level contain only shared libraries that are independent of specific business logic (config, protocol, logging, etc.). All business logic lives under `cli/` and `daemon/`; Gateway and Connection are internal implementation details of the daemon.

## Data Flow

### `xho exec host1 -- ls` (local direct connection)

```
CLI
  → gRPC StartRequest { target:"host1", argv:["ls"], shell:"", no_shell:false }
  → Daemon
      → Resolver.resolve("host1") → [Route { gateway:"local", end_target:"host1" }]
      → Reviewer.review("host1", ["ls"], "'ls'") → allow
      → gateways["local"].open_exec_session("host1", ["ls"], "bash", false)
          → DirectGateway.resolve_target("host1") → server.toml resolves host/port/user/auth
          → ManagedPool checkout or new PooledHandle (authenticated client::Handle)
          → channel_open_session() on the handle → DirectSshSession (byte-perfect bridge)
          → drive_exec(session, "bash -ic 'ls'", ...) → streaming stdout/stderr/exit_status
      → return exit_code
  → CLI displays output
```

### `xho exec remote-xhod:db01 -- ls` (via remote xhod)

```
CLI → Daemon
  → Resolver.resolve("remote-xhod:db01") → [Route { gateway:"remote-xhod", end_target:"db01" }]
  → gateways["remote-xhod"].open_exec_session("db01", ["ls"], "", false)
      → ManagedSingleton checkout shared gRPC client → build_remote_command(argv)
      → TunneledSession(client, "db01") → OpenSession RPC to remote daemon
      → Remote daemon's XhoRpcService opens its own TargetSession (recursive)
      → Results streamed back
```

### `xho ls` (merged view aggregation)

```
CLI → gRPC ListServers → Daemon
  → rpc::process_list_servers(): iterate gateways in declaration order
      ├─ DirectGateway.list_servers()        → Reads server.toml (zero I/O)
      ├─ XhodGateway.list_servers()         → gRPC ListServers (remote aggregation)
      ├─ ReverseProxyGateway.list_servers() → Remote aggregation via the registered node's client
      └─ JumpserverGateway.list_servers()   → Err(Unsupported) → skip and mark
  → Merge all ServerListRow, attach source label (local / <gateway-name>)
  → CLI formats and displays
```
