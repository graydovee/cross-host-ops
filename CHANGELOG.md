# Changelog

<!-- Maintenance rules: before every commit, prepend one entry to BOTH this file
     and its Chinese mirror CHANGELOG.zh-CN.md, keeping the two in sync.
     Each entry MUST be a markdown list item so GitHub renders one line per entry:
     - yyyy-MM-dd [tag] summary
     Keep each entry to one or two sentences: state WHAT changed and the user-visible
     effect; no implementation detail (that belongs in commit messages).
     English entries in this file, Chinese entries in the mirror.
     tag values: feat | bug | refactor | docs
     Classify by the substance of the change, not the commit prefix:
       new feature or capability (incl. independently added tests/tools) -> [feat]
       bug fix -> [bug]
       behavior-preserving refactor, internal cleanup, dependency upgrade, CI/build adjustment -> [refactor]
       documentation change -> [docs]
     Tests/formatting/minor cleanup bundled with a fix/feat are NOT logged separately; fold them into that entry.
     Entries are grouped per released version (## v0.x.y matching a git tag); released sections are frozen.
     While the next tag is undecided, write new entries under ## v0.5.7 and rename it when the tag is cut. -->

## latest

- 2026-12-28 [docs] Updated README, usage/architecture guides, config examples, and the `xho-remote-ops` skill to match v0.5.12 behavior (Windows support, default config values, and `deploy.sh` typo fix).

## v0.5.12

- 2026-12-22 [bug] Fixed the 100% CPU `russh` busy-spin, duplicate `cli_spawned` daemons, reverse-proxy 10s reconnect storms, and leaked `/dev/ptmx` file descriptors via `russh 0.66`, cancellable SSH handshakes, exclusive daemon/spawn locks, supervised shutdown/signals, and single-FD local PTY teardown.
- 2026-12-22 [feat] Added end-to-end Windows OpenSSH target and native Windows host support (PowerShell/cmd shell dialects, `user@host:C:\...` and relative copy paths, ConPTY Job Objects, Windows no-echo/VT console handling, authenticated local TCP IPC, and owner-only SDDL file permissions).
- 2026-12-22 [bug] Hardened CLI, config, and security paths: `xho host add/remove` now uses `toml_edit` without leaking `OPENAI_API_KEY`, `xho cp` fixes macOS `/tmp` downloads and upload confirmation deadlocks, `--output=json` NDJSON works across all subcommands, and config validation catches invalid zero durations and typos.
- 2026-12-22 [refactor] Modularized the daemon, local session, and jumpserver internals, wired cross-platform CI tests with `-D warnings`, and removed all global clippy suppressions.
- 2026-12-08 [bug] Fixed spurious `bash: cannot set terminal process group` warnings and multi-layer shell wrapping in `xho exec` (with `ssh.tty` defaulting to `false`), moved proxy oversight review before remote execution, and fixed session, pool, and hot-reload reliability issues.
- 2026-12-08 [bug] Inventory targets now get a working host-key trust flow under the new `[ssh] host_key_policy` (default `ask`: confirm the fingerprint once, then it is recorded), and refusals exit 126 with the exact trust command instead of a retriable transport error.
- 2026-12-08 [feat] `xho host trust <target>` inspects or records a target's SSH host key (`--fingerprint` to pin, `--replace` after a verified key change), working through gateways and reverse proxies.

## v0.5.11

- 2026-12-03 [bug] jumpserver asset selection now falls back to a unique hostname match when the exact-IP lookup has no single result, instead of failing.
- 2026-12-03 [bug] Fixed a `list_servers` recursion loop between forward `xhod` gateways and reverse proxies that caused `xho ls` timeouts.
- 2026-11-19 [refactor] CI now publishes a short-lived Linux release binary artifact for direct server upgrades without local cross-compilation.
- 2026-11-18 [bug] Added strict jumpserver host-key paths, symlink-safe downloads, bounded session event queues, typed RPC error categories, and complete local output draining.
- 2026-11-18 [bug] Restricted control-plane RPCs by caller authentication, rejected unsafe copy paths and shell names, and enforced SSH host-key verification for outbound connections.
- 2026-11-18 [bug] SSH proxy setup failures now report an error and close the channel, with a connection deadline and Ctrl+C cancellation instead of hanging indefinitely.
- 2026-10-09 [bug] jumpserver targets missing from the bastion inventory now fail fast with a "no matching assets" resolution error (exit 127) instead of hanging for the connect timeout and reporting a shell-output timeout

## v0.5.10

- 2026-09-15 [refactor] release CI builds natively without QEMU/cross and assembles docker images from the prebuilt musl binaries instead of compiling in-container — the docker stage drops from over an hour to under a minute
- 2026-09-14 [feat] Windows ARM64 builds: releases now ship an `aarch64-pc-windows-msvc` zip alongside x64, and `deploy.sh` auto-detects ARM64 Windows under Git Bash
- 2026-09-07 [bug] shell-wrapped exec no longer re-interprets a `--` command name containing spaces or metacharacters as shell code; it now runs as one literal word, and plain command names keep their alias expansion
- 2026-09-07 [bug] the zero-config default audit log path (`~/.xho/audit.jsonl`) is now tilde-expanded instead of creating a literal `~` directory inside the daemon's working directory
- 2026-09-07 [docs] documented the two exec command modes (quoted shell string vs `--` literal argv words) and which gateway kinds honor --shell/--no-shell

## v0.5.9

- 2026-09-14 [feat] Windows support: the xho client and xhod daemon now run natively on Windows — local `_self` sessions use ConPTY, the CLI↔daemon control channel uses a TCP loopback lock file, and path/permission/mtime handling is OS-agnostic; gateway routing, the transparent proxy, and copy work as on Unix
- 2026-09-14 [feat] Windows release packaging: tag CI now builds an `x86_64-pc-windows-msvc` zip alongside the platform tarballs, and `deploy.sh --local` under Git Bash detects Windows, downloads the zip, and installs `xho.exe`/`xdhod.exe` to `~/.bin`

## v0.5.8

- 2026-09-01 [bug] fix the 2222 transparent proxy freezing permanently under sustained interactive output (vim, top); sessions now keep flowing and dead gateway links fail fast instead of hanging

## v0.5.7

- 2026-08-28 [bug] tunnel sessions no longer end early when the client closes its stdin side: the tunnel driver kept draining remote output and the exit status after the uplink finishes, so piped exec (-i) returns all output instead of returning an empty result
- 2026-08-28 [bug] fix the last mutual-freeze path in session streaming: the direct SSH driver kept channel writes and reads in one select, so a remote program that stopped reading stdin while its output was unconsumed could park both directions forever (seen as a 2222 proxy shell freezing after big output, e.g. git log); writes and reads now run as independent tasks in the direct driver, and exec/interactive/sftp stdin forwarding moved to dedicated tasks to match
- 2026-08-28 [feat] Added `[reverse_proxy] workdir`: sessions on the daemon host (transparent-proxy shells, `xho exec`) now start there, defaulting to the home directory instead of the daemon's cwd.
- 2026-08-27 [docs] Refreshed guides, config examples, and agent conventions to match current behavior.
- 2026-08-27 [docs] Extracted the release checklist from AGENTS.md into a dedicated `xho-release` skill.

## v0.5.6

- 2026-08-27 [docs] Condensed every changelog entry into short summaries and split the changelog into English/Chinese mirrors (`CHANGELOG.md` / `CHANGELOG.zh-CN.md`) linked from each README; rewrote AGENTS.md in English and refreshed the bundled skills and READMEs to match current behavior (`cp --resume`, scp-style destinations, jumpserver base64 transport).
- 2026-08-27 [bug] Fixed `xho cp` uploads to a directory destination (e.g. `host:/tmp`) hanging forever over the jumpserver path — directory destinations now resolve scp-style, and a stalled relay or dead remote receiver fails fast (~60s), leaving the partial for `--resume`.
- 2026-08-27 [feat] Added `xho cp --resume/-c`: interrupted single-file transfers in both directions can be continued by re-running the same command; resume is validated against source size/mtime plus a full sha256 of the partial data, so a changed source restarts cleanly.
- 2026-08-27 [bug] Jumpserver transfers no longer stall mid-stream: bastion content inspection wedges on structured raw binary, so shell-copy payloads now travel exclusively as line-wrapped base64; remote dependencies drop to coreutils/busybox `base64`/`head`/`tail`.
- 2026-08-26 [bug] The CLI no longer masks copy failures: progress bars report real bytes instead of snapping to 100%, timeout errors surface the daemon's message, and failed downloads remove their truncated file.
- 2026-08-25 [bug] Eliminated tunneled-session freezes at the root by splitting TargetSession into independent writer/stream halves with one task per direction; removed the earlier 30s send-timeout workaround.
- 2026-08-25 [bug] Fixed occasional permanent freeze of tunneled interactive sessions (2222 proxy via xhod gateway): bounded cross-stream sends shared a select with the read loop and deadlocked under output bursts.
- 2026-08-24 [docs] Changelog switched to per-version sections rendered as separate markdown list items; AGENTS.md conventions updated to match.

## v0.5.5

- 2026-08-21 [bug] Reverse proxy tunnels apply the configured SSH keepalive, so half-open connections after sleep or network switch are detected within ~90s and nodes re-register automatically.
- 2026-08-17 [bug] Fixed intermittent hangs and dropped stdin in streaming operations (`exec -i`, `cp`) by carrying control and stdin on one ordered channel; hung sessions no longer leak pool leases.
- 2026-08-07 [refactor] Replaced the dead `--non-interactive` flag with `-y/--yes`, which auto-confirms review prompts in exec/cp.
- 2026-08-06 [refactor] Unified AI command review and audit logging into a single oversight module; cp now passes through review with a configurable allowlist/blocklist, and every machine operation writes a JSON-Lines audit record.
- 2026-08-06 [bug] `list_servers` skips gateways without the LIST capability (e.g. jumpserver bastions) instead of returning unsupported sources.
