# Mountie roadmap

Status: draft for discussion. Market notes are from memory (not freshly researched) — verify before
any public claim. Rule for all work below: **test only locally** (own sshd / rclone-served backends / lag
proxy). The real prod server `smprod-log-sftp` is never touched.

## 0. Vision

> One command (or one keypress) to mount any remote storage in Finder — safely, fast, and without
> keeping an app open.

Principles: terminal-first, safe by default (read-only, Touch ID, prod guard), no kernel extension,
secrets only in Keychain, everything scriptable (`--json`), everything testable offline.

## 1. Market scan and where Mountie can win

| Product | Model | Strength | Gap Mountie can exploit |
|---|---|---|---|
| Mountain Duck / Cyberduck | paid GUI | many protocols, Finder volumes | no CLI/scripting, no read-only-by-default, no prod guard |
| ExpanDrive / CloudMounter | paid GUI | many clouds, polished | subscription, closed, GUI-only |
| Transmit / ForkLift | paid GUI | file manager UX | not a mount-and-forget tool |
| FileZilla | free GUI | familiar | slow UX, no Finder integration, stores creds poorly |
| sshfs + macFUSE | free CLI | simple | needs kernel ext, flaky on macOS, one server at a time |
| rclone mount / serve nfs | free CLI | 70+ backends | no profiles, no Keychain, no Touch ID, no UX around it |

Positioning: **"rclone's power with a profile manager, Keychain/Touch ID and a safe Finder mount."**
Differentiators nobody has together: prod tagging + read-only default, time-boxed access
(`--for 30m`), audit log, jump hosts, TUI, scriptable, AI-agent (MCP) access, team-shareable profiles.

## 2. Features by user story

**Daily user (many servers)**
- Fuzzy-search picker in TUI; groups/tags; `mountie connect <name>` with shell completion.
- Connect by URL: `mountie connect sftp://user@host/path` (save later).
- "Workspace": connect a set of profiles at once; `mountie up` already restores last state.
- Menu-bar status app (later) with connect/disconnect and notifications.
- `cd $(mountie path name)`, `mountie open`, Finder sidebar favourite per connection.

**Careful user (prod)**
- Time-boxed mounts (`--for 30m` auto-disconnect), RW needs extra confirmation on `prod` tag.
- Audit log (who/when/mode) with export; per-profile allowlist of RW.
- Host-key pinning with change alerts; SSH certificates; ssh-agent / 1Password / FIDO2 keys.

**Log/data person (the real use case so far)**
- `mountie get name:/path ./dest` — multi-stream, resumable, progress: replaces slow Finder copy.
- `mountie tail name:/file`, `mountie find`, `mountie du`, `mountie diff`.
- Quick Look/preview prefetch for small files; "download then open" option for big ones.

**Automation / team**
- `--json` everywhere, stable exit codes; `mountie run name -- cmd` (mount, run, unmount).
- Shared profile file in git (no secrets) + secret references (Keychain / 1Password URI).
- MCP server: lets AI agents browse mounted storage read-only under policy.

**Reliability**
- Survives sleep/wake, Wi-Fi/VPN change, server restart; never leaves a stuck mount.
- Clear errors ("server unreachable: i/o timeout"), `mountie doctor` that explains fixes.

## 3. More storage types (rclone backends first)

Tier 1 (all testable locally because rclone can serve them): S3-compatible (AWS, R2, B2, MinIO,
Wasabi), FTP/FTPS, WebDAV, SMB. Local test servers: `rclone serve sftp|ftp|webdav|s3`, MinIO.
Tier 2: Google Cloud Storage, Azure Blob, Google Drive, Dropbox, OneDrive/SharePoint, Box
(needs OAuth flow in-browser; test with mocks, real accounts only with user's OK).
Tier 3: Backblaze native, Swift, HDFS, SFTP-over-jump, `crypt` (encrypted vault overlay),
`union`/`alias` (merge several remotes into one folder), `chunker`.
Design requirement: a **provider schema** (fields, secrets, validation, probe) so adding a backend
is data + a test, not new CLI code.

## 4. Optimization catalogue (each item gets a local benchmark first)

Measure with a repeatable lab: sshd + lag proxy (latency, loss, bandwidth cap) + fault injection
(SIGSTOP server, drop connection) + `mountie bench` (listing, small files, big file, parallel reads).

1. **Connect latency**: SSH handshake 4-5 s per connection → reuse/pool connections, warm start.
2. **First listing**: prefetch top levels on connect, `--dir-cache`, background refresh, avoid per-entry stat.
3. **Reads**: read-ahead, `--vfs-read-chunk-streams`, `--sftp-concurrency`, larger SFTP packets (done),
   cache sizing/eviction, resumable cache.
4. **Writes**: write-back queue, resume, verify, bandwidth limit, safe disconnect (done for RW).
5. **Finder noise**: block Spotlight/`.DS_Store`/thumbnail storms on network volumes
   (`.metadata_never_index`, NFS options), avoid metadata for Quick Look of huge dirs.
6. **Stall handling**: the "Server connections interrupted" dialog — soft/deadtimeout options,
   request serialisation behind slow reads, health watchdog, auto-remount, fail fast on dead server.
7. **Resource use**: CPU/RAM of rclone, cache dir location/size, idle disconnect (done), per-mount limits.
8. **Transfers**: parallel multi-stream `get`/`put` beats Finder copy by design.
9. **Compression/ciphers**: choose fast ciphers/compression per link quality (benchmark-driven).

## 5. Rearchitecture proposal

Today: features were added incrementally (sshfs → rclone-NFS, TOFU, agent, jump host). Symptoms:
`mount.rs` (583 lines) mixes legacy sshfs, host keys, mount-table parsing and teardown; `cli.rs`
mixes prompts and commands; `Connection` is SFTP-shaped; state is rebuilt by scanning `mount` and
`ps` (user-agent tagging); tests need real mounts.

Target (Rust workspace):

```
mountie-core    domain types, Profile + Provider schema, validation, errors (thiserror)
                traits: SecretStore, MountEngine, AuthGate, Clock/Net for tests
mountie-engine  RcloneNfsEngine (today's behaviour), MockEngine; later native engine
mountie-daemon  ONE launchd service owning all mounts: health, idle, reconnect, sleep/wake,
                state, audit log; talks over a unix socket (JSON-RPC)
mountie-cli     thin client: prompts + output (human / --json); shell completions
mountie-tui     thin client of the daemon
(later) menubar app (Swift), File Provider extension, MCP server — all just daemon clients
```

Key decisions:
- **Daemon as single source of truth** (removes pid hunting, stale state files, duplicate rclone).
- **Provider trait + schema** instead of an SFTP-only `Connection`; profile file moves to versioned TOML
  with migrations (hand-editable, git-friendly).
- **Engine trait**: keep rclone now (70+ backends, proven). Spike later: OpenDAL + an NFSv3 server crate
  for a single-binary engine; and macOS File Provider for the product release.
- Drop the macFUSE/sshfs path; `tracing` logs with secret-redaction tests; structured `--json` output.
- Migration: strangler approach — extract core + traits first with current behaviour pinned by the
  existing test suite, then swap pieces. No big-bang rewrite without green tests.

## 6. Phases

| Phase | Scope | Size | Needs user |
|---|---|---|---|
| P0 | Lab harness (lag/loss/fault proxy, `mountie bench`), dialog root cause, clearer connect errors | M | no |
| P1 | Rearchitecture: core crate, SecretStore/MountEngine traits, mock engine, daemon skeleton, TOML profiles | L | review of design |
| P2 | Provider schema + S3/FTP/WebDAV/SMB with local test servers | L | no |
| P3 | Power commands: `get/put`, `tail`, `find`, `run`, `--for`, `--json`, completions | M | no |
| P4 | Security hardening: audit log, cert/agent/FIDO keys, cargo-deny, threat model | M | no |
| P5 | Cloud OAuth backends, menu-bar app, MCP server | L | accounts, Apple dev ID |
| P6 | Release: signing/notarization, Homebrew, license, docs, name check | M | yes |

## 7. Quality bar

- Unit + CLI + opt-in e2e (exists) → add e2e per provider, fault-injection tests, perf regression
  thresholds from the lab, CI on macOS.
- Every bug found in real use becomes a regression test first.

## 8. Open questions

- Native engine vs staying on rclone long-term?
- Daemon vs per-mount processes (daemon recommended)?
- Free personal / paid team model, and license (deferred by user).
