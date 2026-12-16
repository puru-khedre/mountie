# Mountie

Manage many SFTP servers from the terminal and browse them in Finder.
Mountie mounts servers with **rclone** (a local NFS server, no kernel extension) and keeps a
directory cache, so big folders on slow servers open fast: listings carry names, sizes and dates
in one go. connect once, close the app, keep working in Finder.

## Requirements

```bash
brew install rclone
```

Fallback engine (slower on big folders over high latency; used only if rclone is missing, or with
`MOUNTIE_ENGINE=sshfs`):

```bash
brew install --cask macfuse            # approve in System Settings > Privacy & Security
brew install gromgit/fuse/sshfs-mac
```

On macOS 26 or newer the sshfs fallback also needs macFUSE enabled in System Settings > General >
Login Items & Extensions > File System Extensions.

Run `mountie doctor` to verify.

## Install

```bash
cargo install --path .
```

## Use

```bash
mountie                    # interactive home screen
mountie add                # guided new connection
mountie ls                 # list + status
mountie connect prod       # read-only by default
mountie connect prod --rw  # read/write (extra confirm for servers tagged prod)
mountie open prod          # reveal in Finder
mountie disconnect prod    # or: mountie disconnect --all
mountie edit prod | rm prod | test prod
mountie import             # from FileZilla's sitemanager.xml
mountie up                 # reconnect what was active before a restart/crash
mountie log                # recent connect/disconnect activity
mountie agent install      # optional background agent (see below)
```

## Background agent (optional)

`mountie agent install` starts a small launchd agent at login. Per connection
(set in `mountie edit`):

- **Idle minutes:** disconnects when there is no network activity and no open files.
- **Auto-reconnect:** remounts if the mount goes stale or disappears (never trusts a new host key on its own). After 3 failed tries it pauses 5 minutes,
  and it retries fresh after the Mac wakes from sleep.

`mountie agent status | uninstall` to check or remove it.

## Jump host / bastion

Set a jump host like `user@bastion:22` on a connection. With key auth, the bastion hop
uses the same key as the connection. With password auth it uses your ssh-agent or
`~/.ssh/config`. Both the bastion and the target host keys are pinned on first connect.

Mounts are independent background `rclone` (or `sshfs`) processes: closing Mountie does not disconnect.
They do not survive a Mac restart (OS limitation).

## Layout

```
~/Mountie/<name>/          mount point, visible in Finder
~/Mountie/.mountie/        connections.json (no secrets), activity.log
```

## Security

- Passwords and key passphrases live only in the macOS Keychain.
- Every connect asks for Touch ID (or the login password as fallback).
- Passwords reach rclone/sshfs via stdin or environment, never via command-line arguments.
- Writable mounts: Mountie waits for rclone to finish uploading before it unmounts.
- Host keys are confirmed once by fingerprint, then pinned (`StrictHostKeyChecking=yes`).
- Config is `0600`, config directory `0700`.
- Default mode is read-only.
