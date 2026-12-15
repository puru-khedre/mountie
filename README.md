# Mountie

Manage many SFTP servers from the terminal and browse them in Finder.
Mountie wraps macFUSE + SSHFS: connect once, close the app, keep working in Finder.

## Requirements

```bash
brew install --cask macfuse            # approve in System Settings > Privacy & Security
brew install gromgit/fuse/sshfs-mac
```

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
```

Mounts are independent background `sshfs` processes: closing Mountie does not disconnect.
They do not survive a Mac restart (OS limitation).

## Layout

```
~/Mountie/<name>/          mount point, visible in Finder
~/Mountie/.mountie/        connections.json (no secrets), activity.log
```

## Security

- Passwords and key passphrases live only in the macOS Keychain.
- Every connect asks for Touch ID (or the login password as fallback).
- Passwords reach sshfs via stdin, never via command-line arguments.
- Host keys are confirmed once by fingerprint, then pinned (`StrictHostKeyChecking=yes`).
- Config is `0600`, config directory `0700`.
- Default mode is read-only.
