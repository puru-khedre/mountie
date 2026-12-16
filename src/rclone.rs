//! rclone engine. `rclone nfsmount` serves the remote over a local NFS server, so it needs no
//! macFUSE and keeps a real directory cache (names + sizes + dates arrive in one listing).
//! sshfs on macFUSE's FSKit backend asks the server once per file, which is unusable on a
//! high-latency server with big folders.

use crate::config::{AuthKind, Connection, Mode, expand_tilde};
use crate::mount;
use crate::secrets::{self, Kind};
use anyhow::{Context, Result, bail};
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub fn find_rclone() -> Option<PathBuf> {
    for p in ["/opt/homebrew/bin/rclone", "/usr/local/bin/rclone"] {
        if Path::new(p).exists() {
            return Some(p.into());
        }
    }
    None
}

/// Which engine to use. `MOUNTIE_ENGINE=sshfs` forces the old one.
pub fn use_rclone() -> bool {
    std::env::var("MOUNTIE_ENGINE").map(|v| v != "sshfs").unwrap_or(true) && find_rclone().is_some()
}

/// Quote a value for an rclone connection string: 'it''s'.
fn q(v: &str) -> String {
    format!("'{}'", v.replace('\'', "''"))
}

/// Quote one word for rclone's `ssh` option (split like a shell).
fn sh(v: &str) -> String {
    format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
}

fn known_hosts() -> PathBuf {
    dirs::home_dir().unwrap_or_default().join(".ssh/known_hosts")
}

/// `:sftp,...:<dir>` remote spec. Secrets are never here (they go through env).
pub fn remote_spec(c: &Connection) -> String {
    let mut p = vec!["sftp".to_string()];
    if c.jump_host.is_some() {
        // Through a bastion rclone has to drive the system ssh, which does its own host-key checks.
        p.push(format!("ssh={}", q(&ssh_command(c))));
    } else {
        p.push(format!("host={}", q(&c.host)));
        p.push(format!("port={}", c.port));
        p.push(format!("user={}", q(&c.user)));
        p.push(format!("known_hosts_file={}", q(&known_hosts().to_string_lossy())));
        if c.auth == AuthKind::Key {
            if let Some(k) = &c.key_path {
                p.push(format!("key_file={}", q(&expand_tilde(k).to_string_lossy())));
            }
        }
    }
    p.push("disable_hashcheck=true".into());
    p.push("set_modtime=false".into());
    format!(":{}:{}", p.join(","), c.remote_dir)
}

fn ssh_command(c: &Connection) -> String {
    let mut w: Vec<String> = vec!["ssh".into(), "-o".into(), sh(&mount::jump_option(c, c.jump_host.as_deref().unwrap_or("")))];
    for o in ["StrictHostKeyChecking=yes", "ServerAliveInterval=15", "ServerAliveCountMax=3", "ConnectTimeout=15"] {
        w.push("-o".into());
        w.push(o.into());
    }
    match (&c.auth, &c.key_path) {
        (AuthKind::Key, Some(k)) => {
            w.extend(["-i".into(), sh(&expand_tilde(k).to_string_lossy()), "-o".into(), "IdentitiesOnly=yes".into()]);
            w.extend(["-o".into(), "PasswordAuthentication=no".into()]);
        }
        _ => {
            w.extend(["-o".into(), "PreferredAuthentications=password".into(), "-o".into(), "NumberOfPasswordPrompts=1".into()]);
        }
    }
    w.extend(["-p".into(), c.port.to_string(), format!("{}@{}", c.user, c.host)]);
    w.join(" ")
}

/// Control socket (writable mounts only). Lives in the per-user private temp dir.
pub fn rc_socket(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("mountie-rc-{name}.sock"))
}

/// Wait until rclone has uploaded everything written so far. Returns false if it timed out.
pub fn wait_uploads(name: &str, max: Duration) -> bool {
    let sock = rc_socket(name);
    if !sock.exists() {
        return true;
    }
    let start = Instant::now();
    while start.elapsed() < max {
        let out = Command::new("/usr/bin/curl")
            .args(["-s", "--max-time", "5", "--unix-socket"])
            .arg(&sock)
            .args(["-X", "POST", "http://localhost/vfs/queue"])
            .output();
        match out {
            Ok(o) => {
                let t = String::from_utf8_lossy(&o.stdout);
                if t.contains("\"queue\"") && (t.contains("[]") || t.contains("null")) {
                    return true;
                }
                if !t.contains("queue") {
                    return true; // can't ask (rclone gone): nothing more to wait for
                }
            }
            Err(_) => return true,
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    false
}

pub fn build_args(c: &Connection, mount_point: &Path, mode: Mode, log: &Path) -> Vec<String> {
    let ro = mode == Mode::Ro;
    let mut a: Vec<String> = vec![
        "nfsmount".into(),
        remote_spec(c),
        mount_point.display().to_string(),
        "--volname".into(),
        c.name.clone(),
        "--contimeout".into(),
        "15s".into(),
        "--timeout".into(),
        "60s".into(),
        "--retries".into(),
        "3".into(),
        "--log-file".into(),
        log.display().to_string(),
        "--log-level".into(),
        "NOTICE".into(),
        // Directory listings carry names, sizes and dates; keep them so Finder/ls never go back
        // per file. Read-only: nothing local changes, so cache long. Writable: shorter.
        "--dir-cache-time".into(),
        if ro { "10m".into() } else { "30s".into() },
        "--attr-timeout".into(),
        if ro { "10m".into() } else { "5s".into() },
        "--no-modtime".into(),
    ];
    if ro {
        a.push("--read-only".into());
    } else {
        // Writes are staged locally and uploaded on close.
        a.extend(["--vfs-cache-mode".into(), "writes".into(), "--vfs-write-back".into(), "1s".into()]);
        a.extend(["--rc".into(), "--rc-no-auth".into(), "--rc-addr".into(), format!("unix://{}", rc_socket(&c.name).display())]);
    }
    a
}

/// Obscure a secret the way rclone wants it in env vars (`rclone obscure -`, via stdin).
fn obscure(rclone: &Path, secret: &str) -> Result<String> {
    let mut child = Command::new(rclone)
        .args(["obscure", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    child.stdin.take().context("no stdin")?.write_all(secret.as_bytes())?;
    let out = child.wait_with_output()?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn connect(store: &crate::config::Store, c: &Connection, mp: &Path, mode: Mode) -> Result<()> {
    let rclone = find_rclone().context("rclone not found. Install: brew install rclone")?;
    let log = store.paths.meta.join(format!("rclone-{}.log", c.name));
    let _ = std::fs::remove_file(&log);
    let _ = std::fs::remove_file(rc_socket(&c.name));
    let args = build_args(c, mp, mode, &log);

    let mut cmd = Command::new(&rclone);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // Own process group: survives this terminal closing / Ctrl-C.
        .process_group(0)
        .env("RCLONE_CONFIG", "/dev/null");

    let own_ssh = c.jump_host.is_some();
    match c.auth {
        AuthKind::Password => {
            let Some(pw) = secrets::load(&c.name, Kind::Password)? else {
                bail!("no saved password for '{}'. Run `mountie edit {}`", c.name, c.name);
            };
            if own_ssh {
                cmd.env("SSH_ASKPASS", std::env::current_exe()?)
                    .env("SSH_ASKPASS_REQUIRE", "force")
                    .env("MOUNTIE_ASKPASS_FOR", &c.name)
                    .env("MOUNTIE_ASKPASS_KIND", "password");
            } else {
                cmd.env("RCLONE_SFTP_PASS", obscure(&rclone, pw.as_str())?);
            }
        }
        AuthKind::Key => {
            if let Some(p) = secrets::load(&c.name, Kind::Passphrase)? {
                if own_ssh {
                    cmd.env("SSH_ASKPASS", std::env::current_exe()?)
                        .env("SSH_ASKPASS_REQUIRE", "force")
                        .env("MOUNTIE_ASKPASS_FOR", &c.name);
                } else {
                    cmd.env("RCLONE_SFTP_KEY_FILE_PASS", obscure(&rclone, p.as_str())?);
                }
            }
        }
    }

    let mut child = cmd.spawn().context("failed to start rclone")?;
    let mps = mp.to_string_lossy().to_string();
    let start = Instant::now();
    loop {
        if mount::mounted_paths().iter().any(|p| *p == mps) {
            return Ok(());
        }
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
        if start.elapsed() > Duration::from_secs(40) {
            let _ = child.kill();
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    store.remove_mount_point_if_empty(&c.name);
    let text = std::fs::read_to_string(&log).unwrap_or_default();
    let why = text
        .lines()
        .rev()
        .find(|l| l.contains("CRITICAL") || l.contains("ERROR"))
        .map(|l| l.split_once(": ").map(|x| x.1).unwrap_or(l))
        .unwrap_or("rclone exited without mounting");
    bail!("rclone failed: {}", why.trim())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Connection;

    fn conn(auth: AuthKind) -> Connection {
        Connection {
            name: "t".into(),
            host: "h.example.com".into(),
            user: "u".into(),
            port: 235,
            auth,
            key_path: Some("/k/id".into()),
            remote_dir: "/data".into(),
            default_mode: Mode::Ro,
            tag: None,
            note: None,
            jump_host: None,
            auto_reconnect: false,
            idle_minutes: None,
        }
    }

    #[test]
    fn spec_has_no_secrets_and_pins_hosts() {
        let s = remote_spec(&conn(AuthKind::Password));
        assert!(s.starts_with(":sftp,host='h.example.com',port=235,user='u',known_hosts_file="));
        assert!(s.ends_with(":/data") && !s.contains("pass"));
    }

    #[test]
    fn readonly_flag_and_caching() {
        let a = build_args(&conn(AuthKind::Key), Path::new("/m"), Mode::Ro, Path::new("/l")).join(" ");
        assert!(a.contains("--read-only") && a.contains("--dir-cache-time 10m"));
        let w = build_args(&conn(AuthKind::Key), Path::new("/m"), Mode::Rw, Path::new("/l")).join(" ");
        assert!(!w.contains("--read-only") && w.contains("--vfs-cache-mode writes"));
    }

    #[test]
    fn quoting() {
        assert_eq!(q("a'b"), "'a''b'");
    }
}
