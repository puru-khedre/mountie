//! sshfs engine: connect, disconnect and status. Each mount is an independent
//! background sshfs process, so Mountie itself never needs to keep running.

use crate::auth;
use crate::config::{AuthKind, Connection, Mode, Store, expand_tilde};
use crate::secrets::{self, Kind};
use anyhow::{Context, Result, bail};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Idle,
    Mounted,
    /// In the mount table but not responding (server gone, network drop).
    Stale,
}

pub fn find_sshfs() -> Option<PathBuf> {
    for p in ["/opt/homebrew/bin/sshfs", "/usr/local/bin/sshfs"] {
        if Path::new(p).exists() {
            return Some(PathBuf::from(p));
        }
    }
    let out = Command::new("/usr/bin/which").arg("sshfs").output().ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then(|| PathBuf::from(s))
}

/// Mount points currently in the system mount table.
pub fn mounted_paths() -> Vec<String> {
    let Ok(out) = Command::new("/sbin/mount").output() else {
        return vec![];
    };
    parse_mount_table(&String::from_utf8_lossy(&out.stdout))
}

pub fn parse_mount_table(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let (_, rest) = l.split_once(" on ")?;
            let (path, _) = rest.rsplit_once(" (")?;
            Some(path.to_string())
        })
        .collect()
}

pub fn state_of(store: &Store, name: &str, table: &[String]) -> State {
    let mp = store.paths.mount_point(name);
    let mp_s = mp.to_string_lossy().to_string();
    if !table.iter().any(|p| *p == mp_s) {
        return State::Idle;
    }
    // Responsive check with a timeout so a dead mount cannot hang the UI.
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(std::fs::read_dir(&mp).is_ok());
    });
    match rx.recv_timeout(Duration::from_secs(2)) {
        Ok(true) => State::Mounted,
        _ => State::Stale,
    }
}

fn process_list() -> Vec<(u32, String)> {
    let Ok(out) = Command::new("/bin/ps").args(["-axo", "pid=,command="]).output() else {
        return vec![];
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let l = l.trim_start();
            let (pid, cmd) = l.split_once(char::is_whitespace)?;
            Some((pid.parse().ok()?, cmd.trim().to_string()))
        })
        .collect()
}

/// sshfs processes serving this mount point.
pub fn sshfs_pids(mount_point: &str) -> Vec<u32> {
    process_list()
        .into_iter()
        .filter(|(_, c)| (c.contains("sshfs") || c.contains("rclone")) && c.contains(mount_point))
        .map(|(p, _)| p)
        .collect()
}

/// True if any user process (other than sshfs itself) has a file open on this mount.
pub fn has_open_files(mount_point: &str) -> bool {
    let Ok(out) = Command::new("/usr/sbin/lsof").args(["-F", "c", "+f", "--", mount_point]).output() else {
        return false;
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.strip_prefix('c'))
        .any(|cmd| !matches!(cmd, "sshfs" | "rclone" | "ssh" | "mountie" | "mount_macfuse"))
}

/// ssh transport processes for this connection (they are orphaned from sshfs).
pub fn ssh_pids(c: &Connection) -> Vec<u32> {
    let target = format!("{}@{}", c.user, c.host);
    let port = format!("-oPort={}", c.port);
    process_list()
        .into_iter()
        .filter(|(_, cmd)| cmd.starts_with("ssh ") && cmd.contains(&target) && cmd.contains(&port))
        .map(|(p, _)| p)
        .collect()
}

pub fn log_event(store: &Store, msg: &str) {
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(store.paths.log_file())
    {
        let ts = Command::new("/bin/date")
            .arg("+%Y-%m-%d %H:%M:%S")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        let _ = writeln!(f, "{ts} {msg}");
    }
}

/// SHA256 fingerprints of the host's keys, or None if the host can't be reached.
fn scan_fingerprints(host: &str, port: u16) -> Option<(String, String)> {
    let scan = Command::new("/usr/bin/ssh-keyscan")
        .args(["-T", "10", "-p", &port.to_string(), "-t", "ed25519,ecdsa,rsa", host])
        .output()
        .ok()?;
    let keys = String::from_utf8_lossy(&scan.stdout).to_string();
    if keys.trim().is_empty() {
        return None;
    }
    let mut child = Command::new("/usr/bin/ssh-keygen")
        .args(["-lf", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    child.stdin.take()?.write_all(keys.as_bytes()).ok()?;
    let out = child.wait_with_output().ok()?;
    Some((keys, String::from_utf8_lossy(&out.stdout).trim().to_string()))
}

fn host_pattern(host: &str, port: u16) -> String {
    if port == 22 { host.to_string() } else { format!("[{host}]:{port}") }
}

fn is_known(host: &str, port: u16) -> bool {
    // Same file we append to and hand to rclone (ssh-keygen alone would use the passwd home).
    let kh = dirs::home_dir().unwrap_or_default().join(".ssh/known_hosts");
    Command::new("/usr/bin/ssh-keygen")
        .args(["-F", &host_pattern(host, port), "-f", &kh.to_string_lossy()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// ssh option that routes through the bastion. With key auth the bastion hop uses the
/// connection's own key (ProxyJump can't pass it); otherwise ssh-agent / ~/.ssh/config.
pub fn jump_option(c: &Connection, jump: &str) -> String {
    match (&c.auth, &c.key_path) {
        (AuthKind::Key, Some(k)) => {
            let (host, port) = parse_jump(jump);
            let user = jump.rsplit_once('@').map(|x| x.0).unwrap_or(&c.user);
            let key = expand_tilde(k);
            format!(
                "ProxyCommand=/usr/bin/ssh -i '{}' -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -W %h:%p -p {} {}@{}",
                key.display(), port, user, host
            )
        }
        _ => format!("ProxyJump={jump}"),
    }
}

/// "user@host:port" -> (host, port)
pub fn parse_jump(j: &str) -> (String, u16) {
    let hp = j.rsplit_once('@').map(|x| x.1).unwrap_or(j);
    match hp.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_string(), p.parse().unwrap()),
        _ => (hp.to_string(), 22),
    }
}

/// Read the target's host keys by doing a handshake through the jump host.
/// A throwaway known_hosts file collects the keys; authentication may fail, that is fine.
fn scan_via_jump(c: &Connection, jump: &str, tmp_dir: &Path) -> Option<(String, String)> {
    let tmp = tmp_dir.join(format!("kh-scan-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let _ = Command::new("/usr/bin/ssh")
        .args(["-o", &jump_option(c, jump)])
        .args(["-o", &format!("UserKnownHostsFile={}", tmp.display())])
        .args(["-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10"])
        .args(["-o", "PreferredAuthentications=none"])
        .args(["-p", &c.port.to_string(), &format!("{}@{}", c.user, c.host), "true"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let keys = std::fs::read_to_string(&tmp).ok()?;
    let _ = std::fs::remove_file(&tmp);
    if keys.trim().is_empty() {
        return None;
    }
    let mut child = Command::new("/usr/bin/ssh-keygen")
        .args(["-lf", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    child.stdin.take()?.write_all(keys.as_bytes()).ok()?;
    let out = child.wait_with_output().ok()?;
    Some((keys, String::from_utf8_lossy(&out.stdout).trim().to_string()))
}

fn append_known_hosts(keys: &str) -> Result<()> {
    let kh = dirs::home_dir().context("no home dir")?.join(".ssh/known_hosts");
    std::fs::create_dir_all(kh.parent().unwrap())?;
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(kh)?;
    f.write_all(keys.as_bytes())?;
    Ok(())
}

/// First-connect trust-on-first-use with explicit fingerprint confirmation.
/// After this, sshfs runs with StrictHostKeyChecking=yes, so a changed key blocks.
/// With a jump host, both the bastion and the final target are pinned.
pub fn ensure_host_trusted(c: &Connection, tmp_dir: &Path, confirm: &dyn Fn(&str) -> bool) -> Result<()> {
    if let Some(j) = &c.jump_host {
        let (jh, jp) = parse_jump(j);
        if !is_known(&jh, jp) {
            let (keys, fps) = scan_fingerprints(&jh, jp)
                .with_context(|| format!("cannot reach jump host {jh}:{jp} to read its host key"))?;
            let prompt = format!("First connection to JUMP HOST {jh}:{jp}. Fingerprints:\n{fps}\nVerify with your server admin.");
            if !confirm(&prompt) {
                bail!("jump host key not trusted; aborted");
            }
            append_known_hosts(&keys)?;
        }
        if is_known(&c.host, c.port) {
            return Ok(());
        }
        let (keys, fps) = scan_via_jump(c, j, tmp_dir)
            .with_context(|| format!("cannot read {}:{} host key through the jump host", c.host, c.port))?;
        let prompt = format!(
            "First connection to {}:{} (via {j}). Server fingerprints:\n{fps}\nVerify with your server admin.",
            c.host, c.port
        );
        if !confirm(&prompt) {
            bail!("host key not trusted; aborted");
        }
        return append_known_hosts(&keys);
    }
    if is_known(&c.host, c.port) {
        return Ok(());
    }
    let (keys, fps) = scan_fingerprints(&c.host, c.port)
        .with_context(|| format!("cannot reach {}:{} to read its host key", c.host, c.port))?;
    let prompt = format!(
        "First connection to {}:{}. Server fingerprints:\n{}\nVerify with your server admin.",
        c.host, c.port, fps
    );
    if !confirm(&prompt) {
        bail!("host key not trusted; aborted");
    }
    append_known_hosts(&keys)
}

pub struct ConnectOpts {
    pub mode: Mode,
    /// Caller already authenticated (e.g. `mountie up` asks once for all).
    pub authed: bool,
}

/// macOS 26+ has no kernel extensions; macFUSE must use its FSKit backend.
pub fn needs_fskit() -> bool {
    Command::new("/usr/bin/sw_vers")
        .arg("-productVersion")
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().split('.').next().and_then(|m| m.parse::<u32>().ok()))
        .map(|major| major >= 26)
        .unwrap_or(false)
}

pub fn build_sshfs_args(c: &Connection, mount_point: &Path, mode: Mode) -> Vec<String> {
    build_args(c, mount_point, mode, needs_fskit())
}

pub fn build_args(c: &Connection, mount_point: &Path, mode: Mode, fskit: bool) -> Vec<String> {
    let mut opts = vec![
        format!("volname={}", c.name),
        "reconnect".into(),
        "ServerAliveInterval=15".into(),
        "ServerAliveCountMax=3".into(),
        "ConnectTimeout=15".into(),
        "StrictHostKeyChecking=yes".into(),
        "noappledouble".into(),
        // Finder asks for every name, size and date again and again; on a distant server each
        // miss is a network round trip. Cache aggressively when read-only (nothing local can
        // change), moderately when writable. Logs and text compress well, so compress.
        "dir_cache=yes".into(),
        format!("dcache_timeout={}", if mode == Mode::Ro { 600 } else { 30 }),
        format!("attr_timeout={}", if mode == Mode::Ro { 120 } else { 5 }),
        format!("entry_timeout={}", if mode == Mode::Ro { 120 } else { 5 }),
        format!("negative_timeout={}", if mode == Mode::Ro { 60 } else { 5 }),
        "Compression=yes".into(),
        "noapplexattr".into(),
    ];
    if fskit {
        opts.push("backend=fskit".into());
    }
    if mode == Mode::Ro {
        opts.push("ro".into());
    }
    if let Some(j) = &c.jump_host {
        opts.push(jump_option(c, j));
    }
    // Parallel connections can't share a password fed through stdin, so key auth only.
    if c.auth == AuthKind::Key {
        opts.push("max_conns=4".into());
    }
    match c.auth {
        AuthKind::Password => {
            opts.push("password_stdin".into());
            opts.push("PreferredAuthentications=password".into());
        }
        AuthKind::Key => {
            if let Some(k) = &c.key_path {
                opts.push(format!("IdentityFile={}", expand_tilde(k).display()));
            }
            opts.push("IdentitiesOnly=yes".into());
            opts.push("PasswordAuthentication=no".into());
        }
    }
    vec![
        format!("{}@{}:{}", c.user, c.host, c.remote_dir),
        mount_point.display().to_string(),
        "-p".into(),
        c.port.to_string(),
        "-o".into(),
        opts.join(","),
    ]
}

pub fn connect(
    store: &Store,
    c: &Connection,
    opts: ConnectOpts,
    confirm: &dyn Fn(&str) -> bool,
) -> Result<PathBuf> {
    let use_rclone = crate::rclone::use_rclone();
    let sshfs = if use_rclone {
        PathBuf::new()
    } else {
        find_sshfs().context("neither rclone nor sshfs found. Run `mountie doctor` for setup help")?
    };
    let table = mounted_paths();
    match state_of(store, &c.name, &table) {
        State::Mounted => bail!("'{}' is already connected", c.name),
        State::Stale => bail!("'{}' has a stale mount. Run `mountie disconnect {}` first", c.name, c.name),
        State::Idle => {}
    }

    if !opts.authed {
        auth::authenticate(&format!("Mountie wants to connect to {} ({})", c.name, c.host))?;
    }
    ensure_host_trusted(c, &store.paths.meta, confirm)?;

    let mp = store.ensure_mount_point(&c.name)?;
    if use_rclone {
        crate::rclone::connect(store, c, &mp, opts.mode)?;
        log_event(store, &format!("connect {} mode={} engine=rclone", c.name, opts.mode.label()));
        crate::state::mark_active(&store.paths, &c.name, opts.mode);
        return Ok(mp);
    }
    let args = build_sshfs_args(c, &mp, opts.mode);

    let mut cmd = Command::new(sshfs);
    cmd.args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let mut pw = None;
    match c.auth {
        AuthKind::Password => {
            pw = secrets::load(&c.name, Kind::Password)?;
            if pw.is_none() {
                bail!("no saved password for '{}'. Run `mountie edit {}`", c.name, c.name);
            }
        }
        AuthKind::Key => {
            if let Some(_p) = secrets::load(&c.name, Kind::Passphrase)? {
                // ssh calls back into this binary to fetch the passphrase from Keychain.
                cmd.env("SSH_ASKPASS", std::env::current_exe()?)
                    .env("SSH_ASKPASS_REQUIRE", "force")
                    .env("MOUNTIE_ASKPASS_FOR", &c.name);
            }
        }
    }

    let mut child = cmd.spawn().context("failed to start sshfs")?;
    if let Some(mut stdin) = child.stdin.take() {
        if let Some(p) = &pw {
            let _ = stdin.write_all(p.as_bytes());
            let _ = stdin.write_all(b"\n");
        }
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        store.remove_mount_point_if_empty(&c.name);
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("sshfs failed: {}", err.trim());
    }
    log_event(store, &format!("connect {} mode={}", c.name, opts.mode.label()));
    crate::state::mark_active(&store.paths, &c.name, opts.mode);
    Ok(mp)
}

/// Set by `--force`: cut a busy writable mount loose.
pub static FORCE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn disconnect(store: &Store, name: &str) -> Result<()> {
    disconnect_as(store, name, "disconnect")
}

pub fn disconnect_as(store: &Store, name: &str, why: &str) -> Result<()> {
    let mp = store.paths.mount_point(name);
    let table = mounted_paths();
    if !table.iter().any(|p| *p == mp.to_string_lossy()) {
        // Already gone (e.g. released after a busy attempt): clear leftovers so the agent
        // and `mountie up` don't bring it back.
        for pid in sshfs_pids(&mp.to_string_lossy()) {
            let _ = Command::new("/bin/kill").args(["-KILL", &pid.to_string()]).status();
        }
        crate::state::mark_inactive(&store.paths, name);
        store.remove_mount_point_if_empty(name);
        bail!("'{name}' is not connected");
    }
    let mps = mp.to_string_lossy().to_string();
    // Writable rclone mounts upload in the background: don't cut them off mid-upload.
    if !crate::rclone::wait_uploads(name, Duration::from_secs(120)) {
        eprintln!("warning: some uploads were still running after 2 minutes");
    }
    let quiet = |c: &mut Command| c.stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false);
    let force_unmount = |mp: &Path| quiet(Command::new("/usr/sbin/diskutil").args(["unmount", "force"]).arg(mp));
    let ok = quiet(Command::new("/sbin/umount").arg(&mp)) || force_unmount(&mp);
    if !ok {
        // Busy: Finder or another app is using it. Read-only mounts are safe to cut loose;
        // a writable one could lose unsaved writes, so that needs --force.
        let ro = crate::state::load(&store.paths)
            .last_active
            .iter()
            .find(|a| a.name == name)
            .map(|a| a.mode == Mode::Ro)
            .unwrap_or(false);
        if ro || FORCE.load(std::sync::atomic::Ordering::Relaxed) {
            for pid in sshfs_pids(&mps) {
                let _ = Command::new("/bin/kill").args(["-KILL", &pid.to_string()]).status();
            }
            std::thread::sleep(Duration::from_millis(800));
            if !(quiet(Command::new("/sbin/umount").arg(&mp)) || force_unmount(&mp)) {
                bail!("could not unmount {}. Close Finder windows or apps using it and retry", mp.display());
            }
        } else {
            bail!(
                "{} is busy (Finder window or app using it). Close them and retry, or use: mountie disconnect {name} --force",
                mp.display()
            );
        }
    }
    // `rclone serve nfs` keeps running after the unmount; uploads are already flushed (above), so
    // ask it to stop and give it a moment to exit before the hard kill below.
    for pid in sshfs_pids(&mp.to_string_lossy()) {
        let _ = Command::new("/bin/kill").args(["-TERM", &pid.to_string()]).status();
    }
    for _ in 0..100 {
        if sshfs_pids(&mp.to_string_lossy()).is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    // A hung sshfs can outlive the unmount; make sure nothing is left behind.
    for pid in sshfs_pids(&mp.to_string_lossy()) {
        let _ = Command::new("/bin/kill").args(["-CONT", &pid.to_string()]).status();
        let _ = Command::new("/bin/kill").args(["-KILL", &pid.to_string()]).status();
    }
    let _ = std::fs::remove_file(crate::rclone::rc_socket(name));
    let _ = std::fs::remove_dir_all(crate::rclone::cache_dir(name));
    store.remove_mount_point_if_empty(name);
    log_event(store, &format!("{why} {name}"));
    crate::state::mark_inactive(&store.paths, name);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(auth: AuthKind) -> Connection {
        Connection {
            name: "prod".into(),
            host: "h.example.com".into(),
            user: "u".into(),
            port: 2222,
            auth,
            key_path: Some("~/.ssh/id".into()),
            remote_dir: "/srv".into(),
            default_mode: Mode::Ro,
            tag: None,
            note: None,
            jump_host: None,
            auto_reconnect: false,
            idle_minutes: None,
        }
    }

    #[test]
    fn parses_mount_table() {
        let t = "u@h:/srv on /Users/x/Mountie/prod (macfuse, nodev, nosuid, synchronous, mounted by x)\n/dev/disk3s1 on / (apfs, local)";
        let p = parse_mount_table(t);
        assert_eq!(p, vec!["/Users/x/Mountie/prod", "/"]);
    }

    #[test]
    fn readonly_flag_and_password_never_in_args() {
        let a = build_sshfs_args(&conn(AuthKind::Password), Path::new("/m"), Mode::Ro).join(" ");
        assert!(a.contains(",ro,") || a.contains(",ro "));
        assert!(a.contains("password_stdin"));
        assert!(a.contains("-p 2222"));
        let rw = build_sshfs_args(&conn(AuthKind::Password), Path::new("/m"), Mode::Rw).join(" ");
        assert!(!rw.split(&[',', ' '][..]).any(|t| t == "ro"));
    }

    #[test]
    fn password_options_have_no_stray_commas() {
        let a = build_sshfs_args(&conn(AuthKind::Password), Path::new("/m"), Mode::Ro);
        let o = a.iter().position(|x| x == "-o").map(|i| a[i + 1].clone()).unwrap_or_default();
        assert!(o.contains("PreferredAuthentications=password"), "{o}");
        assert!(!o.contains("keyboard-interactive"));
    }

    #[test]
    fn parallel_connections_only_for_key_auth() {
        let pw = build_sshfs_args(&conn(AuthKind::Password), Path::new("/m"), Mode::Ro).join(" ");
        assert!(pw.contains("password_stdin") && !pw.contains("max_conns"));
        let key = build_sshfs_args(&conn(AuthKind::Key), Path::new("/m"), Mode::Ro).join(" ");
        assert!(key.contains("max_conns=4") && !key.contains("password_stdin"));
    }

    #[test]
    fn parses_jump_spec() {
        assert_eq!(parse_jump("me@bastion.example.com:2200"), ("bastion.example.com".into(), 2200));
        assert_eq!(parse_jump("me@bastion"), ("bastion".into(), 22));
        assert_eq!(parse_jump("bastion"), ("bastion".into(), 22));
    }

    #[test]
    fn fskit_backend_flag() {
        let on = build_args(&conn(AuthKind::Key), Path::new("/m"), Mode::Ro, true).join(" ");
        let off = build_args(&conn(AuthKind::Key), Path::new("/m"), Mode::Ro, false).join(" ");
        assert!(on.contains("backend=fskit"));
        assert!(!off.contains("backend=fskit"));
    }

    #[test]
    fn jump_host_becomes_proxyjump() {
        let mut c = conn(AuthKind::Key);
        c.jump_host = Some("me@bastion:2200".into());
        let a = build_sshfs_args(&c, Path::new("/m"), Mode::Ro).join(" ");
        assert!(a.contains("-W %h:%p -p 2200 me@bastion"));
    }

    #[test]
    fn key_auth_disables_password() {
        let a = build_sshfs_args(&conn(AuthKind::Key), Path::new("/m"), Mode::Ro).join(" ");
        assert!(a.contains("PasswordAuthentication=no"));
        assert!(a.contains("IdentitiesOnly=yes"));
    }
}
