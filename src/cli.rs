//! Command implementations and small interactive prompt helpers.

use crate::auth;
use crate::config::{AuthKind, Connection, Mode, Store, expand_tilde, validate_name};
use crate::mount::{self, ConnectOpts, State};
use crate::secrets::{self, Kind};
use anyhow::{Context, Result, bail};
use std::io::{self, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::Command;
use std::time::Duration;

pub const RED: &str = "\x1b[31m";
pub const GREEN: &str = "\x1b[32m";
pub const YELLOW: &str = "\x1b[33m";
pub const DIM: &str = "\x1b[2m";
const REV: &str = "\x1b[7m";
pub const BOLD: &str = "\x1b[1m";
pub const RESET: &str = "\x1b[0m";

// ---------- prompts ----------

pub fn ask(label: &str, default: Option<&str>, required: bool) -> Result<String> {
    loop {
        match default {
            Some(d) if !d.is_empty() => print!("{label} [{d}]: "),
            _ if required => print!("{label}: "),
            _ => print!("{label} (optional): "),
        }
        io::stdout().flush()?;
        let mut s = String::new();
        if io::stdin().read_line(&mut s)? == 0 {
            bail!("input closed");
        }
        let s = s.trim().to_string();
        if !s.is_empty() {
            return Ok(s);
        }
        if let Some(d) = default {
            return Ok(d.to_string());
        }
        if !required {
            return Ok(String::new());
        }
        println!("{RED}  required{RESET}");
    }
}

pub fn confirm(prompt: &str) -> bool {
    print!("{prompt} [y/N]: ");
    let _ = io::stdout().flush();
    let mut s = String::new();
    io::stdin().read_line(&mut s).is_ok() && matches!(s.trim().to_lowercase().as_str(), "y" | "yes")
}

fn secret(label: &str) -> Result<String> {
    Ok(rpassword::prompt_password(format!("{label}: "))?)
}

/// Choose the login type with p / k / arrow keys, confirm with Enter. Nothing typed
/// is echoed, so a password typed here by mistake never appears on screen.
fn choose_auth() -> Result<AuthKind> {
    use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers, read};
    use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
    use std::io::Write;
    let draw = |k: AuthKind| {
        let (p, kk) = if k == AuthKind::Password { (REV, "") } else { ("", REV) };
        print!("\r\x1b[2KLogin with:  {p} p: password {RESET}  {kk} k: SSH key {RESET}   {DIM}(p / k or arrows, then Enter){RESET}");
        let _ = std::io::stdout().flush();
    };
    let mut cur = AuthKind::Password;
    enable_raw_mode()?;
    draw(cur);
    let done = loop {
        match read() {
            Ok(Event::Key(k)) if k.kind == KeyEventKind::Press => match k.code {
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => break false,
                KeyCode::Enter => break true,
                KeyCode::Char(c) if c.eq_ignore_ascii_case(&'p') => cur = AuthKind::Password,
                KeyCode::Char(c) if c.eq_ignore_ascii_case(&'k') => cur = AuthKind::Key,
                KeyCode::Left | KeyCode::Right | KeyCode::Tab => {
                    cur = if cur == AuthKind::Password { AuthKind::Key } else { AuthKind::Password }
                }
                _ => {}
            },
            Ok(_) => {}
            Err(_) => break false,
        }
        draw(cur);
    };
    let _ = disable_raw_mode();
    if !done {
        println!();
        anyhow::bail!("cancelled");
    }
    println!("\r\x1b[2KLogin with:  {}", if cur == AuthKind::Key { "SSH key" } else { "password" });
    Ok(cur)
}

fn opt(s: String) -> Option<String> {
    (!s.is_empty()).then_some(s)
}

// ---------- add / edit / rm ----------

pub fn add(store: &mut Store) -> Result<()> {
    println!("{BOLD}New connection{RESET}  {DIM}(Enter on optional fields to skip){RESET}\n");
    let name = loop {
        let n = ask("Name (used as folder name)", None, true)?;
        match validate_name(&n) {
            Ok(_) if store.get(&n).is_none() => break n,
            Ok(_) => println!("{RED}  '{n}' already exists{RESET}"),
            Err(e) => println!("{RED}  {e}{RESET}"),
        }
    };
    let host = ask("Host", None, true)?;
    let user = ask("Username", None, true)?;
    let port: u16 = loop {
        match ask("Port", Some("22"), false)?.parse() {
            Ok(p) => break p,
            Err(_) => println!("{RED}  invalid port{RESET}"),
        }
    };
    let auth_kind = choose_auth()?;
    let mut key_path = None;
    let mut secret_val = None;
    match auth_kind {
        AuthKind::Password => secret_val = Some((Kind::Password, secret("Password")?)),
        AuthKind::Key => {
            let kp = ask("Private key path", Some("~/.ssh/id_ed25519"), false)?;
            if !expand_tilde(&kp).exists() {
                println!("{YELLOW}  warning: {kp} does not exist yet{RESET}");
            }
            key_path = Some(kp);
            let pp = secret("Key passphrase (Enter if none)")?;
            if !pp.is_empty() {
                secret_val = Some((Kind::Passphrase, pp));
            }
        }
    }
    let remote_dir = ask("Work directory on server", Some("/"), false)?;
    let tag = opt(ask("Tag (prod/staging/uat/dev)", None, false)?);
    let note = opt(ask("Note", None, false)?);
    let default_mode = match ask("Default mode: ro or rw", Some("ro"), false)?.as_str() {
        "rw" => Mode::Rw,
        _ => Mode::Ro,
    };
    let jump_host = opt(ask("Jump host / bastion, e.g. user@bastion:22 (key auth only)", None, false)?);
    let idle_minutes = ask("Auto-disconnect after idle minutes (needs agent)", None, false)?.parse().ok();
    let auto_reconnect = confirm("Auto-reconnect if the mount goes stale (needs agent)?");

    let c = Connection {
        name: name.clone(),
        host,
        user,
        port,
        auth: auth_kind,
        key_path,
        remote_dir,
        default_mode,
        tag,
        note,
        jump_host,
        auto_reconnect,
        idle_minutes,
    };
    store.add(c)?;
    if let Some((k, v)) = secret_val {
        secrets::store(&name, k, &v)?;
    }
    store.ensure_mount_point(&name)?;
    println!("\n{GREEN}Saved '{name}'.{RESET} Connect with: mountie connect {name}");
    Ok(())
}

pub fn edit(store: &mut Store, name: &str) -> Result<()> {
    let cur = store.get(name).with_context(|| format!("no connection named '{name}'"))?.clone();
    println!("{BOLD}Edit '{name}'{RESET}  {DIM}(Enter keeps the current value){RESET}\n");
    let host = ask("Host", Some(&cur.host), true)?;
    let user = ask("Username", Some(&cur.user), true)?;
    let port: u16 = loop {
        match ask("Port", Some(&cur.port.to_string()), false)?.parse() {
            Ok(p) => break p,
            Err(_) => println!("{RED}  invalid port{RESET}"),
        }
    };
    let mut c = Connection { host, user, port, ..cur.clone() };
    c.remote_dir = ask("Work directory", Some(&cur.remote_dir), false)?;
    match cur.auth {
        AuthKind::Password => {
            if confirm("Change password?") {
                secrets::store(name, Kind::Password, &secret("New password")?)?;
            }
        }
        AuthKind::Key => {
            c.key_path = Some(ask("Private key path", cur.key_path.as_deref(), false)?);
            if confirm("Change key passphrase?") {
                let pp = secret("New passphrase (empty to remove)")?;
                if pp.is_empty() {
                    secrets::delete(name, Kind::Passphrase);
                } else {
                    secrets::store(name, Kind::Passphrase, &pp)?;
                }
            }
        }
    }
    c.tag = opt(ask("Tag", cur.tag.as_deref(), false)?);
    c.note = opt(ask("Note", cur.note.as_deref(), false)?);
    let m = ask("Default mode (ro/rw)", Some(if cur.default_mode == Mode::Rw { "rw" } else { "ro" }), false)?;
    c.default_mode = if m == "rw" { Mode::Rw } else { Mode::Ro };
    c.jump_host = opt(ask("Jump host (user@bastion:port)", cur.jump_host.as_deref(), false)?);
    let idle = ask(
        "Idle minutes before auto-disconnect (0 = never)",
        Some(&cur.idle_minutes.unwrap_or(0).to_string()),
        false,
    )?;
    c.idle_minutes = idle.parse::<u32>().ok().filter(|m| *m > 0);
    c.auto_reconnect = confirm(&format!(
        "Auto-reconnect if stale? (currently {})",
        if cur.auto_reconnect { "yes" } else { "no" }
    ));
    store.update(c)?;
    println!("\n{GREEN}Updated '{name}'.{RESET} Reconnect for changes to take effect.");
    Ok(())
}

pub fn remove(store: &mut Store, name: &str, yes: bool) -> Result<()> {
    if store.get(name).is_none() {
        bail!("no connection named '{name}'");
    }
    if mount::state_of(store, name, &mount::mounted_paths()) != State::Idle {
        bail!("'{name}' is connected. Disconnect it first");
    }
    if !yes && !confirm(&format!("Delete '{name}' and its saved credentials?")) {
        println!("Cancelled.");
        return Ok(());
    }
    store.remove(name)?;
    secrets::delete_all(name);
    crate::state::forget(&store.paths, name);
    store.remove_mount_point_if_empty(name);
    println!("{GREEN}Removed '{name}'.{RESET}");
    Ok(())
}

// ---------- list ----------

pub fn status_cell(s: State) -> String {
    match s {
        State::Mounted => format!("{GREEN}● connected{RESET}"),
        State::Stale => format!("{YELLOW}● stale{RESET}"),
        State::Idle => format!("{DIM}○ idle{RESET}"),
    }
}

pub fn list(store: &Store) {
    if store.list().is_empty() {
        println!("No connections yet. Create one with: mountie add");
        return;
    }
    let table = mount::mounted_paths();
    println!("{BOLD}{:<18} {:<12} {:<30} {:<8} {}{RESET}", "NAME", "STATUS", "HOST", "TAG", "PATH");
    for c in store.list() {
        let st = mount::state_of(store, &c.name, &table);
        // pad status manually (ANSI codes break width formatting)
        let plain = match st { State::Mounted => "● connected", State::Stale => "● stale", State::Idle => "○ idle" };
        let pad = " ".repeat(12usize.saturating_sub(plain.chars().count()));
        println!(
            "{:<18} {}{} {:<30} {:<8} {}",
            c.name,
            status_cell(st),
            pad,
            format!("{}@{}", c.user, c.host),
            c.tag.clone().unwrap_or_default(),
            c.remote_dir
        );
    }
}

// ---------- connect / disconnect / open ----------

pub fn pick(store: &Store, verb: &str) -> Result<String> {
    list(store);
    let n = ask(&format!("\nName to {verb}"), None, true)?;
    Ok(n)
}

pub fn connect(store: &Store, name: &str, rw: bool, ro: bool) -> Result<()> {
    let c = store.get(name).with_context(|| format!("no connection named '{name}'"))?;
    let mode = if rw { Mode::Rw } else if ro { Mode::Ro } else { c.default_mode };
    if mode == Mode::Rw && c.is_prod() {
        println!("{RED}{BOLD}PRODUCTION{RESET} server in READ/WRITE mode. Changes are live.");
        if !confirm("Continue?") {
            println!("Cancelled.");
            return Ok(());
        }
    }
    println!("Connecting to {BOLD}{name}{RESET} ({}) in {} mode...", c.host, mode.label());
    let mp = mount::connect(store, c, ConnectOpts { mode, authed: false }, &|p| {
        println!("\n{YELLOW}{p}{RESET}");
        confirm("Trust this host?")
    })?;
    println!("{GREEN}Connected.{RESET} Files are at {}", mp.display());
    println!("{DIM}You can close Mountie; the connection stays active. Open in Finder: mountie open {name}{RESET}");
    Ok(())
}

pub fn disconnect(store: &Store, name: Option<&str>, all: bool) -> Result<()> {
    if all {
        let table = mount::mounted_paths();
        let mut n = 0;
        for c in store.list() {
            if mount::state_of(store, &c.name, &table) != State::Idle {
                mount::disconnect(store, &c.name)?;
                println!("{GREEN}Disconnected {}{RESET}", c.name);
                n += 1;
            }
        }
        if n == 0 {
            println!("Nothing is connected.");
        }
        return Ok(());
    }
    let name = name.context("give a connection name or use --all")?;
    mount::disconnect(store, name)?;
    println!("{GREEN}Disconnected {name}.{RESET}");
    Ok(())
}

pub fn open(store: &Store, name: &str) -> Result<()> {
    if store.get(name).is_none() {
        bail!("no connection named '{name}'");
    }
    let mp = store.paths.mount_point(name);
    if mount::state_of(store, name, &mount::mounted_paths()) != State::Mounted {
        bail!("'{name}' is not connected. Run: mountie connect {name}");
    }
    Command::new("/usr/bin/open").arg(&mp).status()?;
    Ok(())
}

// ---------- test ----------

pub fn test(store: &Store, name: &str) -> Result<()> {
    let c = store.get(name).with_context(|| format!("no connection named '{name}'"))?;
    let addr = (c.host.as_str(), c.port)
        .to_socket_addrs()
        .with_context(|| format!("cannot resolve {}", c.host))?
        .next()
        .context("no address")?;
    TcpStream::connect_timeout(&addr, Duration::from_secs(8))
        .with_context(|| format!("cannot reach {}:{}", c.host, c.port))?;
    println!("{GREEN}✓{RESET} {}:{} is reachable", c.host, c.port);
    let known = Command::new("/usr/bin/ssh-keygen")
        .args(["-F", &if c.port == 22 { c.host.clone() } else { format!("[{}]:{}", c.host, c.port) }])
        .output()?
        .status
        .success();
    println!(
        "{} host key {}",
        if known { format!("{GREEN}✓{RESET}") } else { format!("{YELLOW}!{RESET}") },
        if known { "is trusted" } else { "not trusted yet (you will be asked on first connect)" }
    );
    if c.auth == AuthKind::Key {
        let kp = c.key_path.as_deref().map(expand_tilde);
        match kp {
            Some(p) if p.exists() => println!("{GREEN}✓{RESET} key {} found", p.display()),
            _ => println!("{RED}✗{RESET} key file missing"),
        }
    }
    Ok(())
}

// ---------- doctor ----------

pub fn doctor(store: &Store) -> Result<()> {
    let mut bad = 0;
    let mut check = |ok: bool, good: &str, fix: &str| {
        if ok {
            println!("{GREEN}✓{RESET} {good}");
        } else {
            println!("{RED}✗{RESET} {fix}");
            bad += 1;
        }
    };
    check(
        crate::rclone::find_rclone().is_some(),
        "rclone installed (fast engine)",
        "rclone missing (falls back to slower sshfs). Install: brew install rclone",
    );
    check(
        std::path::Path::new("/Library/Filesystems/macfuse.fs").exists() || crate::rclone::use_rclone(),
        "macFUSE installed (only needed for the sshfs fallback)",
        "macFUSE missing. Install: brew install --cask macfuse  (then approve it in System Settings > Privacy & Security and restart if asked)",
    );
    check(
        mount::find_sshfs().is_some() || crate::rclone::use_rclone(),
        "sshfs installed (only needed for the fallback)",
        "sshfs missing. Install: brew install gromgit/fuse/sshfs-mac",
    );
    check(
        auth::authenticate("Mountie doctor: checking Touch ID / login authentication").is_ok(),
        "Touch ID / login authentication works",
        "authentication unavailable (set up Touch ID or a login password)",
    );
    check(
        store.paths.meta.exists(),
        &format!("home ready at {}", store.paths.root.display()),
        "home directory missing",
    );
    if bad == 0 {
        println!("\nAll good.");
    } else {
        println!("\n{bad} problem(s) found.");
    }
    Ok(())
}

// ---------- log / up ----------

pub fn log(store: &Store, n: usize) -> Result<()> {
    let text = std::fs::read_to_string(store.paths.log_file()).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        println!("No activity yet.");
        return Ok(());
    }
    for l in &lines[lines.len().saturating_sub(n)..] {
        println!("{l}");
    }
    Ok(())
}

/// Reconnect everything that was active before (e.g. after a restart).
pub fn up(store: &Store) -> Result<()> {
    let st = crate::state::load(&store.paths);
    if st.last_active.is_empty() {
        println!("Nothing to restore. Connect something first.");
        return Ok(());
    }
    auth::authenticate("Mountie wants to reconnect your previous servers")?;
    let table = mount::mounted_paths();
    for a in st.last_active {
        let Some(c) = store.get(&a.name) else { continue };
        if mount::state_of(store, &a.name, &table) == State::Mounted {
            println!("{DIM}{} already connected{RESET}", a.name);
            continue;
        }
        if mount::state_of(store, &a.name, &table) == State::Stale {
            let _ = mount::disconnect_as(store, &a.name, "cleanup-stale");
        }
        match mount::connect(store, c, ConnectOpts { mode: a.mode, authed: true }, &|p| {
            println!("\n{YELLOW}{p}{RESET}");
            confirm("Trust this host?")
        }) {
            Ok(_) => println!("{GREEN}Connected {}{RESET} ({})", a.name, a.mode.label()),
            Err(e) => println!("{RED}{} failed:{RESET} {e:#}", a.name),
        }
    }
    Ok(())
}
