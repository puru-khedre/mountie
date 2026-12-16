//! Optional background agent (launchd). Handles:
//!  - idle auto-disconnect (per connection `idle_minutes`)
//!  - stale/vanished mount recovery (per connection `auto_reconnect`)
//! Mountie works fine without it; the agent is only for convenience.

use crate::config::{Connection, Store};
use crate::mount::{self, ConnectOpts, State};
use crate::state;
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

const LABEL: &str = "com.mountie.agent";
/// Bytes per tick above which a mount counts as "in use" (keepalives are tiny).
const ACTIVITY_BYTES: u64 = 8 * 1024;
const MAX_RECONNECT_TRIES: u32 = 3;

fn plist_path() -> Result<PathBuf> {
    Ok(dirs::home_dir().context("no home")?.join("Library/LaunchAgents").join(format!("{LABEL}.plist")))
}

fn uid() -> String {
    Command::new("/usr/bin/id").arg("-u").output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
}

pub fn plist_xml(exe: &str, log: &str, home_env: Option<&str>) -> String {
    let env = home_env
        .map(|h| format!("<key>MOUNTIE_HOME</key><string>{h}</string>"))
        .unwrap_or_default();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>{LABEL}</string>
<key>ProgramArguments</key><array><string>{exe}</string><string>agent</string><string>run</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>ProcessType</key><string>Background</string>
<key>StandardOutPath</key><string>{log}</string>
<key>StandardErrorPath</key><string>{log}</string>
<key>EnvironmentVariables</key><dict><key>PATH</key><string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>{env}</dict>
</dict></plist>
"#
    )
}

pub fn install(store: &Store) -> Result<()> {
    let exe = std::env::current_exe()?.to_string_lossy().to_string();
    let log = store.paths.meta.join("agent.log").to_string_lossy().to_string();
    let home = std::env::var("MOUNTIE_HOME").ok();
    let p = plist_path()?;
    std::fs::create_dir_all(p.parent().unwrap())?;
    std::fs::write(&p, plist_xml(&exe, &log, home.as_deref()))?;
    let _ = Command::new("/bin/launchctl").args(["bootout", &format!("gui/{}/{LABEL}", uid())]).output();
    let st = Command::new("/bin/launchctl").args(["bootstrap", &format!("gui/{}", uid())]).arg(&p).status()?;
    if !st.success() {
        bail!("launchctl could not load the agent");
    }
    println!("Agent installed and running. It starts at login.");
    Ok(())
}

pub fn uninstall() -> Result<()> {
    let _ = Command::new("/bin/launchctl").args(["bootout", &format!("gui/{}/{LABEL}", uid())]).output();
    let p = plist_path()?;
    if p.exists() {
        std::fs::remove_file(p)?;
    }
    println!("Agent removed.");
    Ok(())
}

pub fn status() -> Result<()> {
    let ok = Command::new("/bin/launchctl")
        .args(["print", &format!("gui/{}/{LABEL}", uid())])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    println!("Agent: {}", if ok { "running" } else { "not running (mountie agent install)" });
    Ok(())
}

// ---------- activity ----------

/// pids whose traffic represents this mount: its sshfs plus the (orphaned) ssh
/// process carrying its sftp session, matched by user@host and port.
fn find_pids(c: &Connection, mount_point: &str) -> Option<Vec<u32>> {
    let mut pids = mount::sshfs_pids(mount_point);
    if pids.is_empty() {
        return None;
    }
    pids.extend(mount::ssh_pids(c));
    Some(pids)
}

fn total_bytes(pids: &[u32]) -> Option<u64> {
    let mut cmd = Command::new("/usr/bin/nettop");
    cmd.args(["-P", "-L", "1", "-J", "bytes_in,bytes_out"]);
    for p in pids {
        cmd.args(["-p", &p.to_string()]);
    }
    let out = cmd.output().ok()?;
    let mut sum = 0u64;
    for l in String::from_utf8_lossy(&out.stdout).lines().skip(1) {
        let f: Vec<&str> = l.split(',').collect();
        if f.len() >= 3 {
            sum += f[1].parse::<u64>().unwrap_or(0) + f[2].parse::<u64>().unwrap_or(0);
        }
    }
    Some(sum)
}

// ---------- loop ----------

#[derive(Default)]
struct Track {
    last_bytes: Option<u64>,
    last_busy: Option<Instant>,
    tries: u32,
    gave_up: Option<Instant>,
}

pub fn run() -> Result<()> {
    let tick = std::env::var("MOUNTIE_AGENT_INTERVAL").ok().and_then(|s| s.parse().ok()).unwrap_or(30u64);
    let mut tracks: HashMap<String, Track> = HashMap::new();
    println!("mountie agent started (tick {tick}s)");
    let mut last = std::time::SystemTime::now();
    loop {
        // A big gap between ticks means the Mac slept. Give the network a moment
        // to come back, then start reconnect attempts fresh.
        let gap = last.elapsed().unwrap_or_default();
        if gap > Duration::from_secs(tick * 3 + 10) {
            std::thread::sleep(Duration::from_secs(10));
            for t in tracks.values_mut() {
                t.tries = 0;
                t.gave_up = None;
            }
            if let Ok(store) = Store::load() {
                mount::log_event(&store, "agent: woke from sleep, checking mounts");
            }
        }
        if let Ok(store) = Store::load() {
            step(&store, &mut tracks);
        }
        last = std::time::SystemTime::now();
        std::thread::sleep(Duration::from_secs(tick));
    }
}

fn step(store: &Store, tracks: &mut HashMap<String, Track>) {
    let table = mount::mounted_paths();
    let wanted = state::load(&store.paths).last_active;
    for c in store.list() {
        let st = mount::state_of(store, &c.name, &table);
        let t = tracks.entry(c.name.clone()).or_default();
        match st {
            State::Mounted => {
                t.tries = 0;
                if let Some(mins) = c.idle_minutes {
                    check_idle(store, c, mins, t);
                }
            }
            State::Stale | State::Idle => {
                t.last_bytes = None;
                t.last_busy = None;
                let was_active = wanted.iter().find(|a| a.name == c.name);
                let Some(a) = was_active else { t.tries = 0; continue };
                if !c.auto_reconnect {
                    continue;
                }
                if t.tries >= MAX_RECONNECT_TRIES {
                    // Give up for a while (e.g. Wi-Fi down), then try again.
                    match t.gave_up {
                        None => t.gave_up = Some(Instant::now()),
                        Some(at) if at.elapsed() > Duration::from_secs(300) => {
                            t.tries = 0;
                            t.gave_up = None;
                        }
                        _ => {}
                    }
                    continue;
                }
                t.tries += 1;
                mount::log_event(store, &format!("agent: {} is {:?}, reconnecting (try {})", c.name, st, t.tries));
                if st == State::Stale {
                    let _ = mount::disconnect_as(store, &c.name, "agent-cleanup-stale");
                    // disconnect_as forgets it; keep wanting it
                    state::mark_active(&store.paths, &c.name, a.mode);
                }
                // Background connects never trust a new host key.
                let r = mount::connect(store, c, ConnectOpts { mode: a.mode, authed: false }, &|_| false);
                match r {
                    Ok(_) => t.tries = 0,
                    Err(e) => mount::log_event(store, &format!("agent: reconnect {} failed: {e:#}", c.name)),
                }
            }
        }
    }
}

fn check_idle(store: &Store, c: &Connection, mins: u32, t: &mut Track) {
    let mp = store.paths.mount_point(&c.name).to_string_lossy().to_string();
    // Files open on the mount (editors, players, running copies) mean it is in use,
    // even if reads are served from cache and no network traffic shows up.
    if mount::has_open_files(&mp) {
        t.last_busy = Some(Instant::now());
        return;
    }
    let Some(pids) = find_pids(c, &mp) else { return };
    let Some(bytes) = total_bytes(&pids) else { return };
    let now = Instant::now();
    let busy = match t.last_bytes {
        Some(prev) => bytes.saturating_sub(prev) > ACTIVITY_BYTES,
        None => true,
    };
    t.last_bytes = Some(bytes);
    if busy || t.last_busy.is_none() {
        t.last_busy = Some(now);
        return;
    }
    if now.duration_since(t.last_busy.unwrap()) >= Duration::from_secs(mins as u64 * 60) {
        match mount::disconnect_as(store, &c.name, "idle-disconnect") {
            Ok(_) => {
                t.last_busy = None;
                t.last_bytes = None;
            }
            Err(e) => mount::log_event(store, &format!("agent: idle disconnect {} failed: {e:#}", c.name)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_has_run_command() {
        let x = plist_xml("/bin/mountie", "/tmp/a.log", Some("/tmp/h"));
        assert!(x.contains("<string>agent</string><string>run</string>"));
        assert!(x.contains("MOUNTIE_HOME"));
        assert!(x.contains("KeepAlive"));
    }

    #[test]
    fn plist_without_home_env_and_valid_shape() {
        let x = plist_xml("/usr/local/bin/mountie", "/tmp/a.log", None);
        assert!(!x.contains("MOUNTIE_HOME"));
        assert!(x.contains("<key>RunAtLoad</key><true/>"));
        assert!(x.contains("/usr/local/bin/mountie"));
        assert!(x.trim_start().starts_with("<?xml"));
        assert_eq!(x.matches("<dict>").count(), x.matches("</dict>").count());
    }
}
