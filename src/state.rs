//! Remembers which connections were active, so `mountie up` can restore them
//! after a restart. Non-secret, stored in ~/Mountie/.mountie/state.json.

use crate::config::{Mode, Paths};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
pub struct Active {
    pub name: String,
    pub mode: Mode,
}

#[derive(Serialize, Deserialize, Default, Debug)]
pub struct State {
    #[serde(default)]
    pub last_active: Vec<Active>,
}

fn file(p: &Paths) -> std::path::PathBuf {
    p.meta.join("state.json")
}

pub fn load(p: &Paths) -> State {
    fs::read_to_string(file(p))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save(p: &Paths, s: &State) -> Result<()> {
    let f = file(p);
    fs::write(&f, serde_json::to_string_pretty(s)?)?;
    fs::set_permissions(&f, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

pub fn mark_active(p: &Paths, name: &str, mode: Mode) {
    let mut s = load(p);
    s.last_active.retain(|a| a.name != name);
    s.last_active.push(Active { name: name.to_string(), mode });
    let _ = save(p, &s);
}

pub fn mark_inactive(p: &Paths, name: &str) {
    let mut s = load(p);
    s.last_active.retain(|a| a.name != name);
    let _ = save(p, &s);
}

pub fn forget(p: &Paths, name: &str) {
    mark_inactive(p, name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> Paths {
        let root = std::env::temp_dir().join(format!("mountie-st-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let p = Paths { meta: root.join(".mountie"), root };
        p.ensure().unwrap();
        p
    }

    #[test]
    fn empty_when_no_file_or_garbage() {
        let p = tmp("none");
        assert!(load(&p).last_active.is_empty());
        fs::write(file(&p), "garbage").unwrap();
        assert!(load(&p).last_active.is_empty());
        let _ = fs::remove_dir_all(&p.root);
    }

    #[test]
    fn mark_active_replaces_and_inactive_removes() {
        let p = tmp("mark");
        mark_active(&p, "a", Mode::Ro);
        mark_active(&p, "b", Mode::Rw);
        mark_active(&p, "a", Mode::Rw); // mode change replaces, no duplicate
        let s = load(&p);
        assert_eq!(s.last_active.len(), 2);
        assert!(s.last_active.contains(&Active { name: "a".into(), mode: Mode::Rw }));
        mark_inactive(&p, "a");
        forget(&p, "b");
        assert!(load(&p).last_active.is_empty());
        let _ = fs::remove_dir_all(&p.root);
    }

    #[test]
    fn state_file_is_private() {
        let p = tmp("perm");
        mark_active(&p, "a", Mode::Ro);
        let mode = fs::metadata(file(&p)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(&p.root);
    }
}
