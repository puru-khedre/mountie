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
