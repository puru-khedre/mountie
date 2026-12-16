//! Connection metadata + the ~/Mountie home layout.
//! Only non-secret data lives here; passwords/passphrases go to the Keychain.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum AuthKind {
    #[default]
    Password,
    Key,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Ro,
    Rw,
}

impl Mode {
    pub fn label(self) -> &'static str {
        match self {
            Mode::Ro => "RO",
            Mode::Rw => "RW",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Connection {
    pub name: String,
    pub host: String,
    pub user: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub auth: AuthKind,
    /// Path to private key (only for AuthKind::Key).
    #[serde(default)]
    pub key_path: Option<String>,
    /// Remote directory to mount.
    #[serde(default = "default_remote")]
    pub remote_dir: String,
    #[serde(default)]
    pub default_mode: Mode,
    /// e.g. prod / staging / uat / dev
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    /// Bastion, e.g. "user@bastion.example.com:22" (key/agent auth only).
    #[serde(default)]
    pub jump_host: Option<String>,
    /// Background agent remounts this connection if it goes stale.
    #[serde(default)]
    pub auto_reconnect: bool,
    /// Background agent disconnects after this many idle minutes.
    #[serde(default)]
    pub idle_minutes: Option<u32>,
}

fn default_port() -> u16 {
    22
}
fn default_remote() -> String {
    "/".to_string()
}

impl Connection {
    pub fn is_prod(&self) -> bool {
        self.tag
            .as_deref()
            .map(|t| t.eq_ignore_ascii_case("prod") || t.eq_ignore_ascii_case("production"))
            .unwrap_or(false)
    }
}

#[derive(Serialize, Deserialize, Default)]
struct File {
    #[serde(default)]
    connections: Vec<Connection>,
}

/// Resolved paths. `MOUNTIE_HOME` overrides the location (used in tests).
pub struct Paths {
    pub root: PathBuf,
    pub meta: PathBuf,
}

impl Paths {
    pub fn resolve() -> Result<Self> {
        let root = match std::env::var_os("MOUNTIE_HOME") {
            Some(p) => PathBuf::from(p),
            None => dirs::home_dir().context("cannot find home directory")?.join("Mountie"),
        };
        let meta = root.join(".mountie");
        Ok(Self { root, meta })
    }

    pub fn config_file(&self) -> PathBuf {
        self.meta.join("connections.json")
    }
    pub fn log_file(&self) -> PathBuf {
        self.meta.join("activity.log")
    }
    pub fn mount_point(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// Create ~/Mountie and ~/Mountie/.mountie (0700). Safe to call repeatedly.
    pub fn ensure(&self) -> Result<()> {
        fs::create_dir_all(&self.meta)?;
        fs::set_permissions(&self.meta, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
}

pub fn validate_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !ok {
        bail!("name must be 1-64 chars of letters, digits, '-' or '_' (and not start with '.')");
    }
    Ok(())
}

pub struct Store {
    pub paths: Paths,
    conns: Vec<Connection>,
}

impl Store {
    pub fn load() -> Result<Self> {
        Self::load_from(Paths::resolve()?)
    }

    /// Load from explicit paths (tests use a temp dir instead of the environment).
    pub fn load_from(paths: Paths) -> Result<Self> {
        paths.ensure()?;
        let file = paths.config_file();
        let conns = if file.exists() {
            let raw = fs::read_to_string(&file)?;
            serde_json::from_str::<File>(&raw)
                .with_context(|| format!("corrupt config: {}", file.display()))?
                .connections
        } else {
            Vec::new()
        };
        Ok(Self { paths, conns })
    }

    pub fn list(&self) -> &[Connection] {
        &self.conns
    }

    pub fn get(&self, name: &str) -> Option<&Connection> {
        self.conns.iter().find(|c| c.name == name)
    }

    pub fn add(&mut self, c: Connection) -> Result<()> {
        validate_name(&c.name)?;
        if self.get(&c.name).is_some() {
            bail!("connection '{}' already exists", c.name);
        }
        self.conns.push(c);
        self.save()
    }

    pub fn update(&mut self, c: Connection) -> Result<()> {
        let slot = self
            .conns
            .iter_mut()
            .find(|x| x.name == c.name)
            .with_context(|| format!("no connection named '{}'", c.name))?;
        *slot = c;
        self.save()
    }

    pub fn remove(&mut self, name: &str) -> Result<Connection> {
        let idx = self
            .conns
            .iter()
            .position(|c| c.name == name)
            .with_context(|| format!("no connection named '{name}'"))?;
        let c = self.conns.remove(idx);
        self.save()?;
        Ok(c)
    }

    fn save(&self) -> Result<()> {
        let file = self.paths.config_file();
        let json = serde_json::to_string_pretty(&File {
            connections: self.conns.clone(),
        })?;
        // atomic write with 0600
        let tmp = file.with_extension("tmp");
        fs::write(&tmp, json)?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp, &file)?;
        Ok(())
    }

    /// Ensure the visible mount folder exists for a connection.
    pub fn ensure_mount_point(&self, name: &str) -> Result<PathBuf> {
        let p = self.paths.mount_point(name);
        fs::create_dir_all(&p)?;
        Ok(p)
    }

    /// Remove the mount folder only if it is empty (never touches remote data).
    pub fn remove_mount_point_if_empty(&self, name: &str) {
        let p = self.paths.mount_point(name);
        let _ = fs::remove_dir(&p); // fails harmlessly if non-empty or mounted
    }
}

pub fn expand_tilde(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Some(h) = dirs::home_dir() {
            return h.join(rest);
        }
    }
    Path::new(p).to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(validate_name("prod-hotwax").is_ok());
        assert!(validate_name(".hidden").is_err());
        assert!(validate_name("a/b").is_err());
        assert!(validate_name("").is_err());
        assert!(validate_name("../x").is_err());
    }

    #[test]
    fn defaults_are_read_only() {
        assert_eq!(Mode::default(), Mode::Ro);
        let c: Connection =
            serde_json::from_str(r#"{"name":"a","host":"h","user":"u"}"#).unwrap();
        assert_eq!(c.port, 22);
        assert_eq!(c.default_mode, Mode::Ro);
        assert_eq!(c.remote_dir, "/");
    }

    fn tmp(tag: &str) -> Paths {
        let root = std::env::temp_dir().join(format!("mountie-ut-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        Paths { meta: root.join(".mountie"), root }
    }

    fn conn(name: &str) -> Connection {
        serde_json::from_str(&format!(r#"{{"name":"{name}","host":"h","user":"u"}}"#)).unwrap()
    }

    #[test]
    fn store_add_update_remove_persist() {
        let p = tmp("crud");
        let root = p.root.clone();
        let mut s = Store::load_from(Paths { root: p.root.clone(), meta: p.meta.clone() }).unwrap();
        assert!(s.list().is_empty());
        s.add(conn("a")).unwrap();
        s.add(conn("b")).unwrap();
        assert!(s.add(conn("a")).is_err(), "duplicate names are rejected");
        assert!(s.add(conn("../evil")).is_err(), "bad names are rejected");

        let mut b = conn("b");
        b.port = 2200;
        s.update(b).unwrap();
        assert!(s.update(conn("zzz")).is_err());

        // reload from disk
        let s2 = Store::load_from(Paths { root: p.root.clone(), meta: p.meta.clone() }).unwrap();
        assert_eq!(s2.list().len(), 2);
        assert_eq!(s2.get("b").unwrap().port, 2200);

        let mut s3 = s2;
        assert_eq!(s3.remove("a").unwrap().name, "a");
        assert!(s3.remove("a").is_err());
        assert_eq!(s3.list().len(), 1);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn config_files_are_private() {
        let p = tmp("perm");
        let root = p.root.clone();
        let meta = p.meta.clone();
        let mut s = Store::load_from(p).unwrap();
        s.add(conn("a")).unwrap();
        let mode = |f: &Path| fs::metadata(f).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&meta), 0o700);
        assert_eq!(mode(&meta.join("connections.json")), 0o600);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn corrupt_config_is_an_error_not_data_loss() {
        let p = tmp("corrupt");
        let root = p.root.clone();
        p.ensure().unwrap();
        fs::write(p.config_file(), "{ not json").unwrap();
        let err = Store::load_from(Paths { root: p.root.clone(), meta: p.meta.clone() }).err().expect("must fail");
        assert!(err.to_string().contains("corrupt config"));
        assert_eq!(fs::read_to_string(p.config_file()).unwrap(), "{ not json", "file left untouched");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn prod_tag_detection() {
        let mut c = conn("a");
        assert!(!c.is_prod());
        c.tag = Some("PROD".into());
        assert!(c.is_prod());
        c.tag = Some("production".into());
        assert!(c.is_prod());
        c.tag = Some("staging".into());
        assert!(!c.is_prod());
    }

    #[test]
    fn name_length_and_charset() {
        assert!(validate_name(&"a".repeat(64)).is_ok());
        assert!(validate_name(&"a".repeat(65)).is_err());
        assert!(validate_name("with space").is_err());
        assert!(validate_name("ünï").is_err());
        assert!(validate_name("ok_name-1").is_ok());
    }

    #[test]
    fn tilde_expansion() {
        assert_eq!(expand_tilde("/abs/path"), PathBuf::from("/abs/path"));
        assert_eq!(expand_tilde("rel/path"), PathBuf::from("rel/path"));
        let home = dirs::home_dir().unwrap();
        assert_eq!(expand_tilde("~/x/y"), home.join("x/y"));
    }

    #[test]
    fn mount_point_only_removed_when_empty() {
        let p = tmp("mp");
        let root = p.root.clone();
        let s = Store::load_from(p).unwrap();
        let mp = s.ensure_mount_point("x").unwrap();
        fs::write(mp.join("keep.txt"), "data").unwrap();
        s.remove_mount_point_if_empty("x");
        assert!(mp.join("keep.txt").exists(), "never deletes a non-empty folder");
        fs::remove_file(mp.join("keep.txt")).unwrap();
        s.remove_mount_point_if_empty("x");
        assert!(!mp.exists());
        let _ = fs::remove_dir_all(root);
    }
}
