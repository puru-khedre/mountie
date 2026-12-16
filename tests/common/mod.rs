#![allow(dead_code)]
//! Helpers shared by the integration tests: a temp MOUNTIE_HOME and a way to run the binary.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub struct Home {
    pub root: PathBuf,
}

impl Home {
    pub fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("mountie-it-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        // canonical: the macOS mount table shows /private/var/..., not /var/...
        let root = std::fs::canonicalize(&root).unwrap();
        Home { root }
    }

    pub fn meta(&self) -> PathBuf {
        self.root.join(".mountie")
    }

    /// Write connections.json directly (the `add` command is interactive).
    pub fn seed(&self, json: &str) {
        std::fs::create_dir_all(self.meta()).unwrap();
        std::fs::write(self.meta().join("connections.json"), json).unwrap();
    }

    pub fn run(&self, args: &[&str]) -> Out {
        let o = Command::new(env!("CARGO_BIN_EXE_mountie"))
            .args(args)
            .env("MOUNTIE_HOME", &self.root)
            .env("MOUNTIE_SKIP_AUTH", "1")
            .env("NO_COLOR", "1")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run mountie");
        Out(o)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

pub struct Out(pub Output);

impl Out {
    pub fn ok(&self) -> bool {
        self.0.status.success()
    }
    pub fn stdout(&self) -> String {
        String::from_utf8_lossy(&self.0.stdout).into_owned()
    }
    pub fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.0.stderr).into_owned()
    }
    pub fn all(&self) -> String {
        format!("{}{}", self.stdout(), self.stderr())
    }
}

pub fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}
