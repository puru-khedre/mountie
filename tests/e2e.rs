//! End-to-end test: a throwaway sshd on 127.0.0.1, a real rclone NFS mount, real files.
//! Needs rclone (Homebrew) and macOS, so it is `#[ignore]`d by default:
//!
//!     cargo test --test e2e -- --ignored --nocapture
//!
//! Everything lives in a temp dir (including a fake $HOME, so ~/.ssh/known_hosts is untouched).

mod common;
use std::path::Path;
use std::process::{Child, Command, Stdio};

struct Sshd(Child);
impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn sh(cmd: &str, args: &[&str]) -> bool {
    Command::new(cmd).args(args).stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn start_sshd(dir: &Path, port: u16) -> Sshd {
    let key = |n: &str| dir.join(n).to_string_lossy().into_owned();
    assert!(sh("ssh-keygen", &["-q", "-t", "ed25519", "-N", "", "-f", &key("host")]));
    assert!(sh("ssh-keygen", &["-q", "-t", "ed25519", "-N", "", "-f", &key("client")]));
    std::fs::copy(dir.join("client.pub"), dir.join("authorized_keys")).unwrap();
    let cfg = format!(
        "Port {port}\nListenAddress 127.0.0.1\nHostKey {h}\nAuthorizedKeysFile {a}\nPasswordAuthentication no\n\
         KbdInteractiveAuthentication no\nPubkeyAuthentication yes\nUsePAM no\nStrictModes no\nPidFile {p}\n\
         Subsystem sftp /usr/libexec/sftp-server\n",
        h = key("host"),
        a = key("authorized_keys"),
        p = key("sshd.pid")
    );
    std::fs::write(dir.join("sshd_config"), cfg).unwrap();
    let child = Command::new("/usr/sbin/sshd")
        .args(["-D", "-e", "-f", &key("sshd_config")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start sshd");
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return Sshd(child);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("sshd did not start");
}

#[test]
#[ignore = "needs macOS + rclone; run with --ignored"]
fn mount_read_only_then_read_write_then_disconnect() {
    assert!(sh("rclone", &["version"]), "rclone must be installed");
    let h = common::Home::new("e2e");
    let work = h.root.join("work");
    let remote = work.join("remote");
    let fake_home = work.join("home");
    std::fs::create_dir_all(remote.join("sub")).unwrap();
    std::fs::create_dir_all(fake_home.join(".ssh")).unwrap();
    std::fs::write(remote.join("hello.txt"), "hello mountie\n").unwrap();
    std::fs::write(remote.join("sub/big.bin"), vec![7u8; 3 * 1024 * 1024]).unwrap();

    let port = free_port();
    let _sshd = start_sshd(&work, port);
    // trust the throwaway host key up front (what the user answers "yes" to on first connect)
    let scan = Command::new("ssh-keyscan").args(["-p", &port.to_string(), "-t", "ed25519", "127.0.0.1"]).output().unwrap();
    std::fs::write(fake_home.join(".ssh/known_hosts"), &scan.stdout).unwrap();

    h.seed(&format!(
        r#"{{"connections":[{{"name":"e2e","host":"127.0.0.1","user":"{user}","port":{port},"auth":"key","key_path":"{key}","remote_dir":"{dir}"}}]}}"#,
        user = std::env::var("USER").unwrap(),
        key = work.join("client").display(),
        dir = remote.display()
    ));

    let run = |args: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_mountie"))
            .args(args)
            .env("MOUNTIE_HOME", &h.root)
            .env("MOUNTIE_SKIP_AUTH", "1")
            .env("HOME", &fake_home)
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        common::Out(o)
    };
    let mp = h.root.join("e2e");
    // always clean up, even when an assertion fails
    struct Cleanup<'a>(&'a dyn Fn(&[&str]) -> common::Out);
    impl Drop for Cleanup<'_> {
        fn drop(&mut self) {
            let _ = (self.0)(&["disconnect", "--all", "--force"]);
        }
    }
    let _guard = Cleanup(&run);

    // ---- read-only ----
    let o = run(&["connect", "e2e"]);
    assert!(o.ok(), "connect failed: {}", o.all());
    assert!(run(&["ls"]).stdout().contains("connected"));
    assert_eq!(std::fs::read_to_string(mp.join("hello.txt")).unwrap(), "hello mountie\n");
    assert_eq!(std::fs::read(mp.join("sub/big.bin")).unwrap(), std::fs::read(remote.join("sub/big.bin")).unwrap());
    assert!(std::fs::write(mp.join("new.txt"), "x").is_err(), "read-only mount must refuse writes");
    assert!(!remote.join("new.txt").exists());
    assert!(run(&["disconnect", "e2e"]).ok());
    assert!(run(&["ls"]).stdout().contains("idle"));

    // ---- read-write: data must be on the server right after disconnect ----
    let o = run(&["connect", "e2e", "--rw"]);
    assert!(o.ok(), "rw connect failed: {}", o.all());
    std::fs::write(mp.join("written.txt"), "from finder\n").unwrap();
    std::fs::write(mp.join("written.bin"), vec![1u8; 2 * 1024 * 1024]).unwrap();
    assert!(run(&["disconnect", "e2e"]).ok());
    assert_eq!(std::fs::read_to_string(remote.join("written.txt")).unwrap(), "from finder\n");
    assert_eq!(std::fs::metadata(remote.join("written.bin")).unwrap().len(), 2 * 1024 * 1024);

    // ---- nothing left behind ----
    let mounts = Command::new("mount").output().unwrap();
    assert!(!String::from_utf8_lossy(&mounts.stdout).contains(&mp.to_string_lossy().into_owned()));
    assert!(!sh("pgrep", &["-f", &format!("mountie:{}", mp.display())]), "no stray rclone");
}
