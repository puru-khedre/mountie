//! Black-box tests of the `mountie` binary. They never touch the network, the Keychain or
//! real mounts: every command here fails or succeeds before a connection is attempted.

mod common;
use common::*;

const TWO: &str = r#"{"connections":[
 {"name":"alpha","host":"a.example.com","user":"bob","port":2200,"tag":"prod","remote_dir":"/logs"},
 {"name":"beta","host":"b.example.com","user":"amy"}
]}"#;

#[test]
fn version_and_help() {
    let h = Home::new("help");
    let v = h.run(&["--version"]);
    assert!(v.ok() && v.stdout().contains("mountie"));
    let help = h.run(&["--help"]);
    for cmd in ["add", "connect", "disconnect", "ls", "open", "doctor", "agent", "import", "up"] {
        assert!(help.stdout().contains(cmd), "help mentions {cmd}");
    }
}

#[test]
fn ls_on_fresh_home_says_no_connections_and_creates_private_dirs() {
    let h = Home::new("fresh");
    let o = h.run(&["ls"]);
    assert!(o.ok());
    assert!(o.stdout().contains("No connections yet"));
    assert_eq!(mode(&h.meta()), 0o700, "metadata dir is private");
}

#[test]
fn ls_lists_seeded_connections() {
    let h = Home::new("ls");
    h.seed(TWO);
    let o = h.run(&["ls"]);
    assert!(o.ok(), "{}", o.all());
    let out = o.stdout();
    for want in ["alpha", "bob@a.example.com", "prod", "/logs", "beta", "amy@b.example.com", "idle"] {
        assert!(out.contains(want), "ls output has {want}:\n{out}");
    }
}

#[test]
fn unknown_connection_is_a_clear_error() {
    let h = Home::new("unknown");
    h.seed(TWO);
    for args in [&["connect", "nope"][..], &["open", "nope"], &["test", "nope"], &["edit", "nope"]] {
        let o = h.run(args);
        assert!(!o.ok(), "{args:?} should fail");
        assert!(o.stderr().to_lowercase().contains("nope"), "{args:?}: {}", o.all());
    }
}

#[test]
fn disconnect_of_idle_connection_is_harmless() {
    let h = Home::new("disc");
    h.seed(TWO);
    let o = h.run(&["disconnect", "alpha"]);
    assert!(!o.ok() || o.all().to_lowercase().contains("not connected"));
    assert!(h.run(&["ls"]).stdout().contains("idle"), "state unchanged");
}

#[test]
fn rm_with_yes_removes_only_that_connection() {
    let h = Home::new("rm");
    h.seed(TWO);
    let o = h.run(&["rm", "alpha", "--yes"]);
    assert!(o.ok(), "{}", o.all());
    let out = h.run(&["ls"]).stdout();
    assert!(!out.contains("alpha") && out.contains("beta"), "{out}");
    assert_eq!(mode(&h.meta().join("connections.json")), 0o600);
}

#[test]
fn rm_without_confirmation_keeps_data() {
    let h = Home::new("rm-no");
    h.seed(TWO);
    let o = h.run(&["rm", "alpha"]); // stdin is closed, so the prompt is answered "no"
    assert!(h.run(&["ls"]).stdout().contains("alpha"), "still there: {}", o.all());
}

#[test]
fn corrupt_config_fails_loudly_and_is_not_overwritten() {
    let h = Home::new("corrupt");
    h.seed("{ definitely not json");
    let o = h.run(&["ls"]);
    assert!(!o.ok());
    assert!(o.stderr().contains("corrupt config"), "{}", o.all());
    let after = std::fs::read_to_string(h.meta().join("connections.json")).unwrap();
    assert_eq!(after, "{ definitely not json");
}

#[test]
fn log_empty_and_with_entries() {
    let h = Home::new("log");
    h.seed(TWO);
    assert!(h.run(&["log"]).stdout().contains("No activity yet"));
    std::fs::write(h.meta().join("activity.log"), "l1\nl2\nl3\nl4\n").unwrap();
    let o = h.run(&["log", "-n", "2"]);
    assert_eq!(o.stdout().trim(), "l3\nl4");
}

#[test]
fn disconnect_all_with_nothing_mounted_succeeds() {
    let h = Home::new("disc-all");
    h.seed(TWO);
    let o = h.run(&["disconnect", "--all"]);
    assert!(o.ok(), "{}", o.all());
}

#[test]
fn connect_rejects_rw_and_ro_together() {
    let h = Home::new("flags");
    h.seed(TWO);
    let o = h.run(&["connect", "alpha", "--rw", "--ro"]);
    assert!(!o.ok());
    assert!(o.stderr().contains("cannot be used with"), "{}", o.all());
}

#[test]
fn import_of_missing_file_errors() {
    let h = Home::new("imp");
    let o = h.run(&["import", "/definitely/not/here.xml"]);
    assert!(!o.ok());
}
