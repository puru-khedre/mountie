//! Import SFTP sites from a FileZilla sitemanager.xml. Passwords go to the Keychain.

use crate::config::{AuthKind, Connection, Mode, Store, validate_name};
use crate::secrets::{self, Kind};
use anyhow::{Context, Result};
use base64::Engine;
use std::path::PathBuf;

pub struct Site {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub pass: Option<String>,
    pub keyfile: Option<String>,
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

/// Text of the first <tag ...>text</tag>, plus its raw attribute string.
fn tag<'a>(block: &'a str, name: &str) -> Option<(&'a str, &'a str)> {
    let open = format!("<{name}");
    let start = block.find(&open)?;
    let after = &block[start + open.len()..];
    let gt = after.find('>')?;
    let (attrs, rest) = (&after[..gt], &after[gt + 1..]);
    let end = rest.find(&format!("</{name}>"))?;
    Some((attrs, &rest[..end]))
}

pub fn parse(xml: &str) -> Vec<Site> {
    let mut out = vec![];
    for block in xml.split("<Server>").skip(1) {
        let block = block.split("</Server>").next().unwrap_or(block);
        // Protocol 1 = SFTP
        if tag(block, "Protocol").map(|t| t.1.trim()) != Some("1") {
            continue;
        }
        let get = |n: &str| tag(block, n).map(|t| unescape(t.1.trim())).filter(|s| !s.is_empty());
        let (Some(host), Some(user)) = (get("Host"), get("User")) else { continue };
        let pass = tag(block, "Pass").and_then(|(attrs, v)| {
            let v = v.trim();
            if v.is_empty() {
                return None;
            }
            if attrs.contains("base64") {
                let b = base64::engine::general_purpose::STANDARD.decode(v).ok()?;
                String::from_utf8(b).ok()
            } else {
                Some(unescape(v))
            }
        });
        out.push(Site {
            name: get("Name").unwrap_or_else(|| host.clone()),
            port: get("Port").and_then(|p| p.parse().ok()).unwrap_or(22),
            host,
            user,
            pass,
            keyfile: get("Keyfile"),
        });
    }
    out
}

pub fn sanitize(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .collect();
    s.trim_matches(|c| c == '-' || c == '.').to_string()
}

pub fn run(store: &mut Store, path: Option<String>) -> Result<()> {
    let p = match path {
        Some(p) => PathBuf::from(p),
        None => dirs::home_dir().context("no home dir")?.join(".config/filezilla/sitemanager.xml"),
    };
    let xml = std::fs::read_to_string(&p).with_context(|| format!("cannot read {}", p.display()))?;
    let sites = parse(&xml);
    if sites.is_empty() {
        println!("No SFTP sites found in {}", p.display());
        return Ok(());
    }
    let (mut added, mut skipped) = (0, 0);
    for s in sites {
        let name = sanitize(&s.name);
        if validate_name(&name).is_err() || store.get(&name).is_some() {
            println!("skip  {} (invalid or already exists)", s.name);
            skipped += 1;
            continue;
        }
        let auth = if s.keyfile.is_some() { AuthKind::Key } else { AuthKind::Password };
        store.add(Connection {
            name: name.clone(),
            host: s.host,
            user: s.user,
            port: s.port,
            auth,
            key_path: s.keyfile,
            remote_dir: "/".into(),
            default_mode: Mode::Ro,
            tag: None,
            note: Some("imported from FileZilla".into()),
            jump_host: None,
            auto_reconnect: false,
            idle_minutes: None,
        })?;
        if let (AuthKind::Password, Some(pw)) = (auth, s.pass) {
            secrets::store(&name, Kind::Password, &pw)?;
        }
        println!("added {name}");
        added += 1;
    }
    println!("\nImported {added}, skipped {skipped}. Passwords were saved to the Keychain, not to disk.");
    println!("You can now delete the plaintext FileZilla file if you no longer need it.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_filezilla_sites() {
        let xml = r#"<FileZilla3><Servers>
<Server><Host>a.example.com</Host><Port>2200</Port><Protocol>1</Protocol><User>bob</User><Pass encoding="base64">c2VjcmV0</Pass><Name>Prod &amp; Co</Name></Server>
<Server><Host>ftp.example.com</Host><Protocol>0</Protocol><User>x</User><Name>plain ftp</Name></Server>
</Servers></FileZilla3>"#;
        let s = parse(xml);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].host, "a.example.com");
        assert_eq!(s[0].port, 2200);
        assert_eq!(s[0].pass.as_deref(), Some("secret"));
        assert_eq!(s[0].name, "Prod & Co");
        assert_eq!(sanitize(&s[0].name), "Prod---Co");
    }

    #[test]
    fn sanitize_edge_cases() {
        assert_eq!(sanitize("my server"), "my-server");
        assert_eq!(sanitize("../../etc"), "etc");
        assert_eq!(sanitize("-.x.-"), "x");
        assert_eq!(sanitize("ok_name-1"), "ok_name-1");
        assert!(validate_ok(&sanitize("Prod & Co")));
    }

    fn validate_ok(n: &str) -> bool {
        crate::config::validate_name(n).is_ok()
    }

    #[test]
    fn skips_non_sftp_and_incomplete_sites() {
        let xml = r#"<Servers>
<Server><Host>ftp.x</Host><Protocol>0</Protocol><User>u</User><Name>ftp</Name></Server>
<Server><Protocol>1</Protocol><User>u</User><Name>no host</Name></Server>
<Server><Host>ok.example</Host><Protocol>1</Protocol><User>u</User><Name>good</Name></Server>
</Servers>"#;
        let s = parse(xml);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].name, "good");
        assert_eq!(s[0].port, 22, "default port");
        assert!(s[0].pass.is_none());
    }

    #[test]
    fn empty_input_gives_no_sites() {
        assert!(parse("").is_empty());
        assert!(parse("<FileZilla3></FileZilla3>").is_empty());
    }
}
