//! Secrets live only in the macOS Keychain (service "com.mountie.cli").
//! Account key is "<connection>:<kind>" where kind is "password" or "passphrase".

use anyhow::{Context, Result};
use security_framework::passwords::{
    delete_generic_password, get_generic_password, set_generic_password,
};
use zeroize::Zeroizing;

const SERVICE: &str = "com.mountie.cli";

#[derive(Clone, Copy)]
pub enum Kind {
    Password,
    Passphrase,
}

fn account(name: &str, kind: Kind) -> String {
    match kind {
        Kind::Password => format!("{name}:password"),
        Kind::Passphrase => format!("{name}:passphrase"),
    }
}

pub fn store(name: &str, kind: Kind, secret: &str) -> Result<()> {
    set_generic_password(SERVICE, &account(name, kind), secret.as_bytes())
        .context("failed to save secret to Keychain")
}

pub fn load(name: &str, kind: Kind) -> Result<Option<Zeroizing<String>>> {
    match get_generic_password(SERVICE, &account(name, kind)) {
        Ok(bytes) => {
            let s = String::from_utf8(bytes).context("secret is not valid UTF-8")?;
            Ok(Some(Zeroizing::new(s)))
        }
        // errSecItemNotFound = -25300
        Err(e) if e.code() == -25300 => Ok(None),
        Err(e) => Err(e).context("failed to read secret from Keychain"),
    }
}

pub fn delete(name: &str, kind: Kind) {
    let _ = delete_generic_password(SERVICE, &account(name, kind));
}

pub fn delete_all(name: &str) {
    delete(name, Kind::Password);
    delete(name, Kind::Passphrase);
}
