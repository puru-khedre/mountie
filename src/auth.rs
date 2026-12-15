//! Touch ID gate (LocalAuthentication). Falls back to the Mac login password
//! when Touch ID is unavailable. Set MOUNTIE_SKIP_AUTH=1 only for automated tests.

use anyhow::{Result, bail};
use block2::RcBlock;
use objc2::runtime::Bool;
use objc2_foundation::{NSError, NSString};
use objc2_local_authentication::{LAContext, LAPolicy};
use std::sync::mpsc;
use std::time::Duration;

pub fn authenticate(reason: &str) -> Result<()> {
    if std::env::var_os("MOUNTIE_SKIP_AUTH").is_some() {
        return Ok(());
    }
    unsafe {
        let ctx = LAContext::new();
        // DeviceOwnerAuthentication = Touch ID, or the account password as fallback.
        let policy = LAPolicy::DeviceOwnerAuthentication;
        if ctx.canEvaluatePolicy_error(policy).is_err() {
            bail!("this Mac cannot authenticate the owner (no Touch ID or login password set)");
        }
        let (tx, rx) = mpsc::channel::<std::result::Result<(), String>>();
        let reply = RcBlock::new(move |ok: Bool, err: *mut NSError| {
            if ok.as_bool() {
                let _ = tx.send(Ok(()));
            } else {
                let msg = if err.is_null() {
                    "authentication failed".to_string()
                } else {
                    (*err).localizedDescription().to_string()
                };
                let _ = tx.send(Err(msg));
            }
        });
        let reason = NSString::from_str(reason);
        ctx.evaluatePolicy_localizedReason_reply(policy, &reason, &reply);
        match rx.recv_timeout(Duration::from_secs(120)) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(m)) => bail!("authentication denied: {m}"),
            Err(_) => bail!("authentication timed out"),
        }
    }
}
