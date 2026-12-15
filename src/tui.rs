use crate::config::Store;
use anyhow::Result;

pub fn run(store: &mut Store) -> Result<()> {
    crate::cli::list(store);
    Ok(())
}
