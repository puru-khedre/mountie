mod agent;
mod auth;
mod cli;
mod config;
mod import;
mod mount;
mod rclone;
mod secrets;
mod state;
mod tui;

use anyhow::Result;
use clap::{Parser, Subcommand};
use config::Store;

#[derive(Parser)]
#[command(name = "mountie", version, about = "Mount your SFTP servers in Finder, securely")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Add a new connection (guided)
    Add,
    /// Edit a connection
    Edit { name: String },
    /// Delete a connection and its saved credentials
    Rm {
        name: String,
        #[arg(short, long)]
        yes: bool,
    },
    /// List connections and their status
    Ls,
    /// Connect (mount) a server. Read-only unless --rw
    Connect {
        name: Option<String>,
        /// Mount read/write
        #[arg(long, conflicts_with = "ro")]
        rw: bool,
        /// Force read-only
        #[arg(long)]
        ro: bool,
    },
    /// Disconnect (unmount) a server
    Disconnect {
        name: Option<String>,
        #[arg(long)]
        all: bool,
        /// Disconnect even if busy (writable mounts may lose unsaved writes)
        #[arg(long)]
        force: bool,
    },
    /// Open a connected server in Finder
    Open { name: String },
    /// Check reachability and host key of a connection
    Test { name: String },
    /// Check macFUSE, sshfs and authentication setup
    Doctor,
    /// Background agent: idle disconnect and auto-reconnect
    Agent {
        #[command(subcommand)]
        action: AgentCmd,
    },
    /// Show recent activity
    Log {
        #[arg(short, default_value_t = 30)]
        n: usize,
    },
    /// Reconnect everything that was active before (e.g. after restart)
    Up,
    /// Import SFTP sites from FileZilla (sitemanager.xml)
    Import { path: Option<String> },
}

#[derive(Subcommand)]
enum AgentCmd {
    /// Install and start the launchd agent (runs at login)
    Install,
    /// Stop and remove the agent
    Uninstall,
    /// Is the agent running?
    Status,
    /// Run the agent loop in the foreground (used by launchd)
    Run,
}

/// ssh calls this binary as SSH_ASKPASS to fetch a key passphrase from Keychain.
fn askpass_mode() -> bool {
    let Some(name) = std::env::var_os("MOUNTIE_ASKPASS_FOR") else {
        return false;
    };
    let kind = match std::env::var("MOUNTIE_ASKPASS_KIND").as_deref() {
        Ok("password") => secrets::Kind::Password,
        _ => secrets::Kind::Passphrase,
    };
    if let Ok(Some(p)) = secrets::load(&name.to_string_lossy(), kind) {
        println!("{}", p.as_str());
    }
    true
}

fn main() {
    if askpass_mode() {
        return;
    }
    if let Err(e) = run() {
        eprintln!("{}error:{} {e:#}", cli::RED, cli::RESET);
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args = Cli::parse();
    let mut store = Store::load()?;
    match args.cmd {
        None => tui::run(&mut store),
        Some(Cmd::Add) => cli::add(&mut store),
        Some(Cmd::Edit { name }) => cli::edit(&mut store, &name),
        Some(Cmd::Rm { name, yes }) => cli::remove(&mut store, &name, yes),
        Some(Cmd::Ls) => {
            cli::list(&store);
            Ok(())
        }
        Some(Cmd::Connect { name, rw, ro }) => {
            let n = match name {
                Some(n) => n,
                None => cli::pick(&store, "connect")?,
            };
            cli::connect(&store, &n, rw, ro)
        }
        Some(Cmd::Disconnect { name, all, force }) => {
            mount::FORCE.store(force, std::sync::atomic::Ordering::Relaxed);
            let n = match (&name, all) {
                (None, false) => Some(cli::pick(&store, "disconnect")?),
                _ => name,
            };
            cli::disconnect(&store, n.as_deref(), all)
        }
        Some(Cmd::Open { name }) => cli::open(&store, &name),
        Some(Cmd::Test { name }) => cli::test(&store, &name),
        Some(Cmd::Doctor) => cli::doctor(&store),
        Some(Cmd::Agent { action }) => match action {
            AgentCmd::Install => agent::install(&store),
            AgentCmd::Uninstall => agent::uninstall(),
            AgentCmd::Status => agent::status(),
            AgentCmd::Run => agent::run(),
        },
        Some(Cmd::Log { n }) => cli::log(&store, n),
        Some(Cmd::Up) => cli::up(&store),
        Some(Cmd::Import { path }) => import::run(&mut store, path),
    }
}
