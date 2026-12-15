//! Interactive home screen. Anything needing prompts (add/edit/connect with
//! host-key confirmation) temporarily leaves the TUI and uses the normal terminal.

use crate::cli;
use crate::config::{Mode, Store};
use crate::mount::{self, State};
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::{
    DefaultTerminal, Frame,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap},
};
use std::io::{self, Write};
use std::time::{Duration, Instant};

struct App {
    sel: ListState,
    states: Vec<State>,
    message: Option<(String, bool)>, // (text, is_error)
    refreshed: Instant,
}

impl App {
    fn new(store: &Store) -> Self {
        let mut sel = ListState::default();
        if !store.list().is_empty() {
            sel.select(Some(0));
        }
        let mut a = Self { sel, states: vec![], message: None, refreshed: Instant::now() };
        a.refresh(store);
        a
    }

    fn refresh(&mut self, store: &Store) {
        let table = mount::mounted_paths();
        self.states = store.list().iter().map(|c| mount::state_of(store, &c.name, &table)).collect();
        self.refreshed = Instant::now();
        let n = store.list().len();
        match self.sel.selected() {
            Some(i) if i >= n => self.sel.select(n.checked_sub(1)),
            None if n > 0 => self.sel.select(Some(0)),
            _ => {}
        }
    }

    fn current<'a>(&self, store: &'a Store) -> Option<&'a crate::config::Connection> {
        self.sel.selected().and_then(|i| store.list().get(i))
    }

    fn step(&mut self, store: &Store, delta: i32) {
        let n = store.list().len() as i32;
        if n == 0 {
            return;
        }
        let i = self.sel.selected().unwrap_or(0) as i32;
        self.sel.select(Some((i + delta).rem_euclid(n) as usize));
    }
}

pub fn run(store: &mut Store) -> Result<()> {
    if !atty_stdout() {
        cli::list(store);
        return Ok(());
    }
    let mut terminal = ratatui::init();
    let res = event_loop(&mut terminal, store);
    ratatui::restore();
    res
}

fn atty_stdout() -> bool {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn isatty(fd: i32) -> i32;
    }
    unsafe { isatty(io::stdout().as_raw_fd()) == 1 }
}

fn event_loop(terminal: &mut DefaultTerminal, store: &mut Store) -> Result<()> {
    let mut app = App::new(store);
    loop {
        terminal.draw(|f| draw(f, store, &mut app))?;

        if !event::poll(Duration::from_millis(500))? {
            if app.refreshed.elapsed() > Duration::from_secs(3) {
                app.refresh(store);
            }
            continue;
        }
        let Event::Key(k) = event::read()? else { continue };
        if k.kind != KeyEventKind::Press {
            continue;
        }
        app.message = None;
        let name = app.current(store).map(|c| c.name.clone());
        let state = app.sel.selected().and_then(|i| app.states.get(i).copied());

        match k.code {
            KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
            KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => return Ok(()),
            KeyCode::Down | KeyCode::Char('j') => app.step(store, 1),
            KeyCode::Up | KeyCode::Char('k') => app.step(store, -1),
            KeyCode::Char('r') => app.refresh(store),
            KeyCode::Char('n') => {
                let _ = suspended(terminal, |_| cli::add(store))?;
                *store = Store::load()?;
                app.refresh(store);
            }
            KeyCode::Char('e') => {
                if let Some(n) = name {
                    let _ = suspended(terminal, |_| cli::edit(store, &n))?;
                    *store = Store::load()?;
                    app.refresh(store);
                }
            }
            KeyCode::Char('x') => {
                if let Some(n) = name {
                    let _ = suspended(terminal, |_| cli::remove(store, &n, false))?;
                    *store = Store::load()?;
                    app.refresh(store);
                }
            }
            // Enter: toggle. c: connect (default mode). w: connect read/write.
            KeyCode::Enter | KeyCode::Char('c') | KeyCode::Char('w') | KeyCode::Char('d') => {
                let Some(n) = name else { continue };
                let connected = state != Some(State::Idle);
                let want_rw = k.code == KeyCode::Char('w');
                if k.code == KeyCode::Char('d') || (k.code == KeyCode::Enter && connected) {
                    match mount::disconnect(store, &n) {
                        Ok(_) => app.message = Some((format!("Disconnected {n}"), false)),
                        Err(e) => app.message = Some((format!("{e:#}"), true)),
                    }
                } else if !connected {
                    let r = suspended(terminal, |_| cli::connect(store, &n, want_rw, false))?;
                    app.message = Some(match r {
                        Ok(_) => (format!("Connected {n}"), false),
                        Err(e) => (format!("{e:#}"), true),
                    });
                }
                app.refresh(store);
            }
            KeyCode::Char('o') => {
                if let Some(n) = name {
                    if let Err(e) = cli::open(store, &n) {
                        app.message = Some((format!("{e:#}"), true));
                    }
                }
            }
            KeyCode::Char('t') => {
                if let Some(n) = name {
                    let _ = suspended(terminal, |_| cli::test(store, &n))?;
                }
            }
            _ => {}
        }
    }
}

/// Leave the TUI, run `f` in the normal terminal, wait for Enter, then restore.
/// Returns f's result without aborting the TUI on failure.
fn suspended<T>(
    terminal: &mut DefaultTerminal,
    f: impl FnOnce(()) -> Result<T>,
) -> Result<Result<T>> {
    ratatui::restore();
    println!();
    let r = f(());
    if let Err(e) = &r {
        eprintln!("{}error:{} {e:#}", cli::RED, cli::RESET);
    }
    print!("\n{}Press Enter to return...{}", cli::DIM, cli::RESET);
    io::stdout().flush()?;
    let mut s = String::new();
    io::stdin().read_line(&mut s)?;
    *terminal = ratatui::init();
    Ok(r)
}

fn draw(f: &mut Frame, store: &Store, app: &mut App) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(5), Constraint::Length(5), Constraint::Length(3)])
        .split(f.area());

    let connected = app.states.iter().filter(|s| **s != State::Idle).count();
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" Mountie ", Style::new().bold().black().on_cyan()),
            Span::raw(format!("  {} connections · {} active", store.list().len(), connected)),
        ]))
        .block(Block::default().borders(Borders::BOTTOM)),
        rows[0],
    );

    if store.list().is_empty() {
        f.render_widget(
            Paragraph::new("\n  No connections yet.\n\n  Press n to add your first server.")
                .block(Block::default().borders(Borders::NONE)),
            rows[1],
        );
    } else {
        let items: Vec<ListItem> = store
            .list()
            .iter()
            .zip(&app.states)
            .map(|(c, st)| {
                let (dot, color) = match st {
                    State::Mounted => ("●", Color::Green),
                    State::Stale => ("●", Color::Yellow),
                    State::Idle => ("○", Color::DarkGray),
                };
                let label = match st {
                    State::Mounted => "connected",
                    State::Stale => "stale",
                    State::Idle => "idle",
                };
                let mut spans = vec![
                    Span::styled(format!(" {dot} "), Style::new().fg(color)),
                    Span::styled(format!("{:<20}", c.name), Style::new().bold()),
                    Span::styled(format!("{:<11}", label), Style::new().fg(color)),
                    Span::raw(format!("{:<34}", format!("{}@{}", c.user, c.host))),
                ];
                if let Some(t) = &c.tag {
                    let col = if c.is_prod() { Color::Red } else { Color::Blue };
                    spans.push(Span::styled(format!(" {t} "), Style::new().fg(col).add_modifier(Modifier::REVERSED)));
                }
                ListItem::new(Line::from(spans))
            })
            .collect();
        let list = List::new(items)
            .highlight_style(Style::new().bg(Color::Rgb(40, 44, 52)).add_modifier(Modifier::BOLD))
            .highlight_symbol("▶");
        f.render_stateful_widget(list, rows[1], &mut app.sel);
    }

    // details
    let detail = match app.current(store) {
        Some(c) => {
            let mode = if c.default_mode == Mode::Rw { "read/write" } else { "read-only" };
            let auth = match c.auth {
                crate::config::AuthKind::Password => "password (Keychain)".to_string(),
                crate::config::AuthKind::Key => format!("key {}", c.key_path.clone().unwrap_or_default()),
            };
            vec![
                Line::from(format!(" Folder  {}", store.paths.mount_point(&c.name).display())),
                Line::from(format!(" Remote  {}:{}  ·  port {}", c.host, c.remote_dir, c.port)),
                Line::from(format!(" Auth    {auth}  ·  default {mode}")),
            ]
        }
        None => vec![],
    };
    f.render_widget(
        Paragraph::new(detail).block(Block::default().borders(Borders::TOP).title(" Details ")).wrap(Wrap { trim: true }),
        rows[2],
    );

    // footer: message or key help
    let footer = match &app.message {
        Some((m, true)) => Line::from(Span::styled(format!(" ✗ {m}"), Style::new().red())),
        Some((m, false)) => Line::from(Span::styled(format!(" ✓ {m}"), Style::new().green())),
        None => Line::from(Span::styled(
            " ↑↓ move · Enter connect/disconnect · w connect read/write · o Finder · n new · e edit · x delete · t test · q quit",
            Style::new().dim(),
        )),
    };
    f.render_widget(Paragraph::new(footer).block(Block::default().borders(Borders::TOP)).wrap(Wrap { trim: true }), rows[3]);
}
