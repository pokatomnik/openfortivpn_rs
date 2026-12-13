//! Terminal UI front end.

pub mod app;
pub mod form;
pub mod ui;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use ratatui::crossterm::event::{self, Event};

use crate::error::{OpenfortivpnError, Result};
use crate::events;
use crate::logger;
use crate::store::Store;
use crate::user_input;

use app::{App, SecretRequest};

const TICK: Duration = Duration::from_millis(100);

/// Runs the TUI until the user quits. Blocks.
pub fn run(store: Store, initial_profile: Option<String>) -> Result<()> {
    let external_quit = Arc::new(AtomicBool::new(false));
    {
        let flag = external_quit.clone();
        ctrlc::set_handler(move || flag.store(true, Ordering::SeqCst)).map_err(|err| {
            OpenfortivpnError::Network(format!("failed to install signal handler: {err}"))
        })?;
    }

    let mut app = App::new(store, initial_profile);
    logger::init(false, app.settings.log_verbosity);

    let (event_tx, event_rx) = mpsc::channel();
    events::set_sender(Some(event_tx));
    let (secret_tx, secret_rx) = mpsc::channel::<SecretRequest>();
    user_input::set_secret_handler(Some(Arc::new(move |hint, prompt| {
        let (reply_tx, reply_rx) = mpsc::channel();
        secret_tx
            .send(SecretRequest {
                hint: hint.to_owned(),
                prompt: prompt.to_owned(),
                reply: reply_tx,
            })
            .map_err(|_| OpenfortivpnError::Auth("user interface is gone".to_owned()))?;
        match reply_rx.recv() {
            Ok(Ok(secret)) => Ok(secret),
            Ok(Err(message)) => Err(OpenfortivpnError::Auth(message)),
            Err(_) => Err(OpenfortivpnError::Auth("input cancelled".to_owned())),
        }
    })));

    let mut terminal = ratatui::init();
    let result = event_loop(
        &mut terminal,
        &mut app,
        &event_rx,
        &secret_rx,
        &external_quit,
    );
    ratatui::restore();

    user_input::set_secret_handler(None);
    events::set_sender(None);
    result
}

fn event_loop(
    terminal: &mut ratatui::DefaultTerminal,
    app: &mut App,
    event_rx: &mpsc::Receiver<events::VpnEvent>,
    secret_rx: &mpsc::Receiver<SecretRequest>,
    external_quit: &AtomicBool,
) -> Result<()> {
    while !app.should_quit {
        if external_quit.load(Ordering::SeqCst) && !app.quitting {
            app.begin_quit();
        }
        while let Ok(vpn_event) = event_rx.try_recv() {
            app.on_vpn_event(vpn_event);
        }
        while let Ok(request) = secret_rx.try_recv() {
            app.on_secret_request(request);
        }
        app.on_tick();
        terminal.draw(|frame| ui::draw(frame, app))?;

        if event::poll(TICK)? {
            if let Event::Key(key) = event::read()? {
                app.on_key(key);
            }
        }
    }
    Ok(())
}
