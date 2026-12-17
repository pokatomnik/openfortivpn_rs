//! Rendering of the TUI.

use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;

use crate::events::{self, ConnState};
use crate::tui::app::{App, Modal, Screen};
use crate::tui::form::{Form, Kind};

pub fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();
    match &app.screen {
        Screen::Dashboard => draw_dashboard(frame, app, area),
        Screen::Profile(form, _) => draw_form(frame, form, area),
        Screen::Settings(form) => draw_form(frame, form, area),
    }
    if let Some(modal) = &app.modal {
        draw_modal(frame, modal, area);
    }
}

// ----- dashboard ------------------------------------------------------------

fn draw_dashboard(frame: &mut Frame, app: &App, area: Rect) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(5), Constraint::Length(1)])
        .split(area);
    let columns = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(30), Constraint::Min(30)])
        .split(rows[0]);
    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(12), Constraint::Min(4)])
        .split(columns[1]);

    draw_profiles(frame, app, columns[0]);
    draw_status(frame, app, right[0]);
    draw_logs(frame, app, right[1]);
    frame.render_widget(
        Paragraph::new(hints_line(app)).style(Style::default().fg(Color::DarkGray)),
        rows[1],
    );
}

fn hints_line(app: &App) -> String {
    if app.quitting {
        return " Disconnecting, please wait...".to_owned();
    }
    let hints = String::from(
        " ? help  q quit  Enter connect  d disconnect  r reconnect  t cookie  n new  e edit  x del  a add  s settings  l log",
    );
    hints
}

fn draw_profiles(frame: &mut Frame, app: &App, area: Rect) {
    let items: Vec<ListItem> = app
        .profiles
        .iter()
        .map(|entry| {
            let active = app.conn.is_some() && app.active_profile.as_deref() == Some(&entry.name);
            let marker = if active { "● " } else { "  " };
            let mut spans = vec![Span::raw(marker), Span::raw(entry.name.clone())];
            if entry.external {
                spans.push(Span::styled(" ↗", Style::default().fg(Color::DarkGray)));
            }
            let style = match &entry.config {
                Err(_) => Style::default().fg(Color::Red),
                Ok(_) if active => Style::default().fg(Color::Green),
                Ok(_) => Style::default(),
            };
            ListItem::new(Line::from(spans)).style(style)
        })
        .collect();
    let profile_focused = !app.log_focused;
    let block = Block::default()
        .borders(Borders::ALL)
        .title(if profile_focused {
            " Connections [focus] "
        } else {
            " Connections "
        })
        .border_style(if profile_focused {
            Style::default().fg(Color::Cyan)
        } else {
            Style::default()
        });
    if items.is_empty() {
        frame.render_widget(
            Paragraph::new("No connections.\nPress 'n' to create one.")
                .block(block)
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    }
    let list = List::new(items)
        .block(block)
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
    let mut state = ListState::default().with_selected(Some(app.selected));
    frame.render_stateful_widget(list, area, &mut state);
}

pub fn state_label(state: &ConnState) -> (&'static str, Color) {
    match state {
        ConnState::Idle => ("Disconnected", Color::DarkGray),
        ConnState::Preparing => ("Preparing", Color::Yellow),
        ConnState::WaitingSaml => ("Waiting for SAML login", Color::Yellow),
        ConnState::Authenticating => ("Authenticating", Color::Yellow),
        ConnState::Negotiating => ("Negotiating PPP", Color::Yellow),
        ConnState::Connected => ("Connected", Color::Green),
        ConnState::Disconnecting => ("Disconnecting", Color::Yellow),
    }
}

pub fn format_duration(secs: u64) -> String {
    format!("{:02}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60)
}

fn draw_status(frame: &mut Frame, app: &App, area: Rect) {
    let (label, color) = state_label(&app.state);
    let key =
        |name: &str| Span::styled(format!("{name:<11}"), Style::default().fg(Color::DarkGray));
    let mut lines = vec![Line::from(vec![
        key("Status"),
        Span::styled(
            format!("● {label}"),
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        ),
    ])];

    let profile = app
        .active_profile
        .clone()
        .or_else(|| app.selected_entry().map(|entry| entry.name.clone()))
        .unwrap_or_else(|| "-".to_owned());
    lines.push(Line::from(vec![key("Profile"), Span::raw(profile)]));

    if let Some(session) = &app.session {
        let mode = match (&session.proxy_listen, &session.interface) {
            (Some(listen), _) => format!("SOCKS5H proxy on {listen}"),
            (None, Some(interface)) => format!("system tunnel ({interface})"),
            _ => "-".to_owned(),
        };
        lines.push(Line::from(vec![key("Mode"), Span::raw(mode)]));
        lines.push(Line::from(vec![
            key("Address"),
            Span::raw(
                session
                    .assigned_ip
                    .clone()
                    .or_else(|| session.gateway.clone())
                    .unwrap_or_else(|| "-".to_owned()),
            ),
        ]));
        let dns = if session.dns_servers.is_empty() {
            "-".to_owned()
        } else {
            session.dns_servers.join(", ")
        };
        lines.push(Line::from(vec![key("DNS"), Span::raw(dns)]));
        lines.push(Line::from(vec![
            key("Routes"),
            Span::raw(format!("{}", session.route_count)),
        ]));
        lines.push(Line::from(vec![
            key("Cert"),
            Span::raw(session.peer_cert_sha256.clone()),
        ]));
    }

    let uptime = app
        .connected_since
        .map(|since| format_duration(since.elapsed().as_secs()))
        .unwrap_or_else(|| "-".to_owned());
    let (tx, rx) = if app.conn.is_some() {
        events::stats()
    } else {
        (0, 0)
    };
    lines.push(Line::from(vec![
        key("Uptime"),
        Span::raw(uptime),
        Span::raw(format!(
            "    ↑ {tx} pkt ({}/s)   ↓ {rx} pkt ({}/s)",
            app.rate.0, app.rate.1
        )),
    ]));
    if let Some(error) = &app.last_error {
        lines.push(Line::from(vec![
            key("Last error"),
            Span::styled(error.clone(), Style::default().fg(Color::Red)),
        ]));
    }

    frame.render_widget(
        Paragraph::new(lines)
            .block(Block::default().borders(Borders::ALL).title(" Status "))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn level_style(level: u8) -> Style {
    match level {
        1 => Style::default().fg(Color::Red),
        2 => Style::default().fg(Color::Yellow),
        4..=6 => Style::default().fg(Color::DarkGray),
        _ => Style::default(),
    }
}

fn draw_logs(frame: &mut Frame, app: &App, area: Rect) {
    let total = app.logs.len();
    let visible_height = area.height.saturating_sub(2) as usize;
    let max_offset = total.saturating_sub(visible_height);
    let offset = app.log_offset.min(max_offset);
    let end = total.saturating_sub(offset);
    let start = end.saturating_sub(visible_height);
    let range = if end > start {
        format!("{}-{} / {}", start + 1, end, total)
    } else {
        format!("0 / {total}")
    };
    let title = format!(
        " Log {}{} [level {}] ",
        if app.log_focused { "[focus] " } else { "" },
        range,
        app.settings.log_verbosity
    );
    let focused_style = if app.log_focused {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .title(title)
        .border_style(focused_style);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let lines: Vec<Line> = app
        .logs
        .iter()
        .skip(start)
        .take(end.saturating_sub(start))
        .map(|line| Line::styled(line.text.clone(), level_style(line.level)))
        .collect();
    let has_scrollbar = total > visible_height && inner.width > 1 && inner.height > 0;
    let text_area = if has_scrollbar {
        Rect {
            width: inner.width - 1,
            ..inner
        }
    } else {
        inner
    };
    frame.render_widget(Paragraph::new(lines), text_area);

    if has_scrollbar {
        let track_height = inner.height as usize;
        let thumb_height = (track_height * visible_height / total)
            .max(1)
            .min(track_height);
        let track_travel = track_height.saturating_sub(thumb_height);
        let thumb_start = if max_offset == 0 {
            0
        } else {
            max_offset
                .saturating_sub(offset)
                .saturating_mul(track_travel)
                / max_offset
        };
        let scrollbar: Vec<Line> = (0..track_height)
            .map(|row| {
                if (thumb_start..thumb_start + thumb_height).contains(&row) {
                    Line::styled("█", Style::default().fg(Color::Cyan))
                } else {
                    Line::styled("│", Style::default().fg(Color::DarkGray))
                }
            })
            .collect();
        frame.render_widget(
            Paragraph::new(scrollbar),
            Rect {
                x: inner.x + inner.width - 1,
                width: 1,
                ..inner
            },
        );
    }
}

// ----- forms ------------------------------------------------------------------

fn draw_form<T: Clone>(frame: &mut Frame, form: &Form<T>, area: Rect) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(3),
            Constraint::Length(3),
            Constraint::Length(1),
        ])
        .split(area);

    let mut steps = Vec::new();
    for (index, name) in form.pages.iter().enumerate() {
        let style = if index == form.page {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        steps.push(Span::styled(format!(" {}. {} ", index + 1, name), style));
        steps.push(Span::raw(" "));
    }
    frame.render_widget(
        Paragraph::new(Line::from(steps)).block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" {} ", form.title)),
        ),
        rows[0],
    );

    let mut lines = Vec::new();
    for index in form.page_fields(form.page) {
        let def = &form.defs[index];
        let focused = index == form.focus;
        let locked = form.is_locked(index);
        let label_style = if focused {
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        let mut value = form.values[index].clone();
        match def.kind {
            Kind::Bool => {
                value = if value == "yes" {
                    "[x] yes".to_owned()
                } else {
                    "[ ] no".to_owned()
                }
            }
            Kind::Choice(_) => {
                if value.is_empty() {
                    value = "(default)".to_owned();
                }
                if focused {
                    value = format!("◀ {value} ▶");
                }
            }
            _ => {
                if focused && !locked {
                    value.push('█');
                }
            }
        }
        let value_style = if locked {
            Style::default().fg(Color::DarkGray)
        } else if focused {
            Style::default().add_modifier(Modifier::UNDERLINED)
        } else {
            Style::default()
        };
        lines.push(Line::from(vec![
            Span::styled(if focused { "> " } else { "  " }, label_style),
            Span::styled(format!("{:<24}", def.label), label_style),
            Span::styled(value, value_style),
        ]));
    }
    frame.render_widget(
        Paragraph::new(lines).block(Block::default().borders(Borders::ALL)),
        rows[1],
    );

    let help = form.defs[form.focus].help;
    let mut footer = vec![Line::styled(help, Style::default().fg(Color::DarkGray))];
    if let Some(error) = &form.error {
        footer = vec![Line::styled(
            error.clone(),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )];
    }
    frame.render_widget(
        Paragraph::new(footer)
            .block(Block::default().borders(Borders::ALL))
            .wrap(Wrap { trim: true }),
        rows[2],
    );
    frame.render_widget(
        Paragraph::new(" Tab/↑↓ field  PgUp/PgDn step  ←→/Space change  Ctrl-U clear  F2/Ctrl-S save  Esc cancel")
            .style(Style::default().fg(Color::DarkGray)),
        rows[3],
    );
}

// ----- modals -----------------------------------------------------------------

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    }
}

fn draw_modal(frame: &mut Frame, modal: &Modal, area: Rect) {
    let (title, body, size): (&str, Vec<Line>, (u16, u16)) = match modal {
        Modal::Secret { prompt, input, .. } => (
            "Secret required",
            vec![
                Line::raw(prompt.clone()),
                Line::raw(format!("{}█", "•".repeat(input.chars().count()))),
                Line::raw(""),
                Line::styled(
                    "Enter confirm   Esc cancel",
                    Style::default().fg(Color::DarkGray),
                ),
            ],
            (60, 7),
        ),
        Modal::Confirm { text, .. } => (
            "Confirm",
            vec![
                Line::raw(text.clone()),
                Line::raw(""),
                Line::styled("y yes   n no", Style::default().fg(Color::DarkGray)),
            ],
            (60, 6),
        ),
        Modal::Input { title, input, .. } => (
            "Input",
            vec![
                Line::raw(title.clone()),
                Line::raw(format!("{input}█")),
                Line::raw(""),
                Line::styled(
                    "Enter confirm   Esc cancel",
                    Style::default().fg(Color::DarkGray),
                ),
            ],
            (70, 7),
        ),
        Modal::Cookie { input } => (
            "Connect with session cookie",
            vec![
                Line::raw("Paste SVPNCOOKIE (the SVPNCOOKIE= prefix is optional):"),
                Line::raw(format!("{}█", "•".repeat(input.chars().count()))),
                Line::raw(""),
                Line::styled(
                    "Enter connect   Ctrl-U clear   Esc cancel",
                    Style::default().fg(Color::DarkGray),
                ),
            ],
            (70, 7),
        ),
        Modal::Message(text) => (
            "Notice",
            vec![
                Line::raw(text.clone()),
                Line::raw(""),
                Line::styled("press any key", Style::default().fg(Color::DarkGray)),
            ],
            (70, 8),
        ),
        Modal::Help => (
            "Keys",
            [
                "Enter / c   connect to the selected profile",
                "d           disconnect",
                "r           reconnect",
                "t           connect with a session cookie (token)",
                "n           new connection (wizard)",
                "e           edit selected connection",
                "x           delete connection",
                "a           add a profile file stored elsewhere",
                "s           application settings",
                "l           cycle log verbosity",
                "Tab         focus connections or log",
                "↑↓ / j k    select or scroll one log line",
                "PgUp PgDn   scroll a log page   Home/End: oldest/follow",
                "?  / F1     this help (any key closes it)",
                "q / Ctrl-C  quit",
            ]
            .iter()
            .map(|line| Line::raw(*line))
            .collect(),
            (72, 20),
        ),
    };
    let rect = centered(area, size.0, size.1);
    frame.render_widget(Clear, rect);
    frame.render_widget(
        Paragraph::new(body)
            .alignment(Alignment::Left)
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(format!(" {title} ")),
            ),
        rect,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::SessionInfo;
    use crate::store::Store;
    use ratatui::backend::TestBackend;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
    use ratatui::Terminal;

    fn render(app: &App) -> String {
        let mut terminal = Terminal::new(TestBackend::new(120, 34)).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        buffer
            .content()
            .chunks(120)
            .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn press(app: &mut App, code: KeyCode) {
        app.on_key(KeyEvent::new_with_kind(
            code,
            KeyModifiers::NONE,
            KeyEventKind::Press,
        ));
    }

    fn app() -> (tempfile::TempDir, App) {
        let dir = tempfile::tempdir().unwrap();
        let app = App::new(Store::new(dir.path().join("home")), None);
        (dir, app)
    }

    #[test]
    fn dashboard_shows_empty_state_and_hints() {
        let (_dir, app) = app();
        let text = render(&app);
        assert!(text.contains("Connections"));
        assert!(text.contains("Press 'n' to create one"));
        assert!(text.contains("Disconnected"));
        assert!(text.contains("q quit"));
        assert!(
            text.contains(" ? help  q quit"),
            "quit/help hints come first"
        );
    }

    #[test]
    fn dashboard_shows_session_and_logs() {
        let (_dir, mut app) = app();
        std::fs::create_dir_all(app.store.connections_dir()).unwrap();
        std::fs::write(
            app.store.connections_dir().join("work.toml"),
            "host='v.example'\n",
        )
        .unwrap();
        app.reload_profiles(None);
        app.push_log(3, "hello from the engine".to_owned());
        app.on_vpn_event(crate::events::VpnEvent::Session(Box::new(SessionInfo {
            assigned_ip: Some("10.1.2.3".to_owned()),
            dns_servers: vec!["10.0.0.53".to_owned()],
            route_count: 7,
            interface: Some("ppp0".to_owned()),
            ..SessionInfo::default()
        })));
        let text = render(&app);
        assert!(text.contains("work"));
        assert!(text.contains("hello from the engine"));
        assert!(text.contains("10.1.2.3"));
        assert!(text.contains("system tunnel (ppp0)"));
    }

    #[test]
    fn wizard_and_settings_render() {
        let (_dir, mut app) = app();
        press(&mut app, KeyCode::Char('n'));
        let text = render(&app);
        assert!(text.contains("New connection"));
        assert!(text.contains("Gateway host"));
        assert!(text.contains("1. Gateway"));

        press(&mut app, KeyCode::PageDown);
        assert!(render(&app).contains("Username"));

        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('s'));
        assert!(render(&app).contains("Log verbosity"));
    }

    #[test]
    fn secret_modal_masks_input() {
        let (_dir, mut app) = app();
        let (tx, _rx) = std::sync::mpsc::channel();
        app.on_secret_request(crate::tui::app::SecretRequest {
            hint: String::new(),
            prompt: "VPN account password: ".to_owned(),
            reply: tx,
        });
        for ch in "hunter2".chars() {
            press(&mut app, KeyCode::Char(ch));
        }
        let text = render(&app);
        assert!(text.contains("VPN account password"));
        assert!(text.contains("•••••••"));
        assert!(!text.contains("hunter2"));
    }

    #[test]
    fn help_modal_and_tiny_terminal_do_not_panic() {
        let (_dir, mut app) = app();
        press(&mut app, KeyCode::Char('?'));
        assert!(render(&app).contains("reconnect"));

        let mut terminal = Terminal::new(TestBackend::new(20, 6)).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        press(&mut app, KeyCode::Esc);
        terminal.draw(|frame| draw(frame, &app)).unwrap();
    }

    #[test]
    fn help_screen_lists_every_dashboard_key() {
        let (_dir, mut app) = app();
        press(&mut app, KeyCode::Char('?'));
        let text = render(&app);
        for key in [
            "Enter / c",
            "d ",
            "r ",
            "t ",
            "n ",
            "e ",
            "x ",
            "a ",
            "s ",
            "l ",
            "Tab ",
            "j k",
            "PgUp PgDn",
            "Home/End",
            "? ",
            "q / Ctrl-C",
        ] {
            assert!(text.contains(key), "help is missing {key:?}\n{text}");
        }
        press(&mut app, KeyCode::Char('z'));
        assert!(app.modal.is_none(), "any key closes the help");
    }

    #[test]
    fn formats_durations() {
        assert_eq!(format_duration(0), "00:00:00");
        assert_eq!(format_duration(3725), "01:02:05");
    }
}
