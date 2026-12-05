use crate::{
    view::{Collector, Filter, Snapshot, Source},
    Result,
};
use crossterm::{
    cursor,
    event::{
        self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyModifiers, MouseButton,
        MouseEventKind,
    },
    execute,
    style::{Attribute, SetAttribute},
    terminal::{self, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal as RatatuiTerminal};
mod export;
mod help;
mod screen;
mod setup;
use std::{
    io::{self, IsTerminal},
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Clone)]
struct View {
    source: Source,
    filter: Filter,
}
#[derive(Default)]
struct State {
    snapshot: Option<Arc<Snapshot>>,
    requested: Filter,
    applied: Filter,
    error: Option<String>,
}
impl State {
    fn publish(&mut self, result: Result<Snapshot>, filter: Filter) {
        match result {
            Ok(sample) => {
                self.snapshot = Some(Arc::new(sample));
                self.applied = filter;
                self.error = None;
            }
            Err(err) => self.error = Some(err.to_string()),
        }
    }
}
struct Tab {
    name: String,
    origin: String,
    scope: String,
    inline: bool,
    state: Arc<Mutex<State>>,
    stop: std::sync::mpsc::Sender<()>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl Tab {
    fn start(view: View, interval: Duration) -> Self {
        let state = Arc::new(Mutex::new(State {
            requested: view.filter,
            ..Default::default()
        }));
        let worker = state.clone();
        let inline = view.source.is_inline();
        let origin = match &view.source {
            Source::Inline { .. } => "SOCK_DIAG · 커널 TCP 소켓 조회".to_owned(),
            Source::Mirror { iface, .. } => {
                format!("{} · generic XDP (SKB) · 수신 패킷 관측", iface.join(", "))
            }
        };
        let scope = match &view.source {
            Source::Inline { netns, mark, mask } => format!(
                "네임스페이스={} 마크={mark:#x}/{mask:#x}",
                netns
                    .as_deref()
                    .map_or_else(|| "현재".into(), |p| p.display().to_string())
            ),
            Source::Mirror {
                iface,
                idle,
                grace,
                capacity,
                port,
                vlan,
                cidr,
            } => format!(
                "인터페이스 {}  유휴 {}초  종료 유예 {}초  용량 {}  포트 {}  VLAN {}  CIDR {}",
                iface.join(","),
                idle,
                grace,
                capacity,
                if *port == crate::view::Ports::default() {
                    "전체".to_string()
                } else {
                    port.to_string()
                },
                vlan.map_or_else(|| "전체".into(), |v| v.to_string()),
                cidr.map_or_else(|| "전체".into(), |v| v.to_string())
            ),
        };
        let (stop, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let mut collector = None;
            loop {
                let filter = worker.lock().unwrap().requested.clone();
                let sample = (|| {
                    if collector.is_none() {
                        collector = Some(Collector::open(&view.source)?);
                    }
                    collector.as_mut().unwrap().sample(&filter)
                })();
                worker.lock().unwrap().publish(sample, filter);
                if !matches!(
                    rx.recv_timeout(interval),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                ) {
                    break;
                }
            }
        });
        Self {
            name: if inline { "소켓" } else { "미러" }.into(),
            origin,
            stop,
            worker: Some(handle),
            scope,
            inline,
            state,
        }
    }
}
impl Drop for Tab {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}
struct Terminal;
impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = execute!(
            io::stdout(),
            SetAttribute(Attribute::Reset),
            DisableMouseCapture,
            cursor::Show,
            LeaveAlternateScreen
        );
        let _ = terminal::disable_raw_mode();
    }
}
pub fn run(initial: Option<(Source, Filter)>, interval: u64) -> Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err("tui requires a terminal".into());
    }
    terminal::enable_raw_mode()?;
    let _guard = Terminal;
    execute!(
        io::stdout(),
        EnterAlternateScreen,
        EnableMouseCapture,
        cursor::Hide
    )?;
    let mut terminal = RatatuiTerminal::new(CrosstermBackend::new(io::stdout()))?;
    let mut view = initial.map(|(source, filter)| View { source, filter });
    let mut interval = interval;
    loop {
        let Some((mut configured, period)) = setup::prompt(&mut terminal, view.as_ref(), interval)?
        else {
            return Ok(());
        };
        interval = period;
        let tab = Tab::start(configured.clone(), Duration::from_secs(interval));
        if !monitor(&mut terminal, &tab)? {
            return Ok(());
        }
        configured.filter = tab.state.lock().unwrap().requested.clone();
        view = Some(configured);
    }
}
type Ui = RatatuiTerminal<CrosstermBackend<io::Stdout>>;
fn choose_sort(
    terminal: &mut Ui,
    current: crate::view::Sort,
    inline: bool,
) -> Result<Option<crate::view::Sort>> {
    use crate::view::Sort;
    use ratatui::{
        layout::{Constraint, Layout},
        style::{Color, Style},
        widgets::{Block, List, ListState, Paragraph},
    };
    let choices = if inline {
        Sort::SOCKET
    } else {
        &[
            (Sort::Age, "관측 시간"),
            (Sort::Bytes, "누적 통신량"),
            (Sort::Idle, "유휴 시간"),
        ][..]
    };
    let mut index = choices.iter().position(|&(s, _)| s == current).unwrap_or(0);
    let mut state = ListState::default();
    loop {
        state.select(Some(index));
        terminal.draw(|frame| {
            let [body, footer] =
                Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(frame.area());
            frame.render_stateful_widget(
                List::new(choices.iter().map(|&(_, label)| label))
                    .block(Block::bordered().title(if inline {
                        " 소켓 정렬 · 큰 값부터 "
                    } else {
                        " 미러 정렬 · 큰 값부터 "
                    }))
                    .highlight_symbol("› ")
                    .highlight_style(Style::default().fg(Color::Black).bg(Color::LightCyan)),
                body,
                &mut state,
            );
            frame.render_widget(Paragraph::new("↑↓ 선택 · Enter 적용 · Esc 취소"), footer);
        })?;
        if let Event::Key(k) = event::read()? {
            match k.code {
                KeyCode::PageUp => {
                    index = index.saturating_sub(usize::from(
                        terminal.size()?.height.saturating_sub(3).max(1),
                    ))
                }
                KeyCode::PageDown => {
                    index = (index + usize::from(terminal.size()?.height.saturating_sub(3).max(1)))
                        .min(choices.len() - 1)
                }
                KeyCode::Up | KeyCode::Char('k') => index = index.saturating_sub(1),
                KeyCode::Down | KeyCode::Char('j') => index = (index + 1).min(choices.len() - 1),
                KeyCode::Enter => return Ok(Some(choices[index].0)),
                KeyCode::Esc | KeyCode::Char('o') => return Ok(None),
                _ => (),
            }
        }
    }
}
struct Pinned {
    original: Arc<Snapshot>,
    view: Arc<Snapshot>,
    error: Option<String>,
    filter: Filter,
}
fn apply_filter(tab: &Tab, pinned: &mut Option<Pinned>, filter: Filter) {
    if let Some(sample) = pinned {
        sample.view = Arc::new(sample.original.filtered(&filter));
        sample.filter = filter;
    } else {
        tab.state.lock().unwrap().requested = filter;
    }
}
fn monitor(terminal: &mut Ui, tab: &Tab) -> Result<bool> {
    let mut diagnostics = false;
    let mut selected = 0usize;
    let mut offset = 0usize;
    let mut edit: Option<String> = None;
    let mut note = String::new();
    let mut details = false;
    let mut side_focus = false;
    let mut detail_scroll = 0u16;
    let mut selected_id: Option<String> = None;
    let mut pinned: Option<Pinned> = None;
    loop {
        let (snap, error, requested, applied) = if let Some(sample) = &pinned {
            (
                Some(sample.view.clone()),
                sample.error.clone(),
                sample.filter.clone(),
                sample.filter.clone(),
            )
        } else {
            let state = tab.state.lock().unwrap();
            (
                state.snapshot.clone(),
                state.error.clone(),
                state.requested.clone(),
                state.applied.clone(),
            )
        };
        if let Some(s) = &snap {
            if let Some(id) = &selected_id {
                if let Some(i) = s.rows.iter().position(|r| &r.id == id) {
                    selected = i;
                }
            }
            selected = selected.min(s.rows.len().saturating_sub(1));
            selected_id = s.rows.get(selected).map(|r| r.id.clone());
        }
        let mut nav = screen::Navigation::default();
        terminal.draw(|frame| {
            nav = screen::draw(
                frame,
                &screen::ViewState {
                    tab,
                    selected,
                    offset,
                    details,
                    side_focus,
                    detail_scroll,
                    diagnostics,
                    sample: snap.as_deref(),
                    error: error.as_deref(),
                    message: &note,
                    filter: &requested.expression(),
                    pending: requested != applied,
                    pinned: pinned.as_ref().map(|s| s.original.rows.len()),
                    edit: edit.as_deref(),
                },
            )
        })?;
        detail_scroll = detail_scroll.min(nav.max_scroll);
        if nav.detail_area.width == 0 {
            side_focus = false;
        }
        if !event::poll(Duration::from_millis(500))? {
            continue;
        }
        let event = event::read()?;
        if let Event::Mouse(m) = event {
            if nav.detail_area.contains((m.column, m.row).into()) {
                match m.kind {
                    MouseEventKind::ScrollUp => detail_scroll = detail_scroll.saturating_sub(3),
                    MouseEventKind::ScrollDown => {
                        detail_scroll = detail_scroll.saturating_add(3).min(nav.max_scroll)
                    }
                    MouseEventKind::Down(MouseButton::Left) => side_focus = !details,
                    _ => (),
                }
            }
            let rect = screen::stop_button(terminal.size()?.width);
            if m.kind == MouseEventKind::Down(MouseButton::Left)
                && rect.contains((m.column, m.row).into())
            {
                return Ok(true);
            }
        }
        let Event::Key(key) = event else {
            continue;
        };
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            break;
        }
        if key.code == KeyCode::F(5) {
            return Ok(true);
        }
        if let Some(input) = edit.as_mut() {
            match key.code {
                KeyCode::Esc => {
                    edit = None;
                    note.clear();
                }
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    input.clear()
                }
                KeyCode::Backspace => {
                    input.pop();
                }
                KeyCode::Char(c) if !c.is_control() && input.len() < 256 => input.push(c),
                KeyCode::Enter => match Filter::parse(input, tab.inline) {
                    Ok(f) => {
                        apply_filter(tab, &mut pinned, f);
                        edit = None;
                        note.clear();
                        selected = 0;
                        selected_id = None;
                    }
                    Err(e) => note = e.to_string(),
                },
                _ => (),
            }
            continue;
        }
        match key.code {
            KeyCode::Char('p') => {
                note.clear();
                if pinned.is_some() {
                    pinned = None;
                } else if let Some(frame) = snap {
                    pinned = Some(Pinned {
                        original: frame.clone(),
                        view: frame,
                        error,
                        filter: applied,
                    });
                } else {
                    note = "고정할 표본을 기다리는 중".into();
                }
            }

            KeyCode::Tab | KeyCode::BackTab if !details && nav.detail_area.width > 0 => {
                side_focus = !side_focus
            }
            KeyCode::PageUp | KeyCode::PageDown if details || side_focus || diagnostics => {
                detail_scroll = if key.code == KeyCode::PageUp {
                    detail_scroll.saturating_sub(nav.detail_rows)
                } else {
                    detail_scroll
                        .saturating_add(nav.detail_rows)
                        .min(nav.max_scroll)
                };
            }
            KeyCode::PageUp | KeyCode::PageDown if !diagnostics => {
                let step = usize::from(nav.list_rows);
                selected = if key.code == KeyCode::PageUp {
                    selected.saturating_sub(step)
                } else {
                    selected.saturating_add(step)
                };
                selected_id = None;
                detail_scroll = 0;
            }
            KeyCode::Char('o') => {
                if let Some(sort) = choose_sort(terminal, requested.sort, tab.inline)? {
                    apply_filter(tab, &mut pinned, Filter { sort, ..requested });
                    selected = 0;
                    selected_id = None;
                    offset = 0;
                }
            }
            KeyCode::Char('e') => {
                if let Some(sample) = snap.as_deref().filter(|s| !s.rows.is_empty()) {
                    export::show(terminal, tab, sample, &applied, selected, pinned.is_some())?;
                } else {
                    note = "내보낼 결과가 없습니다".into();
                }
            }
            KeyCode::Char('?') => help::show(terminal, tab.inline)?,
            KeyCode::Char('s') => return Ok(true),
            KeyCode::Char('q') => break,
            KeyCode::Down | KeyCode::Char('j') if details || side_focus || diagnostics => {
                detail_scroll = detail_scroll.saturating_add(1).min(nav.max_scroll)
            }
            KeyCode::Up | KeyCode::Char('k') if details || side_focus || diagnostics => {
                detail_scroll = detail_scroll.saturating_sub(1)
            }
            KeyCode::Down | KeyCode::Char('j') => {
                selected = selected.saturating_add(1);
                detail_scroll = 0;
                selected_id = None;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                selected = selected.saturating_sub(1);
                detail_scroll = 0;
                selected_id = None;
            }
            KeyCode::Left | KeyCode::Char('h') => offset = offset.saturating_sub(1),
            KeyCode::Right | KeyCode::Char('l') => {
                offset = (offset + 1).min(screen::last_column(tab.inline))
            }
            KeyCode::Enter => {
                details = !details;
                side_focus = false;
                detail_scroll = 0;
                diagnostics = false;
            }
            KeyCode::Char('i') => {
                diagnostics = !diagnostics;
                detail_scroll = 0;
            }
            KeyCode::Esc => {
                side_focus = false;
                details = false;
                diagnostics = false;
            }
            KeyCode::Char('f') => edit = Some(requested.expression()),
            _ => (),
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interrupted_dump_retains_last_complete_snapshot() {
        let mut state = State::default();
        state.publish(
            Ok(Snapshot {
                interfaces: vec![],
                at: std::time::Instant::now(),
                completed_at: std::time::SystemTime::now(),
                status: "good".into(),
                columns: "",
                rows: vec![],
            }),
            Filter::default(),
        );
        let before = state.snapshot.clone().unwrap();
        state.publish(Err("interrupted".into()), Filter::default());
        assert!(Arc::ptr_eq(state.snapshot.as_ref().unwrap(), &before));
        assert_eq!(state.error.as_deref(), Some("interrupted"));
    }
}
