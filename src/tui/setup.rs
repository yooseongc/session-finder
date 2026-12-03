use super::{Ui, View};
use crate::{
    number,
    view::{Filter, Source},
    Result,
};
use crossterm::event::{self, Event, KeyCode, KeyModifiers, MouseButton, MouseEventKind};
use ratatui::{
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, Paragraph},
    Frame,
};

const INLINE: &[&str] = &[
    "모드",
    "소켓 마크 (16/10진수)",
    "마스크",
    "네트워크 네임스페이스",
    "수집 주기 (초)",
];
const MIRROR: &[&str] = &[
    "모드",
    "수신 인터페이스",
    "포트 / 범위",
    "VLAN",
    "CIDR",
    "최대 흐름 수",
    "유휴 만료 (초)",
    "종료 유예 (초)",
    "수집 주기 (초)",
];

#[derive(Clone)]
struct Draft {
    mirror: bool,
    inline: [String; 3],
    tap: [String; 7],
    filter: Filter,
}
impl Default for Draft {
    fn default() -> Self {
        Self {
            mirror: false,
            inline: ["".into(), "0xffffffff".into(), "".into()],
            tap: [
                "".into(),
                "0".into(),
                "".into(),
                "".into(),
                "262144".into(),
                "300".into(),
                "15".into(),
            ],
            filter: Filter::default(),
        }
    }
}
impl Draft {
    fn load(view: &View) -> Self {
        let mut d = Self {
            filter: view.filter.clone(),
            ..Self::default()
        };
        match &view.source {
            Source::Inline { netns, mark, mask } => {
                d.inline = [
                    format!("{mark:#x}"),
                    format!("{mask:#x}"),
                    netns
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                ]
            }
            Source::Mirror {
                iface,
                port,
                vlan,
                cidr,
                capacity,
                idle,
                grace,
            } => {
                d.mirror = true;
                d.tap = [
                    iface.join(","),
                    port.to_string(),
                    vlan.map(|n| n.to_string()).unwrap_or_default(),
                    cidr.map(|n| n.to_string()).unwrap_or_default(),
                    capacity.to_string(),
                    idle.to_string(),
                    grace.to_string(),
                ];
            }
        }
        d
    }
    fn labels(&self) -> &'static [&'static str] {
        if self.mirror {
            MIRROR
        } else {
            INLINE
        }
    }
    fn fields(&self) -> &[String] {
        if self.mirror {
            &self.tap
        } else {
            &self.inline
        }
    }
    fn input<'a>(&'a mut self, i: usize, period: &'a mut String) -> Option<&'a mut String> {
        if i == 0 || i >= self.labels().len() {
            return None;
        }
        if self.is_picker(i) {
            return None;
        }
        if i == self.labels().len() - 1 {
            return Some(period);
        }
        Some(if self.mirror {
            &mut self.tap[i - 1]
        } else {
            &mut self.inline[i - 1]
        })
    }
    fn is_picker(&self, i: usize) -> bool {
        i == if self.mirror { 1 } else { 3 }
    }
    fn build(&self) -> Result<View> {
        let source = if self.mirror {
            let [devices, port, vlan, cidr, cap, idle, grace] = &self.tap;
            Source::Mirror {
                iface: devices
                    .split([',', ' '])
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect(),
                port: port.trim().parse()?,
                vlan: (!vlan.is_empty()).then(|| vlan.parse()).transpose()?,
                cidr: (!cidr.is_empty()).then(|| cidr.parse()).transpose()?,
                capacity: cap.parse()?,
                idle: idle.parse()?,
                grace: grace.parse()?,
            }
        } else {
            let [mark, mask, ns] = &self.inline;
            let mark = if mark.trim().is_empty() {
                "0"
            } else {
                mark.trim()
            };
            Source::Inline {
                netns: (!ns.trim().is_empty()).then(|| ns.trim().into()),
                mark: number(mark.trim())?,
                mask: number(mask.trim())?,
            }
        };
        let v = View {
            source,
            filter: self.filter.clone(),
        };
        v.source.validate()?;
        v.filter.check(v.source.is_inline())?;
        Ok(v)
    }
    fn help(&self) -> String {
        if self.mirror {
            return "generic XDP (SKB) · 입력한 인터페이스에서 TCP 패킷을 관측합니다.".into();
        }
        let [mark, mask, _] = &self.inline;
        if let (Ok(m), Ok(b)) = (
            number(if mark.trim().is_empty() {
                "0"
            } else {
                mark.trim()
            }),
            number(mask.trim()),
        ) {
            format!("SOCK_DIAG · (socket mark & {b:#010x}) == {:#010x}", m & b)
        } else {
            "SOCK_DIAG · 구간의 실제 소켓 마크를 입력하세요. netns를 비우면 현재 네임스페이스입니다.".into()
        }
    }
}
#[derive(Clone, Copy)]
enum Action {
    Start,
    Field(usize),
}

fn pick(terminal: &mut Ui, draft: &mut Draft) -> Result<()> {
    use ratatui::widgets::{List, ListState};
    let mirror = draft.mirror;
    let path = if mirror {
        "/sys/class/net"
    } else {
        "/run/netns"
    };
    let mut options = Vec::new();
    match std::fs::read_dir(path) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                options.push(if mirror {
                    entry.file_name().to_string_lossy().into_owned()
                } else {
                    entry.path().display().to_string()
                });
            }
        }
        Err(e) if !mirror && e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(format!("{path}: {e}").into()),
    }
    options.sort();
    if !mirror {
        options.insert(0, String::new());
    }
    if options.is_empty() {
        return Err("No 수신 인터페이스 found".into());
    }
    let value = if mirror {
        &mut draft.tap[0]
    } else {
        &mut draft.inline[2]
    };
    let mut checked: Vec<bool> = options
        .iter()
        .map(|s| value.split(',').any(|v| v == s))
        .collect();
    let mut cursor = checked.iter().position(|&v| v).unwrap_or(0);
    let mut state = ListState::default();
    loop {
        state.select(Some(cursor));
        let mut inner = Rect::default();
        terminal.draw(|f| {
            let [body, help] =
                Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(f.area());
            let block = Block::bordered().title(if mirror {
                " 수신 인터페이스 "
            } else {
                " 네트워크 네임스페이스 "
            });
            inner = block.inner(body);
            let rows = options.iter().enumerate().map(|(i, s)| {
                if mirror {
                    format!("[{}] {s}", if checked[i] { 'x' } else { ' ' })
                } else if s.is_empty() {
                    "현재 네임스페이스".into()
                } else {
                    s.clone()
                }
            });
            let list = List::new(rows)
                .block(block)
                .highlight_symbol("> ")
                .highlight_style(Style::default().bg(Color::DarkGray));
            f.render_stateful_widget(list, body, &mut state);
            f.render_widget(
                Paragraph::new(if mirror {
                    "↑↓ 이동 · Space/클릭 선택 · Enter 적용 · Esc 취소"
                } else {
                    "↑↓ 이동 · Enter/클릭 선택 · Esc 취소"
                }),
                help,
            );
        })?;
        match event::read()? {
            Event::Key(k) => match k.code {
                KeyCode::PageUp => cursor = cursor.saturating_sub(usize::from(inner.height.max(1))),
                KeyCode::PageDown => {
                    cursor = (cursor + usize::from(inner.height.max(1))).min(options.len() - 1)
                }
                KeyCode::Up => cursor = cursor.saturating_sub(1),
                KeyCode::Down => cursor = (cursor + 1).min(options.len() - 1),
                KeyCode::Esc => return Ok(()),
                KeyCode::Char(' ') if mirror => checked[cursor] = !checked[cursor],
                KeyCode::Enter => break,
                _ => (),
            },
            Event::Mouse(m)
                if m.kind == MouseEventKind::Down(MouseButton::Left)
                    && inner.contains((m.column, m.row).into()) =>
            {
                let i = state.offset() + usize::from(m.row - inner.y);
                if i < options.len() {
                    cursor = i;
                    if mirror {
                        checked[i] = !checked[i];
                    } else {
                        break;
                    }
                }
            }
            _ => (),
        }
    }
    *value = if mirror {
        options
            .into_iter()
            .zip(checked)
            .filter_map(|(s, on)| on.then_some(s))
            .collect::<Vec<_>>()
            .join(",")
    } else {
        options.swap_remove(cursor)
    };
    Ok(())
}
struct Form {
    draft: Draft,
    field: usize,
    period: String,
    error: String,
}
impl Form {
    fn draw(&self, f: &mut Frame) -> Vec<(Rect, Action)> {
        let d = &self.draft;
        let accent = Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD);
        let [title, actions, body, help, error, keys] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(3),
            Constraint::Length(2),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .areas(f.area());
        f.render_widget(
            Paragraph::new(" SESSION FINDER   /   중지됨 · 수집 설정").style(accent),
            title,
        );
        let mut hit = Vec::new();
        let buttons = [(
            if self.field == d.labels().len() {
                "> [ 시작 · Enter ]"
            } else {
                "  [ 시작 ]"
            },
            Action::Start,
        )];
        let mut x = actions.x;
        for (text, action) in buttons {
            let rect = Rect::new(
                x,
                actions.y,
                (ratatui::text::Line::raw(text).width() as u16)
                    .min(actions.right().saturating_sub(x)),
                actions.height,
            );
            f.render_widget(
                Paragraph::new(text).style(if matches!(action, Action::Start) {
                    Style::default().fg(Color::Black).bg(Color::LightGreen)
                } else {
                    accent
                }),
                rect,
            );
            hit.push((rect, action));
            x = rect.right().saturating_add(1);
        }
        let block = Block::default().borders(Borders::ALL).title(" 수집 대상 ");
        let inner = block.inner(body);
        f.render_widget(block, body);
        let labels = d.labels();
        let start = self
            .field
            .saturating_sub(inner.height.saturating_sub(1) as usize);
        for (row, i) in (start..labels.len())
            .take(inner.height as usize)
            .enumerate()
        {
            let text = if i == 0 {
                if d.mirror {
                    "미러  (←/→)"
                } else {
                    "소켓  (←/→)"
                }
            } else if !d.mirror && i == 1 && d.inline[0].is_empty() {
                "0"
            } else if d.is_picker(i) && d.fields()[i - 1].is_empty() {
                if d.mirror {
                    "인터페이스 선택  [Enter]"
                } else {
                    "현재 네임스페이스  [Enter]"
                }
            } else if i == labels.len() - 1 {
                &self.period
            } else {
                &d.fields()[i - 1]
            };
            let rect = Rect::new(inner.x, inner.y + row as u16, inner.width, 1);
            let active = i == self.field;
            f.render_widget(
                Paragraph::new(format!(
                    " {} {}{} {}{}",
                    if active { "›" } else { " " },
                    labels[i],
                    " ".repeat(22usize.saturating_sub(ratatui::text::Line::raw(labels[i]).width())),
                    text,
                    if active && i != 0 && !d.is_picker(i) {
                        "▏"
                    } else {
                        ""
                    }
                ))
                .style(if active {
                    Style::default().fg(Color::White).bg(Color::DarkGray)
                } else {
                    Style::default()
                }),
                rect,
            );
            hit.push((rect, Action::Field(i)));
        }
        f.render_widget(
            Paragraph::new(d.help()).wrap(ratatui::widgets::Wrap { trim: false }),
            help,
        );
        f.render_widget(
            Paragraph::new(&*self.error).style(Style::default().fg(Color::LightRed)),
            error,
        );
        f.render_widget(
            Paragraph::new(
                "? 도움말 · Tab 항목 이동 · Enter 선택 · ←→ 모드 · Ctrl+U 지우기 · F5 시작 · Esc 종료",
            ),
            keys,
        );
        hit
    }
    fn finish(&self) -> Result<(View, u64)> {
        let interval = self.period.parse::<u64>()?;
        if interval == 0 {
            return Err("수집 주기는 1초 이상이어야 합니다".into());
        }
        Ok((self.draft.build()?, interval))
    }
}
pub(super) fn prompt(
    terminal: &mut Ui,
    view: Option<&View>,
    interval: u64,
) -> Result<Option<(View, u64)>> {
    let mut form = Form {
        draft: view.map(Draft::load).unwrap_or_default(),
        field: 0,
        period: interval.to_string(),
        error: String::new(),
    };
    loop {
        let mut hit = Vec::new();
        terminal.draw(|f| hit = form.draw(f))?;
        let ev = event::read()?;
        let d = &mut form.draft;
        let len = d.labels().len() + 1;
        let action = match ev {
            Event::Mouse(m) if m.kind == MouseEventKind::Down(MouseButton::Left) => hit
                .into_iter()
                .find(|(r, _)| r.contains((m.column, m.row).into()))
                .map(|(_, a)| a),
            Event::Key(k) => match k.code {
                KeyCode::Char('?') => {
                    super::help::show(terminal, !d.mirror)?;
                    None
                }
                KeyCode::Esc => return Ok(None),
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    return Ok(None)
                }
                KeyCode::F(5) => Some(Action::Start),
                KeyCode::Enter | KeyCode::Char(' ') if form.field == len - 1 => Some(Action::Start),
                KeyCode::Enter | KeyCode::Char(' ') if d.is_picker(form.field) => {
                    Some(Action::Field(form.field))
                }
                KeyCode::Tab | KeyCode::Enter | KeyCode::Down => {
                    form.field = (form.field + 1) % len;
                    None
                }
                KeyCode::BackTab | KeyCode::Up => {
                    form.field = (form.field + len - 1) % len;
                    None
                }
                KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') if form.field == 0 => {
                    Some(Action::Field(0))
                }
                code => {
                    if let Some(text) = d.input(form.field, &mut form.period) {
                        match code {
                            KeyCode::Char('u') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                                text.clear()
                            }
                            KeyCode::Backspace => {
                                text.pop();
                            }
                            KeyCode::Char(c) if !c.is_control() && text.len() < 512 => text.push(c),
                            _ => (),
                        }
                    }
                    None
                }
            },
            _ => None,
        };
        match action {
            Some(Action::Start) => match form.finish() {
                Ok(v) => return Ok(Some(v)),
                Err(e) => form.error = e.to_string(),
            },
            Some(Action::Field(i)) => {
                form.field = i;
                if form.draft.is_picker(i) {
                    if let Err(e) = pick(terminal, &mut form.draft) {
                        form.error = e.to_string();
                    }
                } else if i == 0 {
                    let d = &mut form.draft;
                    d.mirror = !d.mirror;
                    d.filter = Filter::default();
                }
            }
            None => (),
        }
    }
}
