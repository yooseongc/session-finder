use super::{
    screen::{metric_label, stat, value},
    Tab, Ui,
};
use crate::{
    view::{local_timestamp, Filter, Record, Snapshot, Sort},
    Result,
};
use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use ratatui::widgets::{Block, Paragraph, Wrap};
use std::{
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{self, Write as _},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

const LIMIT: usize = 10;
const MODES: [&str; 3] = ["요약만", "선택한 세션 상세", "상위 10개 + 상세"];
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Summary,
    Selected,
    Details,
}
impl Mode {
    fn from_index(i: usize) -> Self {
        [Self::Summary, Self::Selected, Self::Details][i]
    }
    fn range(self, count: usize, selected: usize) -> std::ops::Range<usize> {
        if self == Self::Selected {
            selected..selected + 1
        } else {
            0..count.min(LIMIT)
        }
    }
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\\' | '|' | '*' | '_' | '`' | '[' | ']' => {
                out.push('\\');
                out.push(ch);
            }
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}
fn row(out: &mut String, cells: &[&str]) {
    for cell in cells {
        write!(out, "| {} ", escape(cell)).unwrap();
    }
    out.push_str("|\n");
}
fn header(out: &mut String, cells: &[&str]) {
    row(out, cells);
    out.push_str(&"| --- ".repeat(cells.len()));
    out.push_str("|\n");
}
fn socket_detail(out: &mut String, r: &Record) {
    let c = &r.cells;
    header(out, &["연결 지표", "값"]);
    for (label, v) in [
        ("상태", value(&c[4], 4, true)),
        ("관측 시간 (초)", c[5].clone()),
        ("킵얼라이브 타이머", value(&c[22], 22, true)),
        ("타이머 만료까지 (ms)", c[23].clone()),
        ("미응답 프로브 (개)", c[24].clone()),
        ("누적 수신 (B)", c[20].clone()),
        ("누적 송신 (B)", c[21].clone()),
        ("누적 통신량 (B)", c[19].clone()),
        ("소켓 버퍼 합계 (B)", c[8].clone()),
        ("수신 큐 (B)", c[17].clone()),
        ("송신 큐 (B)", c[18].clone()),
    ] {
        row(out, &[label, &v]);
    }
    for section in r.detail.split(" | ").skip(1) {
        if let Some((name, metrics)) = section.split_once(": ") {
            writeln!(
                out,
                "\n#### {}\n",
                if name == "TCP_INFO" {
                    "TCP 전송 지표"
                } else {
                    "버퍼 세부 지표"
                }
            )
            .unwrap();
            header(out, &["지표", "값", "단위"]);
            for (key, v) in metrics.split_whitespace().filter_map(|t| t.split_once('=')) {
                let label = metric_label(key);
                let (name, unit) = label
                    .strip_suffix(')')
                    .and_then(|s| s.rsplit_once(" ("))
                    .unwrap_or((label, ""));
                row(out, &[name, v, unit]);
            }
        }
    }
}
fn mirror_detail(out: &mut String, r: &Record) {
    let c = &r.cells;
    let get = |key| metric_label(stat(&r.detail, key).unwrap_or("—"));
    for (name, key) in [
        ("최초 관측", "first_at"),
        ("최근 관측", "last_at"),
        ("상태", "state"),
        ("관측 시작", "start"),
        ("유휴 시간 (ms)", "idle_ms"),
        ("누적 통신량 (B)", "total_bytes"),
    ] {
        writeln!(out, "- {name}: {}", escape(get(key))).unwrap();
    }
    writeln!(
        out,
        "- VLAN: {}\n- 관측 시간 (ms): {}\n",
        value(&c[3], 3, false),
        c[0]
    )
    .unwrap();
    header(out, &["관측 지표", "A → B", "B → A"]);
    for cells in [
        ["TCP 데이터 (B)", &c[4], &c[5]],
        ["패킷 수", &c[6], &c[7]],
        ["최근 수신 인터페이스", &c[8], &c[9]],
        [
            "최대 관측 IP 크기 (B)",
            get("a_max_ip_bytes"),
            get("b_max_ip_bytes"),
        ],
        ["시퀀스 공백 (회)", get("a_gaps"), get("b_gaps")],
        ["뒤늦은 공백 채움 (회)", get("a_fills"), get("b_fills")],
        ["중복 관측 (B)", get("a_dup_bytes"), get("b_dup_bytes")],
    ] {
        row(out, &cells);
    }
    writeln!(
        out,
        "\n광고 MSS (B): A {} · B {}",
        get("a_mss"),
        get("b_mss")
    )
    .unwrap();
}
struct Report<'a> {
    tab: &'a Tab,
    sample: &'a Snapshot,
    filter: &'a Filter,
    selected: usize,
    pinned: bool,
}
impl Report<'_> {
    fn range_label(&self, mode: Mode) -> String {
        let n = self.sample.rows.len();
        if mode == Mode::Selected {
            format!("현재 결과 {n}개 중 선택한 1개 · {}위", self.selected + 1)
        } else {
            format!("현재 결과 {n}개 중 상위 {}개", n.min(LIMIT))
        }
    }
    fn markdown(&self, mode: Mode) -> String {
        let tab = self.tab;
        let sample = self.sample;
        let mut conditions = self.filter.clone();
        conditions.sort = Sort::Default;
        let expr = conditions.expression();
        let sort = match self.filter.sort {
            Sort::Default if tab.inline => Sort::Memory,
            Sort::Default => Sort::Age,
            s => s,
        };
        let sort_key = sort.key();
        let sort_label = match sort {
            Sort::Retrans => "누적 재전송",
            Sort::Idle => "유휴 시간",
            _ => metric_label(&sort_key),
        };
        let mut out = format!("# {} TCP 세션\n\n", tab.name);
        for (label, text) in [
            (
                "표본",
                format!(
                    "{} #{}",
                    if self.pinned { "고정" } else { "실시간" },
                    stat(&sample.status, "sample").unwrap_or("—")
                ),
            ),
            ("표본 완료 시각", local_timestamp(sample.completed_at)),
            ("관측 위치", tab.origin.clone()),
            ("수집 설정", tab.scope.clone()),
            (
                "조회 필터",
                if expr.is_empty() {
                    "전체".into()
                } else {
                    expr
                },
            ),
            ("정렬", format!("{sort_label} 내림차순")),
            ("내보낸 범위", self.range_label(mode)),
        ] {
            writeln!(out, "- {label}: {}", escape(&text)).unwrap();
        }
        out.push('\n');
        let range = mode.range(sample.rows.len(), self.selected);
        if tab.inline {
            header(
                &mut out,
                &[
                    "번호",
                    "로컬 주소",
                    "상대 주소",
                    "상태",
                    "관측 시간 (초)",
                    "누적 통신량 (B)",
                    "소켓 버퍼 (B)",
                    "RTT (µs)",
                    "누적 재전송 (세그먼트)",
                ],
            );
        } else {
            header(
                &mut out,
                &[
                    "번호",
                    "끝점 A",
                    "끝점 B",
                    "A→B (B)",
                    "B→A (B)",
                    "A→B 최근 RX",
                    "B→A 최근 RX",
                ],
            );
        }
        for i in range.clone() {
            let c = &sample.rows[i].cells;
            let rank = (i + 1).to_string();
            if tab.inline {
                row(
                    &mut out,
                    &[
                        &rank,
                        &c[2],
                        &c[3],
                        &value(&c[4], 4, true),
                        &c[5],
                        &c[19],
                        &c[8],
                        &c[9],
                        &c[11],
                    ],
                );
            } else {
                row(&mut out, &[&rank, &c[1], &c[2], &c[4], &c[5], &c[8], &c[9]]);
            }
        }
        if mode != Mode::Summary {
            for i in range {
                let r = &sample.rows[i];
                let a = if tab.inline { 2 } else { 1 };
                writeln!(
                    out,
                    "\n### 세션 {:03} · {} ↔ {}\n",
                    i + 1,
                    escape(&r.cells[a]),
                    escape(&r.cells[a + 1])
                )
                .unwrap();
                if tab.inline {
                    socket_detail(&mut out, r);
                } else {
                    mirror_detail(&mut out, r);
                }
            }
        }
        out
    }
}

fn clipboard_sequence(text: &str) -> Vec<u8> {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut seq = b"\x1b]52;c;".to_vec();
    for group in text.as_bytes().chunks(3) {
        let n = u32::from_be_bytes([
            0,
            group[0],
            group.get(1).copied().unwrap_or(0),
            group.get(2).copied().unwrap_or(0),
        ]);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            seq.push(if i > group.len() {
                b'='
            } else {
                DIGITS[((n >> shift) & 63) as usize]
            });
        }
    }
    seq.push(7);
    seq
}

// Prepare the whole document in the same directory before publishing it.
fn save(path: &Path, text: &str, overwrite: bool) -> io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("파일 경로가 필요합니다"))?;
    let (tmp, mut file) = loop {
        let name = parent.join(format!(
            ".session-finder-{}-{}.tmp",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&name)
        {
            Ok(f) => break (name, f),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let result = (|| {
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        if overwrite {
            fs::rename(&tmp, path)
        } else {
            fs::hard_link(&tmp, path)
        }
    })();
    if !overwrite || result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

#[derive(PartialEq)]
enum Dialog {
    Options,
    Path,
    Overwrite,
}
pub(super) fn show(
    terminal: &mut Ui,
    tab: &Tab,
    sample: &Snapshot,
    filter: &Filter,
    selected: usize,
    pinned: bool,
) -> Result<()> {
    let report = Report {
        tab,
        sample,
        filter,
        selected,
        pinned,
    };
    let stamp = local_timestamp(sample.completed_at);
    let date = stamp
        .split('.')
        .next()
        .unwrap_or(&stamp)
        .replace(['-', ':'], "")
        .replace('T', "_");
    let filename = format!(
        "session-finder_{}_{date}.md",
        if tab.inline { "socket" } else { "mirror" }
    );
    let mut path = std::env::current_dir()
        .unwrap_or_else(|_| ".".into())
        .join(filename)
        .display()
        .to_string();
    let mut choice = 0;
    let mut dialog = Dialog::Options;
    let mut message = String::new();
    loop {
        let mode = Mode::from_index(choice);
        terminal.draw(|frame| {
            let mut body = format!(
                "{} · {} 표본 #{} · {}\n{}\n\n",
                tab.name,
                if pinned { "고정" } else { "실시간" },
                stat(&sample.status, "sample").unwrap_or("—"),
                stamp,
                report.range_label(mode)
            );
            match dialog {
                Dialog::Options => {
                    for (i, name) in MODES.iter().enumerate() {
                        writeln!(body, "{} {name}", if i == choice { "›" } else { " " }).unwrap();
                    }
                    body.push_str("\n↑↓ 범위 선택 · c 클립보드 복사 · s 파일 저장 · Esc 닫기");
                }
                Dialog::Path => write!(
                    body,
                    "실행 장비의 저장 경로\n{path}▏\n\nEnter 저장 · Ctrl+U 지우기 · Esc 취소"
                )
                .unwrap(),
                Dialog::Overwrite => write!(
                    body,
                    "기존 파일을 덮어쓸까요?\n{path}\n\ny 덮어쓰기 · n / Esc 취소"
                )
                .unwrap(),
            }
            if !message.is_empty() {
                write!(body, "\n\n{message}").unwrap();
            }
            frame.render_widget(
                Paragraph::new(body)
                    .wrap(Wrap { trim: false })
                    .block(Block::bordered().title(" Markdown 내보내기 ")),
                frame.area(),
            );
        })?;
        let Event::Key(k) = event::read()? else {
            continue;
        };
        if k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL) {
            return Ok(());
        }
        match dialog {
            Dialog::Options => match k.code {
                KeyCode::Up | KeyCode::Char('k') => choice = choice.saturating_sub(1),
                KeyCode::Down | KeyCode::Char('j') => choice = (choice + 1).min(MODES.len() - 1),
                KeyCode::Esc | KeyCode::Char('q') => return Ok(()),
                KeyCode::Char('s') => {
                    dialog = Dialog::Path;
                    message.clear();
                }
                KeyCode::Char('c') => {
                    let mut stdout = io::stdout().lock();
                    message = match stdout
                        .write_all(&clipboard_sequence(&report.markdown(mode)))
                        .and_then(|_| stdout.flush())
                    {
                        Ok(()) => "클립보드 복사 요청을 보냈습니다".into(),
                        Err(e) => format!("복사 요청 실패 · {e}"),
                    };
                }
                _ => (),
            },
            Dialog::Path | Dialog::Overwrite => {
                match (&dialog, k.code) {
                    (Dialog::Path, KeyCode::Esc) => {
                        dialog = Dialog::Options;
                        message.clear();
                        continue;
                    }
                    (Dialog::Overwrite, KeyCode::Esc | KeyCode::Char('n')) => {
                        dialog = Dialog::Path;
                        message.clear();
                        continue;
                    }
                    (Dialog::Path, KeyCode::Char('u'))
                        if k.modifiers.contains(KeyModifiers::CONTROL) =>
                    {
                        path.clear();
                        continue;
                    }
                    (Dialog::Path, KeyCode::Backspace) => {
                        path.pop();
                        continue;
                    }
                    (Dialog::Path, KeyCode::Char(c)) if !c.is_control() => {
                        path.push(c);
                        continue;
                    }
                    (Dialog::Path, KeyCode::Enter) | (Dialog::Overwrite, KeyCode::Char('y')) => (),
                    _ => continue,
                }
                let target = Path::new(&path);
                if target.file_name().is_none() || target.is_dir() {
                    message = "파일 이름을 입력하세요".into();
                    dialog = Dialog::Path;
                    continue;
                }
                match save(target, &report.markdown(mode), dialog == Dialog::Overwrite) {
                    Ok(()) => {
                        message = format!("저장했습니다 · {path}");
                        dialog = Dialog::Options;
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        dialog = Dialog::Overwrite;
                        message.clear();
                    }
                    Err(e) => {
                        message = format!("저장 실패 · {e}");
                        dialog = Dialog::Path;
                    }
                }
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clipboard_wraps_utf8_as_osc52() {
        for (input, encoded) in [("A", "QQ=="), ("AB", "QUI="), ("한", "7ZWc")] {
            assert_eq!(
                clipboard_sequence(input),
                format!("\x1b]52;c;{encoded}\x07").as_bytes()
            );
        }
    }
    #[test]
    fn save_requires_overwrite_for_existing_path() {
        let path = std::env::temp_dir().join(format!("sf-export-test-{}.md", std::process::id()));
        save(&path, "first", false).unwrap();
        assert_eq!(
            save(&path, "second", false).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), "first");
        save(&path, "second", true).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "second");
        fs::remove_file(path).unwrap();
    }
}
