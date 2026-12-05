use super::Tab;
use crate::view::{Record, Snapshot};
use ratatui::{
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Cell, Paragraph, Row, Table, TableState, Wrap},
    Frame,
};

const BASE: Color = Color::Rgb(17, 24, 33);
const PANEL: Color = Color::Rgb(22, 31, 42);
const INK: Color = Color::Rgb(227, 234, 239);
const MUTED: Color = Color::Rgb(156, 173, 187);
const EDGE: Color = Color::Rgb(64, 84, 101);
const ACCENT: Color = Color::Rgb(115, 220, 193);
const SELECT: Color = Color::Rgb(37, 66, 73);
const WARN: Color = Color::Rgb(255, 189, 109);

pub(super) struct ViewState<'a> {
    pub tab: &'a Tab,
    pub selected: usize,
    pub offset: usize,
    pub details: bool,
    pub side_focus: bool,
    pub detail_scroll: u16,
    pub diagnostics: bool,
    pub sample: Option<&'a Snapshot>,
    pub error: Option<&'a str>,
    pub message: &'a str,
    pub filter: &'a str,
    pub pending: bool,
    pub pinned: Option<usize>,
    pub edit: Option<&'a str>,
}
fn ink(c: Color) -> Style {
    Style::default().fg(c)
}
fn bold(c: Color) -> Style {
    ink(c).add_modifier(Modifier::BOLD)
}
fn block(title: String) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(ink(EDGE))
        .style(ink(INK).bg(PANEL))
        .title(Line::styled(format!(" {title} "), bold(INK)))
}
fn bytes(v: &str) -> String {
    let Ok(n) = v.parse::<u128>() else {
        return v.into();
    };
    for (size, unit) in [
        (1u128 << 40, "TiB"),
        (1 << 30, "GiB"),
        (1 << 20, "MiB"),
        (1 << 10, "KiB"),
    ] {
        if n >= size {
            return format!("{:.1} {unit}", n as f64 / size as f64);
        }
    }
    format!("{n} B")
}
fn duration(s: u64) -> String {
    if s >= 3600 {
        format!("{}h {:02}m", s / 3600, s / 60 % 60)
    } else if s >= 60 {
        format!("{}m {:02}s", s / 60, s % 60)
    } else {
        format!("{s}s")
    }
}

// Primary columns are ordered by operational relevance. Exact values are also
// available in the inspector, including fields outside the horizontal viewport.
struct Column {
    index: usize,
    title: &'static str,
    width: u16,
    numeric: bool,
}
const fn col(index: usize, title: &'static str, width: u16, numeric: bool) -> Column {
    Column {
        index,
        title,
        width,
        numeric,
    }
}
const INLINE: [Column; 20] = [
    col(2, "로컬 주소", 23, false),
    col(3, "상대 주소", 23, false),
    col(4, "상태", 12, false),
    col(5, "시간", 9, true),
    col(19, "누적 통신량", 13, true),
    col(8, "소켓 버퍼", 11, true),
    col(9, "RTT µs", 9, true),
    col(10, "Cwnd", 6, true),
    col(11, "재전송 Σ", 9, true),
    col(17, "Recv-Q B", 10, true),
    col(18, "Send-Q B", 10, true),
    col(12, "혼잡 제어", 11, false),
    col(13, "RTO µs", 9, true),
    col(14, "MSS B", 7, true),
    col(15, "미확인", 8, true),
    col(16, "손실", 6, true),
    col(6, "수신 할당", 11, true),
    col(7, "송신 대기", 11, true),
    col(22, "킵얼라이브", 12, false),
    col(1, "마크", 8, false),
];
pub(super) fn last_column(inline: bool) -> usize {
    if inline {
        INLINE.len() - 1
    } else {
        MIRROR.len() - 1
    }
}
const MIRROR: [Column; 10] = [
    col(1, "끝점 A", 23, false),
    col(2, "끝점 B", 23, false),
    col(8, "A→B 최근 RX", 15, false),
    col(9, "B→A 최근 RX", 15, false),
    col(4, "A → B", 11, true),
    col(5, "B → A", 11, true),
    col(0, "관측 시간", 9, true),
    col(3, "VLAN", 6, true),
    col(6, "A 패킷", 9, true),
    col(7, "B 패킷", 9, true),
];

pub(super) fn value(raw: &str, index: usize, inline: bool) -> String {
    match (inline, index) {
        (true, 22) => if raw == "observed" {
            "관측됨"
        } else {
            "미관측"
        }
        .into(),
        (true, 6..=8 | 19) | (false, 4 | 5) => bytes(raw),
        (true, 4) => match raw {
            "1" => "ESTABLISHED",
            "8" => "CLOSE_WAIT",
            state => state,
        }
        .into(),
        (true, 5) => duration(raw.parse().unwrap_or(0)),
        (false, 0) => {
            let ms = raw.parse().unwrap_or(0);
            if ms < 1000 {
                format!("{ms}ms")
            } else {
                duration(ms / 1000)
            }
        }
        (false, 3) if raw == "65535" => "—".into(),
        _ => raw.into(),
    }
}
fn records(f: &mut Frame, area: Rect, s: &ViewState, tab: &Tab) {
    let panel = block(format!("세션 / {}", tab.name));
    let inner = panel.inner(area);
    f.render_widget(panel, area);
    let Some(sample) = s.sample else {
        f.render_widget(Paragraph::new("첫 표본 대기 중").style(ink(MUTED)), inner);
        return;
    };
    if sample.rows.is_empty() {
        f.render_widget(
            Paragraph::new("조건에 맞는 세션 없음").style(ink(MUTED)),
            inner,
        );
        return;
    }
    let schema: &[Column] = if tab.inline { &INLINE } else { &MIRROR };
    let leading = match stat(&sample.status, "sort") {
        Some("rx") => Some(6),
        Some("bytes") => Some(19),
        Some("tx") => Some(7),
        Some("rtt") => Some(9),
        Some("retrans") => Some(11),
        Some("recvq") => Some(17),
        Some("sendq") => Some(18),
        Some("age") if tab.inline => Some(5),
        _ => None,
    };
    // Sorting only promotes metrics after the fixed leading columns.
    let (fixed, metrics) = schema.split_at(if tab.inline { 5 } else { 2 });
    let order = fixed
        .iter()
        .chain(metrics.iter().filter(|c| Some(c.index) == leading))
        .chain(metrics.iter().filter(|c| Some(c.index) != leading));
    let mut width = inner.width.saturating_sub(3);
    let mut visible = Vec::new();
    for c in order.skip(s.offset) {
        if width < Line::raw(c.title).width() as u16 + 1 && !visible.is_empty() {
            break;
        }
        let w = c.width.min(width);
        visible.push((c, w));
        width = width.saturating_sub(w + 1);
        if width == 0 {
            break;
        }
    }
    let cell = |text: String, right: bool| {
        Cell::from(Line::from(text).alignment(if right {
            Alignment::Right
        } else {
            Alignment::Left
        }))
    };
    let header =
        Row::new(visible.iter().map(|(c, _)| cell(c.title.into(), c.numeric))).style(bold(MUTED));
    let rows = sample.rows.iter().map(|r| {
        Row::new(
            visible
                .iter()
                .map(|(c, _)| cell(value(&r.cells[c.index], c.index, tab.inline), c.numeric)),
        )
    });
    let table = Table::new(rows, visible.iter().map(|(_, w)| Constraint::Length(*w)))
        .header(header)
        .column_spacing(1)
        .highlight_symbol("▸ ")
        .row_highlight_style(bold(ACCENT).bg(SELECT));
    let mut selection = TableState::default().with_selected(Some(s.selected));
    f.render_stateful_widget(table, inner, &mut selection);
}
#[derive(Default)]
pub(super) struct Navigation {
    pub list_rows: u16,
    pub detail_area: Rect,
    pub detail_rows: u16,
    pub max_scroll: u16,
}

fn inspect(
    f: &mut Frame,
    area: Rect,
    row: Option<&Record>,
    inline: bool,
    scroll: u16,
    focused: bool,
    nav: &mut Navigation,
) {
    use ratatui::widgets::{Scrollbar, ScrollbarOrientation, ScrollbarState};
    let mut panel = block("선택한 세션".into());
    if focused {
        panel = panel.border_style(ink(ACCENT));
    }
    let mut body = panel.inner(area);
    nav.detail_area = area;
    nav.detail_rows = body.height.max(1);
    let mut lines = Vec::new();
    if let Some(r) = row {
        if inline {
            lines.push(Line::styled("연결", bold(ACCENT)));
            lines.push(Line::raw(format!("로컬  {}", r.cells[2])));
            lines.push(Line::raw(format!("상대  {}", r.cells[3])));
            lines.push(Line::raw(format!(
                "{} · 관측 ≥ {}초",
                value(&r.cells[4], 4, true),
                r.cells[5]
            )));
            lines.push(Line::raw(format!(
                "킵얼라이브 타이머  {}",
                value(&r.cells[22], 22, true)
            )));
            if r.cells[22] == "observed" {
                lines.push(Line::raw(format!("만료까지  {} ms", r.cells[23])));
                lines.push(Line::raw(format!("미응답 프로브  {}개", r.cells[24])));
            }
            lines.push(Line::default());
            lines.push(Line::styled("누적 통신량", bold(ACCENT)));
            lines.push(Line::raw(format!("합계  {} B", r.cells[19])));
            lines.push(Line::raw(format!(
                "수신  {} B   송신  {} B",
                r.cells[20], r.cells[21]
            )));
            lines.push(Line::default());
            lines.push(Line::styled("현재 소켓 버퍼", bold(ACCENT)));
            lines.push(Line::raw(format!("합계  {} B", r.cells[8])));
            lines.push(Line::raw(format!(
                "수신 할당  {} B   송신 대기  {} B",
                r.cells[6], r.cells[7]
            )));
            for section in r.detail.split(" | ").skip(1) {
                if let Some((name, metrics)) = section.split_once(": ") {
                    lines.push(Line::default());
                    lines.push(Line::styled(
                        if name == "TCP_INFO" {
                            "TCP 전송 지표"
                        } else {
                            "버퍼 세부 지표"
                        },
                        bold(ACCENT),
                    ));
                    for term in metrics.split_whitespace() {
                        if let Some((k, v)) = term.split_once('=') {
                            lines.push(Line::raw(format!("{}  {v}", metric_label(k))));
                        }
                    }
                }
            }
        } else {
            for (key, label) in [("first_at", "최초 관측"), ("last_at", "최근 관측")] {
                if let Some(t) = stat(&r.detail, key) {
                    lines.push(Line::raw(format!("{label}  {}", t.replace('T', " "))));
                }
            }
            for c in &MIRROR {
                lines.push(Line::raw(format!(
                    "{}  {}",
                    c.title,
                    value(&r.cells[c.index], c.index, false)
                )));
            }
            for (k, v) in r
                .detail
                .split_whitespace()
                .filter_map(|t| t.split_once('='))
                .filter(|(k, _)| !matches!(*k, "first_ns" | "first_at" | "last_at"))
            {
                lines.push(Line::raw(format!(
                    "{}  {}",
                    metric_label(k),
                    metric_label(v)
                )));
            }
        }
    } else {
        lines.push(Line::raw("선택한 세션 없음"));
    }
    let text = Paragraph::new(lines).wrap(Wrap { trim: false });
    let height = text.line_count(body.width.max(1));
    if height > usize::from(body.height) {
        body.width = body.width.saturating_sub(1);
    }
    let height = text.line_count(body.width.max(1)).min(u16::MAX as usize) as u16;
    nav.max_scroll = height.saturating_sub(body.height);
    let pos = scroll.min(nav.max_scroll);
    if nav.max_scroll > 0 {
        panel = panel.title_bottom(format!(
            " {}–{} / {}줄 · {} ",
            pos + 1,
            pos + body.height,
            height,
            if focused { "PgUp/PgDn" } else { "Tab 이동" }
        ));
    }
    f.render_widget(panel, area);
    f.render_widget(text.scroll((pos, 0)), body);
    if nav.max_scroll > 0 && body.height > 0 {
        let rail = Rect::new(body.right(), body.y, 1, body.height);
        let mut state = ScrollbarState::new(usize::from(nav.max_scroll) + 1)
            .position(pos.into())
            .viewport_content_length(body.height.into());
        f.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight),
            rail,
            &mut state,
        );
    }
}
pub(super) fn metric_label(key: &str) -> &str {
    match key {
        "total_bytes" => "누적 관측 통신량 (B)",
        "a_mss" => "A 광고 MSS (B)",
        "b_mss" => "B 광고 MSS (B)",
        "a_max_ip_bytes" => "A→B 최대 관측 IP 크기 (B)",
        "b_max_ip_bytes" => "B→A 최대 관측 IP 크기 (B)",
        "unobserved" => "미관측",
        "a_gaps" => "A→B 시퀀스 공백 (회)",
        "b_gaps" => "B→A 시퀀스 공백 (회)",
        "a_fills" => "A→B 뒤늦은 공백 채움 (회)",
        "b_fills" => "B→A 뒤늦은 공백 채움 (회)",
        "a_dup_bytes" => "A→B 중복 관측 (B)",
        "b_dup_bytes" => "B→A 중복 관측 (B)",
        "congestion" => "혼잡 제어",
        "rtt_us" => "평활 RTT (µs)",
        "rttvar_us" => "RTT 편차 (µs)",
        "rto_us" => "재전송 제한 시간 (µs)",
        "cwnd_segs" => "혼잡 윈도 (세그먼트)",
        "ssthresh_segs" => "느린 시작 임계값 (세그먼트)",
        "snd_mss_B" => "송신 MSS (B)",
        "rcv_mss_B" => "수신 MSS (B)",
        "pmtu_B" => "경로 MTU (B)",
        "unacked" => "미확인 세그먼트",
        "lost" => "손실 세그먼트",
        "retrans" => "재전송 중인 세그먼트",
        "total_retrans" => "누적 재전송 세그먼트",
        "segs_out" => "송신 세그먼트",
        "segs_in" => "수신 세그먼트",
        "notsent_B" => "미전송 (B)",
        "min_rtt_us" => "최소 RTT (µs)",
        "ato_us" => "지연 ACK 타이머 (µs)",
        "sacked" => "선택 확인 세그먼트",
        "rcv_ssthresh_B" => "수신 윈도 증가 임계값 (B)",
        "advmss_B" => "광고 MSS (B)",
        "reordering" => "재정렬 임계값",
        "rcv_space_B" => "수신 공간 추정 (B)",
        "data_segs_in" => "수신 데이터 세그먼트",
        "data_segs_out" => "송신 데이터 세그먼트",
        "delivered" => "전달 확인 패킷",
        "delivered_ce" => "혼잡 표시 전달 패킷",
        "dsack_dups" => "중복 확인 세그먼트",
        "reord_seen" => "재정렬 횟수",
        "rcv_ooopack" => "비순차 수신 패킷",
        "snd_wnd_B" => "송신 윈도 (B)",
        "rcv_wnd_B" => "수신 윈도 (B)",
        "pacing_Bps" => "송신 페이싱 속도 (B/s)",
        "acked_B" => "확인된 송신 (B)",
        "received_B" => "누적 수신 (B)",
        "delivery_Bps" => "전달 속도 (B/s)",
        "sent_B" => "누적 송신 (B)",
        "retrans_B" => "누적 재전송 (B)",
        "busy_us" => "누적 송신 활동 (µs)",
        "rwnd_limited_us" => "수신 윈도 제한 (µs)",
        "sndbuf_limited_us" => "송신 버퍼 제한 (µs)",
        "rx_alloc" => "수신 할당 (B)",
        "rx_limit" => "수신 버퍼 한도 (B)",
        "tx_alloc" => "송신 할당 (B)",
        "tx_limit" => "송신 버퍼 한도 (B)",
        "fwd_alloc" => "선할당 (B)",
        "tx_queued" => "송신 대기 할당 (B)",
        "optmem" => "옵션 메모리 (B)",
        "backlog" => "처리 대기 메모리 (B)",
        "drops_pkts" => "드롭 패킷",
        "sample" => "표본 번호",
        "sockets" => "소켓 수",
        "tuples" => "흐름 수",
        "scope_buffers" => "구간 버퍼 (B)",
        "delta_bytes" => "버퍼 증감 (B)",
        "sort" => "정렬",
        "dump_ms" => "수집 시간 (ms)",
        "insert_failed" => "흐름 추가 실패",
        "xdp_rx" => "XDP 수신 패킷",
        "tracked_packets" => "TCP 집계 패킷",
        "other_protocol" => "기타 프로토콜",
        "filter_rejected" => "수집 필터 제외",
        "contention" => "갱신 경합",
        "unstable" => "불안정 표본",
        "malformed" => "손상 헤더",
        "unsupported" => "미지원 패킷",
        "expiry_candidates" => "만료 후보",
        "state" => "상태",
        "start" => "관측 시작",
        "idle_ms" => "유휴 시간 (ms)",
        "first_ns" => "첫 관측 시각 (ns)",
        "midstream" => "연결 도중",
        "OPEN" => "열림",
        "memory" => "소켓 버퍼",
        "rx" => "수신 할당",
        "tx" => "송신 대기",
        "rtt" => "RTT",
        "recvq" => "수신 큐",
        "sendq" => "송신 큐",
        "age" => "관측 시간",
        "bytes" => "누적 통신량",
        _ => key,
    }
}
pub(super) fn stat<'a>(status: &'a str, key: &str) -> Option<&'a str> {
    status
        .split_whitespace()
        .filter_map(|s| s.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v)
}

pub(super) fn stop_button(width: u16) -> Rect {
    Rect::new(width.saturating_sub(13), 0, width.min(13), 1)
}
pub(super) fn draw(f: &mut Frame, s: &ViewState) -> Navigation {
    let mut nav = Navigation::default();
    let area = f.area();
    f.render_widget(Block::default().style(ink(INK).bg(BASE)), area);
    let tab = s.tab;
    let compact = area.width < 85;
    let notice = s
        .error
        .or_else(|| (!s.message.is_empty()).then_some(s.message));
    let [mast, clocks, origin, scope, summary, warning, body, filter, help] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(if compact { 2 } else { 1 }),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(u16::from(notice.is_some())),
        Constraint::Min(1),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(area);
    let current = crate::view::local_timestamp(std::time::SystemTime::now()).replace('T', " ");
    let sample_time = s
        .sample
        .map(|v| crate::view::local_timestamp(v.completed_at).replace('T', " "))
        .unwrap_or_else(|| "—".into());
    let separator = if compact { "\n" } else { "    " };
    f.render_widget(
        Paragraph::new(format!(
            " 현재 시각  {current}{separator} 표본 완료  {sample_time}"
        ))
        .style(ink(INK)),
        clocks,
    );
    let [brand, fresh, stop] = Layout::horizontal([
        Constraint::Fill(1),
        Constraint::Length(20),
        Constraint::Length(13),
    ])
    .areas(mast);
    f.render_widget(
        Paragraph::new("[ 중지 · s ]").style(bold(BASE).bg(WARN)),
        stop,
    );
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" SESSION FINDER ", bold(BASE).bg(ACCENT)),
            Span::styled(
                if tab.inline {
                    "  소켓 / TCP"
                } else {
                    "  미러 / TCP"
                },
                bold(MUTED),
            ),
        ])),
        brand,
    );
    let freshness = if s.pinned.is_some() {
        format!(
            "표본 고정 #{}",
            s.sample
                .and_then(|v| stat(&v.status, "sample"))
                .unwrap_or("—")
        )
    } else if s.error.is_some() {
        "갱신 지연".into()
    } else if let Some(snapshot) = s.sample {
        format!("{}초 전 갱신", snapshot.at.elapsed().as_secs())
    } else {
        "대기 중".into()
    };
    f.render_widget(
        Paragraph::new(freshness)
            .right_aligned()
            .style(ink(if s.error.is_some() { WARN } else { ACCENT })),
        fresh,
    );
    f.render_widget(
        Paragraph::new(format!(" 관측 위치  {}", tab.origin)).style(bold(INK)),
        origin,
    );
    f.render_widget(
        Paragraph::new(format!(
            " 수집 조건 · {}  {}",
            if tab.inline { "SOCK_DIAG" } else { "XDP" },
            tab.scope
        ))
        .style(ink(MUTED)),
        scope,
    );
    if let Some(snapshot) = s.sample {
        let status = snapshot.status.as_str();
        let count = stat(status, if tab.inline { "sockets" } else { "tuples" }).unwrap_or("0");
        let mut parts = vec![
            Span::styled(
                format!(" {count} {}", if tab.inline { "소켓" } else { "흐름" }),
                bold(INK),
            ),
            Span::styled(
                match s.pinned {
                    Some(n) => format!(" · 고정 {n}개 중 {}개 표시", snapshot.rows.len()),
                    None => format!(" · {}개 표시", snapshot.rows.len()),
                },
                ink(MUTED),
            ),
        ];
        if let (Some(rx), Some(tcp)) = (stat(status, "xdp_rx"), stat(status, "tracked_packets")) {
            parts.push(Span::styled(
                format!(" · XDP 수신 {rx} · TCP 집계 {tcp}"),
                ink(ACCENT),
            ));
        }
        if let Some(ms) = stat(status, "dump_ms") {
            if let (Some(total), Some(delta), Some(sort)) = (
                stat(status, "scope_buffers"),
                stat(status, "delta_bytes"),
                stat(status, "sort"),
            ) {
                parts.push(Span::styled(
                    format!(
                        "  구간 버퍼 {}  Δ {delta} B  ↓ {}",
                        bytes(total),
                        metric_label(sort)
                    ),
                    bold(ACCENT),
                ));
            }
            parts.push(Span::styled(format!("    수집 {ms} ms"), ink(MUTED)));
        }
        for key in [
            "insert_failed",
            "contention",
            "unstable",
            "malformed",
            "unsupported",
        ] {
            if let Some(v) = stat(status, key).filter(|v| *v != "0") {
                parts.push(Span::styled(
                    format!("   {} {v}", metric_label(key)),
                    ink(WARN),
                ));
            }
        }
        f.render_widget(Paragraph::new(Line::from(parts)), summary);
    }
    if let Some(msg) = notice {
        f.render_widget(Paragraph::new(msg).style(ink(WARN)), warning);
    }
    let row = s.sample.and_then(|snapshot| snapshot.rows.get(s.selected));
    nav.list_rows = body.height.saturating_sub(3).max(1);
    if s.diagnostics {
        let mut lines = Vec::new();
        if let Some(sample) = s.sample {
            let status = &sample.status;
            for (key, label) in [
                ("collect_ms", "최근 수집 시간 (ms)"),
                ("interval_ms", "실제 표본 간격 (ms)"),
                ("peak60_ms", "최근 60개 최대 수집 시간 (ms)"),
            ] {
                lines.push(Line::raw(format!(
                    "{label}  {}",
                    stat(status, key).unwrap_or("—")
                )));
            }
            for nic in &sample.interfaces {
                lines.push(Line::raw(format!(
                    "{}  XDP 수신 {} · TCP 집계 {} · 수신 {}/s",
                    nic.name,
                    nic.rx,
                    nic.tracked,
                    nic.pps.map_or_else(|| "—".into(), |n| format!("{n:.1}"))
                )));
            }
            lines.extend(
                status
                    .split_whitespace()
                    .filter_map(|p| p.split_once('='))
                    .filter(|(k, _)| {
                        !matches!(*k, "collect_ms" | "interval_ms" | "peak60_ms" | "dump_ms")
                    })
                    .map(|(k, v)| Line::raw(format!("{}  {}", metric_label(k), metric_label(v)))),
            );
        }
        let panel = block("수집 통계".into());
        let inner = panel.inner(body);
        nav.detail_rows = inner.height.max(1);
        let info = Paragraph::new(lines).wrap(Wrap { trim: false });
        nav.max_scroll = (info.line_count(inner.width.max(1)).min(u16::MAX as usize) as u16)
            .saturating_sub(inner.height);
        let panel = if nav.max_scroll > 0 {
            panel.title_bottom(" ↑↓ · PgUp/PgDn 이동 ")
        } else {
            panel
        };
        f.render_widget(
            info.scroll((s.detail_scroll.min(nav.max_scroll), 0))
                .block(panel),
            body,
        );
    } else if s.details {
        inspect(f, body, row, tab.inline, s.detail_scroll, true, &mut nav);
    } else if area.width >= 128 {
        let [list, detail] = Layout::horizontal([
            Constraint::Fill(1),
            Constraint::Length((area.width / 3).clamp(37, 82)),
        ])
        .areas(body);
        records(f, list, s, tab);
        inspect(
            f,
            detail,
            row,
            tab.inline,
            s.detail_scroll,
            s.side_focus,
            &mut nav,
        );
    } else {
        records(f, body, s, tab);
    }
    let editing = s.edit.is_some();
    let expression = s.edit.unwrap_or(s.filter);
    let target = match s.pinned {
        Some(n) => format!("고정 {n}행"),
        None if tab.inline => "수집 조건 내 전체 소켓".into(),
        None => "수집 조건 내 전체 흐름".into(),
    };
    let label = format!(
        " {} · {target}  ",
        if editing {
            "필터 편집"
        } else {
            "조회 필터"
        }
    );
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(label, bold(if editing { ACCENT } else { MUTED })),
            Span::raw(if expression.is_empty() && !editing {
                "전체 세션"
            } else {
                expression
            }),
            Span::styled(
                if editing {
                    "▏"
                } else if s.pending {
                    "  · 다음 표본에 적용"
                } else {
                    ""
                },
                ink(ACCENT),
            ),
        ])),
        filter,
    );
    let keys = if editing {
        if tab.inline {
            "Enter 적용 · Esc 취소   memory=1048576 tcp and dst port 443"
        } else {
            "Enter 적용 · Esc 취소   age=30 sort=bytes tcp dst port 443"
        }
    } else if s.details {
        "? 도움말 · PgUp/PgDn 이동 · Enter 목록 · s 중지 · q 종료"
    } else if compact {
        "? 도움말 · PgUp/PgDn 이동 · Enter 상세 · f 필터 · q 종료"
    } else {
        "? 도움말 · PgUp/PgDn 이동 · Tab 패널 · Enter 상세 · f 필터 · i 통계 · q 종료"
    };
    f.render_widget(
        Paragraph::new(format!(
            " {} · {}{keys}",
            if s.pinned.is_some() {
                "p 실시간 복귀"
            } else {
                "p 표본 고정"
            },
            if !editing {
                "e 내보내기 · o 정렬 · "
            } else {
                ""
            }
        ))
        .style(ink(MUTED).bg(PANEL)),
        help,
    );
    nav
}
