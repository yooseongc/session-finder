use super::Ui;
use crate::Result;
use crossterm::event::{self, Event, KeyCode, MouseEventKind};
use ratatui::{
    layout::{Constraint, Layout},
    style::{Color, Style},
    widgets::{Block, Paragraph, Tabs, Wrap},
};

const USAGE:&str="설정 화면\nTab / Shift+Tab으로 항목을 이동합니다. 모드에서 ←→로 소켓과 미러를 전환합니다. 네임스페이스나 인터페이스 항목에서 Enter를 눌러 목록을 엽니다. 미러에서는 Space로 인터페이스를 선택하고 Enter로 적용합니다. Ctrl+U는 입력값을 지웁니다.\n\n시작과 중지\n시작 버튼에서 Enter를 누르거나 F5로 시작합니다. p로 현재 표본을 고정해 목록·상세·통계를 살펴봅니다. 고정한 최대 100행에서 f로 필터를 바꾸고 o로 정렬합니다. 필터에서 Ctrl+U, Enter를 누르면 고정한 행 전체가 다시 보입니다. 수집은 계속되며 p를 다시 누르면 최신 표본으로 돌아갑니다. 실행 중 s로 중지하면 설정을 바꿀 수 있습니다. 다시 시작하면 관측 시간과 카운터를 새로 집계합니다.\n\n조회\nTab은 목록·상세 전환, PgUp/PgDn은 한 화면 이동, ↑↓는 행 선택, ←→는 열 이동입니다. Enter로 선택한 세션의 상세를 열고 ↑↓로 스크롤합니다. e는 현재 표본의 Markdown 내보내기입니다. ↑↓로 상위 10개 요약·선택한 1개 상세·상위 10개 상세 중 선택하고 c로 복사하거나 s로 파일을 저장합니다. i는 수집 통계, f는 필터 편집, q는 종료입니다. 필터에서 Enter는 적용, Esc는 취소입니다.\n\n소켓에서는 실제 마크를 0x5000(16진수) 또는 20480(10진수)처럼 입력합니다. 기본 마크 0과 전체 마스크는 마크가 0인 소켓을 조회합니다. 필터 예시: memory=1048576 tcp and dst port 443. src는 로컬, dst는 피어입니다.";
const MEMORY:&str="소켓 버퍼 = rx_alloc + tx_queued\n한 소켓에서 현재 수신에 할당된 바이트와 송신 큐에 잡힌 바이트의 합입니다. 수신자가 데이터를 읽거나 송신 데이터가 확인되면 값이 줄 수 있습니다. 0 B도 유효한 표본입니다. 이 지표로 소켓의 전체 커널 메모리나 프로세스 RSS를 산출할 수는 없습니다.\n\nrx_alloc / rx_limit   수신에 할당한 메모리 / 수신 버퍼 한도(B). 할당량에는 커널 패킷 관리 비용이 포함됩니다.\ntx_queued / tx_limit   TCP 송신 큐에 할당한 메모리 / 송신 버퍼 한도(B).\ntx_alloc   전송을 위해 할당되어 하위 네트워크 계층에 남아 있는 메모리(B).\nfwd_alloc   소켓이 다음 할당에 쓸 수 있도록 확보한 메모리(B).\noptmem   소켓 옵션 등을 위한 추가 메모리(B).\nbacklog   소켓이 처리하기 전 backlog에 쌓인 패킷 메모리(B).\ndrops_pkts   소켓에서 드롭한 패킷 수.\n\n킵얼라이브 타이머   관측 시점에 만료까지 남은 시간(ms)과 현재 미응답 프로브 수입니다. 타이머 미관측만으로 설정 여부를 알 수 없습니다.\n\nAge ≥   첫 관측부터 지난 시간입니다. 수집 시작 전부터 연결되어 있었다면 실제 연결 시간은 더 깁니다.";
const PATH:&str="pmtu_B   커널이 이 소켓의 IP 경로에 대해 보고한 MTU(B). 경로에 따라 달라집니다.\nsnd_mss_B / MSS B   현재 송신 TCP 데이터의 최대 세그먼트 크기(B). IP/TCP 헤더와 옵션을 제외합니다.\nrcv_mss_B   커널이 수신 세그먼트에서 추정한 MSS(B).\nadvmss_B   로컬 경로 기준으로 피어에 광고하는 MSS(B).\n\nrtt_us / min_rtt_us / rttvar_us   평활 왕복 시간 / 관측 최소 왕복 시간 / 왕복 시간 편차(µs).\nrto_us / ato_us   재전송 타이머 / 지연 ACK 타이머 간격(µs).\ncongestion   소켓이 사용하는 혼잡 제어 알고리즘.\ncwnd_segs / Cwnd   혼잡 제어가 허용하는 송신 중 데이터의 윈도(세그먼트).\nssthresh_segs   slow start 임계값(세그먼트).\nsnd_wnd_B / rcv_wnd_B   피어 / 로컬이 광고한 수신 윈도(B).\nrcv_ssthresh_B / rcv_space_B   수신 윈도 증가 임계값 / 수신 버퍼 자동 조정에 쓰는 공간 추정치(B).";
const TRANSFER:&str="segs_in / segs_out   수신 / 송신 TCP 세그먼트 누계.\ndata_segs_in / data_segs_out   데이터가 있는 수신 / 송신 세그먼트 누계.\nunacked / sacked / lost   아직 누적 ACK되지 않은 세그먼트 / 선택 확인된 세그먼트 / 현재 손실로 판정한 세그먼트.\nretrans / total_retrans (Retrans Σ)   재전송 후 전송 중인 세그먼트 / 소켓의 누적 재전송 세그먼트.\ndelivered / delivered_ce   전달 확인된 패킷 / 그중 ECN 혼잡 표시와 함께 보고된 패킷 누계.\nreordering / reord_seen   재정렬 판정 임계값 / 재정렬을 감지한 횟수.\nrcv_ooopack / dsack_dups   순서가 뒤바뀌어 도착한 패킷 / DSACK으로 보고된 중복 세그먼트.\n\n누적 통신량은 sent_B + received_B이며 송신 재전송을 포함합니다.\nsent_B / received_B / acked_B   송신 / 수신 / 피어가 확인한 바이트 누계.\nretrans_B / notsent_B   누적 재전송 바이트 / TCP 쓰기 큐에서 아직 전송하지 않은 바이트.\npacing_Bps / delivery_Bps   커널의 송신 페이싱 속도 / ACK로 추정한 전달 속도(B/s).\nbusy_us / rwnd_limited_us / sndbuf_limited_us   송신 중이던 누적 시간 / 피어 수신 윈도에 제한된 시간 / 로컬 송신 버퍼에 제한된 시간(µs).";
const MIRROR:&str="조회 필터   tcp dst port 443처럼 입력합니다. src·dst는 실제 패킷의 출발·도착입니다. 관측된 방향 중 하나에서 식 전체가 맞으면 양방향 흐름을 표시합니다.\n광고 MSS는 각 송신자가 SYN 또는 SYN-ACK에서 알린 수신 한도입니다. 최대 관측 IP 크기는 해당 방향에서 본 가장 큰 IP 패킷의 바이트 수입니다. 경로 MTU는 별도 측정이 필요합니다.\nEndpoint A / B   IP·포트 순으로 정렬한 두 끝점입니다. A→B와 B→A는 이 순서 기준의 관측 방향입니다.\nA→B / B→A   방향별로 관측한 TCP 데이터 바이트. 재전송도 관측될 때마다 포함합니다.\nA pkts / B pkts   방향별 TCP 패킷 수. ACK처럼 데이터가 없는 패킷도 포함합니다.\nObserved / idle_ms   처음과 마지막 관측 사이의 기간 / 마지막 패킷 이후 지난 시간.\nA→B / B→A 최근 RX   방향별 마지막 수신 인터페이스.\n시퀀스 공백은 앞 구간을 건너뛴 횟수, 뒤늦은 공백 채움은 그 사이를 메운 세그먼트 수, 중복 관측은 최근 두 범위와 겹친 바이트입니다. 미러 누락·복제도 영향을 주므로 실제 손실·재전송과 구분합니다.\nVLAN   관측한 VLAN 식별자.\nstart / state   SYN부터 관측했는지 또는 중간 진입했는지와 FIN·RST 기반 종료 상태.\n\ninsert_failed   맵에 새 흐름을 넣지 못한 횟수. contention   갱신 경합으로 집계에서 빠진 패킷. unstable   표본에서 일관된 값을 읽지 못한 항목. unsupported / malformed   지원 범위 밖의 패킷 / 헤더가 올바르지 않은 패킷.\n\nMirror는 패킷으로 흐름을 추적하므로 소켓의 버퍼 사용량과 TCP_INFO를 제공하지 않습니다.";

pub(super) fn show(terminal: &mut Ui, socket: bool) -> Result<()> {
    let pages: &[(&str, &str)] = if socket {
        &[
            ("사용법", USAGE),
            ("버퍼", MEMORY),
            ("경로·지연", PATH),
            ("전송", TRANSFER),
            ("프록시 진단","o로 정렬 기준을 고르고 Enter로 적용합니다. 다음 표본에서 조건에 맞는 소켓을 큰 값 순으로 최대 100개 표시합니다.\n\n구간 버퍼는 선택한 netns·마크에서 관측한 ESTABLISHED와 CLOSE_WAIT 소켓 전체의 RX alloc + TX queued 합계입니다. Δ는 직전 정상 표본 대비 증감이며 소켓 생성·종료도 반영합니다. 제품 프로세스의 RSS·힙은 별도로 측정해야 합니다.\n\nRecv-Q는 로컬에서 아직 읽지 않은 수신 데이터, Send-Q는 아직 ACK되지 않은 송신 데이터(미전송 포함)입니다. 두 값의 단위는 바이트입니다. 버퍼 할당량에는 커널 관리 비용도 포함되므로 큐의 데이터 바이트와 값이 다를 수 있습니다.\n\nRTT는 이 구간에서 피어의 ACK를 관측한 평활 왕복 시간입니다. RTT·재전송과 큐가 함께 증가하는지 살펴보세요. 프록시 내부 처리 시간은 요청의 입출력 시각을 별도로 측정해야 합니다. 재전송 정렬은 연결 시작부터의 누계입니다."),
        ]
    } else {
        &[("사용법", USAGE), ("흐름", MIRROR)]
    };
    let mut page = 0usize;
    let mut scroll = 0u16;
    loop {
        let mut step = 1;
        terminal.draw(|f| {
            let [tabs, body, footer] = Layout::vertical([
                Constraint::Length(1),
                Constraint::Min(1),
                Constraint::Length(1),
            ])
            .areas(f.area());
            f.render_widget(
                Tabs::new(pages.iter().map(|p| p.0))
                    .select(page)
                    .highlight_style(Style::default().fg(Color::Black).bg(Color::LightCyan)),
                tabs,
            );
            let frame = Block::bordered().title(if socket {
                " 도움말 / 소켓 "
            } else {
                " 도움말 / 미러 "
            });
            let inner = frame.inner(body);
            step = inner.height.max(1);
            let content = Paragraph::new(pages[page].1).wrap(Wrap { trim: false });
            let max = content
                .line_count(inner.width.max(1))
                .saturating_sub(usize::from(inner.height));
            scroll = scroll.min(max as u16);
            f.render_widget(content.block(frame).scroll((scroll, 0)), body);
            f.render_widget(
                Paragraph::new("Tab / ←→ 주제   ↑↓ / PgUp·PgDn 스크롤   ? / Esc 닫기"),
                footer,
            );
        })?;
        match event::read()? {
            Event::Key(k) => match k.code {
                KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') => return Ok(()),
                KeyCode::Tab | KeyCode::Right => {
                    page = (page + 1) % pages.len();
                    scroll = 0;
                }
                KeyCode::BackTab | KeyCode::Left => {
                    page = (page + pages.len() - 1) % pages.len();
                    scroll = 0;
                }
                KeyCode::Down => scroll = scroll.saturating_add(1),
                KeyCode::Up => scroll = scroll.saturating_sub(1),
                KeyCode::PageDown => scroll = scroll.saturating_add(step),
                KeyCode::PageUp => scroll = scroll.saturating_sub(step),
                _ => (),
            },
            Event::Mouse(m) => match m.kind {
                MouseEventKind::ScrollDown => scroll = scroll.saturating_add(3),
                MouseEventKind::ScrollUp => scroll = scroll.saturating_sub(3),
                _ => (),
            },
            _ => (),
        }
    }
}
