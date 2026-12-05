"""Long-running collector and interactive terminal tests inside the Linux guest."""
import os
from datetime import datetime, timedelta
import queue
import re
import resource
import socket
import struct
import subprocess
import threading
import time

from lab import BIN, POPULATION, command, frame, setup_veth


def mirrored(reverse, size, port=40000, vlan=120, service=443, **tcp):
    packet = bytearray(frame(reverse, size, service=service, **tcp))
    struct.pack_into("!H", packet, 36 if reverse else 34, port)
    return packet[:12] + struct.pack("!HH", 0x8100, vlan) + packet[12:]


def lifetime():
    args = [BIN, "mirror", "--iface", "sf-rx", "--iface", "sf-tx", "--seconds", "2", "--details",
            "--port", "440-445", "--vlan", "120", "--cidr", "192.0.2.1/32"]
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as p, socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as tx:
        ready = p.stderr.readline()
        assert "attached generic" in ready, ready + p.stderr.read()
        tx.bind(("sf-tx", 0))
        def send(reverse, size, **kwargs):
            tx.send(mirrored(reverse, size, **kwargs))
        send(False, 0, flags=2, seq=10, options=bytes.fromhex("03030701020405b4"))
        send(False, 3, seq=11)
        send(False, 0, flags=2, seq=10, options=bytes.fromhex("03030701020405b4"))
        send(False, 0, flags=17)
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as other:
            other.bind(("sf-rx", 0))
            other.send(mirrored(True, 9, flags=18, options=bytes.fromhex("02040578")))
        send(False, 0, port=40001, flags=17)
        send(True, 0, port=40001, flags=17)
        send(False, 2, port=40002)
        send(True, 0, port=40002, flags=20)
        send(False, 3, vlan=121)
        send(False, 3, service=80)
        for seq,length in [(100,8),(116,4),(108,8),(114,8)]:
            send(False,length,port=40003,seq=seq)
        wrong_cidr = bytearray(mirrored(False, 3))
        wrong_cidr[30:34] = socket.inet_aton("198.51.100.1")
        tx.send(wrong_cidr)
        out, err = p.communicate(timeout=10)
        assert p.returncode == 0, err
    assert "tuples=4 " in out, out
    stats=dict(term.split("=",1) for term in out.splitlines()[0][2:].split())
    ingress=[socket.if_nametoindex(dev) for dev in ("sf-rx","sf-tx")]
    assert [int(stats[f"if{i}_tcp"]) for i in ingress] == [12,1], stats
    assert sum(int(stats[f"if{i}_rx"]) for i in ingress) == int(stats["xdp_rx"]), stats
    assert stats["interval_ms"] == "—" and stats["collect_ms"] == stats["peak60_ms"], stats
    observed=next(line for line in out.splitlines() if ":40003 " in line)
    assert "a_mss=unobserved b_mss=unobserved a_max_ip_bytes=48 b_max_ip_bytes=unobserved" in observed, observed
    handshake=next(line for line in out.splitlines() if ":40000 " in line)
    assert "a_mss=1460 b_mss=1400 a_max_ip_bytes=48 b_max_ip_bytes=53" in handshake, handshake
    fields=dict(t.split("=",1) for t in observed.split() if "=" in t)
    first,last=(datetime.fromisoformat(fields[key]) for key in ("first_at","last_at"))
    assert first.utcoffset()==timedelta(hours=9) and first <= last,fields
    assert abs(last.timestamp()-time.time())<15,fields
    assert "a_gaps=1 b_gaps=0 a_fills=1 b_fills=0 a_dup_bytes=6 b_dup_bytes=0" in observed,observed
    for expected in ("3 9 4 1 sf-rx sf-tx state=FIN-A start=SYN", "0 0 1 1 sf-rx sf-rx state=CLOSED start=midstream",
                     "2 0 1 1 sf-rx sf-rx state=RST start=midstream"):
        assert expected in out, out
    print("PASS lifecycle: SYN retransmit, half close, both FIN, RST, midstream, CIDR/VLAN/port")


def churn():
    args = [BIN, "mirror", "--iface", "sf-rx", "--port", "443", "--watch", "--seconds", "1",
            "--idle", "4", "--capacity", str(POPULATION)]
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as p, socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as tx:
        try:
            ready = p.stderr.readline()
            assert "attached generic" in ready, ready + p.stderr.read()
            summaries = queue.Queue()
            def read():
                for line in p.stdout:
                    if line.startswith("#"):
                        summaries.put(line.strip())
            reader = threading.Thread(target=read, daemon=True)
            reader.start()
            tx.bind(("sf-tx", 0))
            def wait_for(predicate):
                deadline = time.monotonic()+20
                last = ""
                while time.monotonic()<deadline:
                    try:
                        last = summaries.get(timeout=1)
                    except queue.Empty:
                        continue
                    if predicate(last):
                        return last
                raise AssertionError(f"snapshot timeout: {last}")
            packet = bytearray(frame(False, 1))
            for batch in range(2):
                for i in range(POPULATION):
                    struct.pack_into("!I", packet, 26, 0x0a000001+i+batch*POPULATION)
                    tx.send(packet)
                wait_for(lambda s: f"tuples={POPULATION} " in s and "insert_failed=0 " in s)
                wait_for(lambda s: "tuples=0 " in s and "expiry_candidates=0 " in s)
        finally:
            p.terminate()
            p.wait(timeout=5)
    print("PASS churn: 3000 expired slots reused by 3000 different flows, insert_failed=0")


def terminal():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1",0))
        listener.listen()
        with socket.create_connection(listener.getsockname()) as client:
            server, _ = listener.accept()
            with server:
                server.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x123)
                server.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                client.sendall(bytes(8000))
                raw = command(BIN,"socket","--mark","0x123","--samples","1","--details",
                              "--filter",f"tcp and src port {server.getsockname()[1]}")
                row = raw.splitlines()[2].split()
                assert f"received_B={8000}" in raw and "rtt_us=" in raw and "rx_limit=" in raw,raw
                assert int(row[8]) == int(row[6])+int(row[7])
                assert len(command(BIN,"socket","--samples","1","--filter",f"src port {server.getsockname()[1]}").splitlines()) == 2
                # Ratatui emits cell diffs. Assert on the terminal's composed screen.
                tmux = ["tmux", "-L", "session-finder-test"]
                subprocess.run(tmux + ["new-session", "-d", "-x", "180", "-y", "32",
                               BIN, "tui", "--interval", "1"], check=True)
                def screen(needle, absent=None):
                    deadline = time.monotonic() + 8
                    while True:
                        out = command(*tmux, "capture-pane", "-p")
                        if needle in out and (absent is None or absent not in out):
                            return out
                        if time.monotonic() >= deadline:
                            raise AssertionError(out)
                        time.sleep(0.15)
                def key(*keys):
                    command(*tmux, "send-keys", *keys)
                def field(value):
                    command(*tmux, "send-keys", "-l", value)
                try:
                    command("mkdir", "-p", "/run/netns")
                    open("/run/netns/lab", "a").close()
                    command("mount", "--bind", "/proc/self/ns/net", "/run/netns/lab")
                    screen("중지됨")
                    key("?")
                    screen("도움말 / 소켓")
                    key("Tab")
                    screen("rx_alloc")
                    key("Tab")
                    screen("pmtu_B")
                    key("Escape")
                    key("BTab", "Enter")
                    screen("마크=0x0/0xffffffff")
                    key("s")
                    screen("중지됨")
                    key("Tab")
                    key("C-u")
                    field("0x12f")
                    key("Tab", "C-u")
                    field("0xff0")
                    key("Tab", "Enter")
                    screen("현재 네임스페이스")
                    screen("/run/netns/lab")
                    key("Down", "Enter", "Tab", "Tab", "Enter")
                    screen(row[2])
                    table=screen("누적 통신량", absent="Cookie")
                    header=next(line for line in table.splitlines() if "로컬 주소" in line)
                    labels = ["로컬 주소", "상대 주소", "상태", "시간", "누적 통신량"]
                    positions = [header.index(label) for label in labels]
                    assert positions == sorted(positions), header
                    screen("킵얼라이브 타이머")
                    screen("만료까지")
                    screen("미응답 프로브  0개")
                    command(*tmux, "resize-window", "-x", "85", "-y", "21")
                    screen("로컬 주소", absent="선택한 세션")
                    command(*tmux, "resize-window", "-x", "180", "-y", "32")
                    screen("선택한 세션")
                    screen("Tab 이동")
                    key("Tab", "PageDown")
                    lower = screen("줄 · PgUp/PgDn", absent="1–")
                    assert re.search(r"\b(?:[2-9]|[1-9]\d+)–\d+ / \d+줄", lower), lower
                    key("PageUp", "Tab")
                    screen("1–")
                    key("?")
                    screen("도움말 / 소켓")
                    key("?")
                    screen("선택한 세션")
                    screen("누적 통신량", absent="Cookie")
                    key("o")
                    screen("소켓 정렬")
                    key("Down","Down","Down","Enter")
                    screen("↓ RTT")
                    screen("구간 버퍼")
                    key("Enter")
                    screen(f"합계  {int(row[6])+int(row[7])} B")
                    screen("평활 RTT (µs)")
                    key("p")
                    screen("표본 고정 #")
                    snapshot_clock=re.search(r"표본 완료\s+([^+]+\+09:00)",screen("+09:00")).group(1)
                    key("f")
                    key("C-u")
                    field("tcp dst port 0")
                    key("Enter")
                    screen("고정 1개 중 0개 표시")
                    key("f","C-u","Enter","o")
                    screen("소켓 정렬")
                    key("PageDown","Enter")
                    screen("sort=bytes")
                    screen("고정 1개 중 1개 표시")
                    client.sendall(bytes(4321))
                    time.sleep(2.2)
                    frozen=screen(f"합계  {int(row[6])+int(row[7])} B")
                    assert snapshot_clock in frozen and "현재 시각" in frozen
                    key("p")
                    screen("평활 RTT (µs)",absent=f"합계  {int(row[6])+int(row[7])} B")
                    key("s")
                    screen("중지됨")
                    key("Tab", "Tab", "C-u")
                    field("0xffffffff")
                    key("F5")
                    screen("조건에 맞는 세션 없음")
                    key("F5")
                    screen("중지됨")
                    key("Right", "Tab", "Enter")
                    screen("sf-rx")
                    key("Down", "Space", "Enter")
                    screen("sf-rx")
                    key("Tab", "Tab", "Tab", "Tab", "C-u", "32", "F5")
                    screen("세션 / 미러")
                    screen("0 흐름")
                    screen("수집 조건 내 전체 흐름")
                    key("i")
                    screen("최근 60개 최대 수집 시간")
                    screen("sf-rx  XDP 수신")
                    key("i")
                    key("p")
                    screen("표본 고정 #")
                    with socket.socket(socket.AF_PACKET,socket.SOCK_RAW) as tx:
                        tx.bind(("sf-tx",0))
                        tx.send(mirrored(False,100))
                        tx.send(mirrored(True,40))
                    time.sleep(2.2)
                    screen("0 흐름",absent="192.0.2.1:40000")
                    screen("조회 필터 · 고정 0행")
                    key("p")
                    table=screen("192.0.2.1:40000")
                    assert "100 B" in table and "40 B" in table,table
                    key("Enter")
                    screen("연결 도중")
                    key("PageDown")
                    screen("A→B 최대 관측 IP 크기 (B)  140")
                    screen("B→A 최대 관측 IP 크기 (B)  80")
                    key("PageUp")
                    key("Enter","f")
                    field("tcp and (src port 443 or dst port 80)")
                    key("Enter")
                    screen("192.0.2.1:40000")
                    key("f","C-u")
                    field("tcp dst port 80")
                    key("Enter")
                    screen("조건에 맞는 세션 없음")
                    key("f","C-u","Enter")
                    screen("192.0.2.1:40000")
                    key("p","f")
                    command(*tmux, "send-keys", "-l", "port=443 tcp dst port 80")
                    key("Enter")
                    screen("tcp dst port 80", absent="192.0.2.1:40000")
                    key("f","C-u","Enter","o")
                    screen("미러 정렬")
                    key("Down","Enter")
                    screen("sort=bytes")
                    screen("192.0.2.1:40000")
                    key("e","Down","s","C-u")
                    field("/tmp/mirror.md")
                    key("Enter")
                    screen("저장했습니다")
                    with open("/tmp/mirror.md") as saved:
                        md=saved.read()
                    assert "고정 #" in md and "| 최대 관측 IP 크기 (B) | 140 | 80 |" in md and "광고 MSS (B): A 미관측 · B 미관측" in md, md
                    command(*tmux,"set-option","-s","set-clipboard","on")
                    key("c")
                    screen("클립보드 복사 요청")
                    assert subprocess.check_output(tmux+["save-buffer","-"])==md.encode(), "OSC 52 clipboard differs from saved Markdown"
                    key("s","Enter")
                    screen("덮어쓸까요?")
                    key("n")
                    screen("실행 장비의 저장 경로")
                    key("Escape")
                    screen("범위 선택")
                    key("Escape")
                    screen("표본 고정 #")
                    key("p")
                    screen("전체 세션",absent="sort=bytes")
                    command(*tmux, "resize-window", "-x", "64", "-y", "18")
                    screen("세션 / 미러")
                    key("F5")
                    screen("중지됨")
                    assert "prog/xdp" not in command("ip", "-details", "link", "show", "sf-rx")
                    key("Escape")
                    for _ in range(30):
                        if subprocess.run(tmux+["has-session"],capture_output=True).returncode:
                            break
                        time.sleep(0.1)
                    else:
                        raise AssertionError("q did not close the TUI")
                finally:
                    subprocess.run(tmux + ["kill-server"], capture_output=True)
                    command("umount", "/run/netns/lab")
                    os.unlink("/run/netns/lab")
    print("PASS terminal: mode selection, device picker, masked socket CLI parity, mirror bytes, details, editable filter, quit")


def socket_ranking():
    pairs=[]
    try:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0))
            listener.listen()
            for size in range(1,106):
                client=socket.create_connection(listener.getsockname())
                server,_=listener.accept()
                pairs.append((client,server))
                server.setsockopt(socket.SOL_SOCKET,socket.SO_MARK,0x512)
                client.sendall(bytes(size))
        total=0
        for _,server in pairs:
            mem=struct.unpack_from("=6I",server.getsockopt(socket.SOL_SOCKET,55,36))
            total+=mem[0]+mem[5]  # Linux SO_MEMINFO
        args=[BIN,"socket","--mark","0x512","--samples","1"]
        result=command(*args,"--sort","recvq").splitlines()
        assert f"scope_buffers={total} " in result[0] and "sockets=105 " in result[0],result[0]
        assert [int(row.split()[17]) for row in result[2:]]==list(range(105,5,-1))
        empty=command(BIN,"socket","--mark","0x512","--samples","2","--interval","1",
                      "--min-memory",str(total+1)).splitlines()
        assert len(empty)==4 and f"scope_buffers={total} " in empty[0],empty
        assert "delta_bytes=—" in empty[0] and "delta_bytes=+0" in empty[2],empty
        for size,(_,server) in enumerate(pairs, 1):
            server.sendall(bytes(500 - 2 * size))
        traffic=command(*args,"--sort","bytes").splitlines()
        indexes={key:i for i,key in enumerate(traffic[1].split())}
        rows=[line.split() for line in traffic[2:]]
        totals=[int(row[indexes["total_bytes"]]) for row in rows]
        assert len(rows)==100 and totals==sorted(totals,reverse=True)
        assert all(n==int(row[indexes["sent_bytes"]])+int(row[indexes["received_bytes"]]) for row,n in zip(rows,totals))
        # A 22-row terminal has 12 visible data rows (mast, status, borders, and footer excluded).
        mux=["tmux","-L","socket-pages"]
        command(*mux,"new-session","-d","-x","160","-y","22",BIN,"socket","--mark","0x512","--sort","bytes","--tui")
        def selected_peer(index):
            needle="상대  "+rows[index][indexes["peer"]]
            deadline=time.monotonic()+8
            while time.monotonic()<deadline:
                pane=command(*mux,"capture-pane","-p")
                if needle in pane:
                    return
                time.sleep(0.1)
            raise AssertionError((needle,pane))
        try:
            command(*mux,"set","status","off")
            command(*mux,"resize-window","-x","160","-y","22")
            command(*mux,"send-keys","F5")
            selected_peer(0)
            command(*mux,"send-keys","PageDown")
            selected_peer(12)
            def save_report(path):
                command(*mux,"send-keys","s","C-u")
                command(*mux,"send-keys","-l",path)
                command(*mux,"send-keys","Enter")
                for _ in range(50):
                    if os.path.exists(path):
                        with open(path) as saved:
                            return saved.read()
                    time.sleep(0.1)
                raise AssertionError(command(*mux,"capture-pane","-p"))
            command(*mux,"send-keys","e")
            summary=save_report("/tmp/socket-summary.md")
            assert len(re.findall(r"^\| \d+ \|",summary,re.M)) == 10 and "### 세션" not in summary,summary
            command(*mux,"send-keys","Down")
            detail=save_report("/tmp/socket-selected.md")
            assert "### 세션 013" in detail and rows[12][indexes["peer"]] in detail and "TCP 전송 지표" in detail,detail
            command(*mux,"send-keys","Down")
            full=save_report("/tmp/socket-all.md")
            assert full.count("### 세션") == 10 and len(set(re.findall(r"표본 완료 시각.*",summary+detail+full)))==1,full
            command(*mux,"send-keys","Escape")
            selected_peer(12)
            command(*mux,"send-keys","PageUp")
            selected_peer(0)
            command(*mux,"send-keys","p","f","C-u")
            command(*mux,"send-keys","-l","sort=recvq")
            command(*mux,"send-keys","Enter")
            selected_peer(99)
            command(*mux,"send-keys","p")
            command(*mux,"send-keys","o","Enter")
            selected_peer(0)
        finally:
            subprocess.run(mux+["kill-server"],capture_output=True)
        print("PASS socket ranking: 105 sockets, scope memory vs SO_MEMINFO, top 100 by unread bytes")
    finally:
        for client,server in pairs:
            client.close()
            server.close()


def inline_churn():
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    needed = POPULATION * 2 + 32
    if soft != resource.RLIM_INFINITY and soft < needed:
        resource.setrlimit(resource.RLIMIT_NOFILE, (needed, max(hard, needed) if hard >= 0 else hard))
    args = [BIN, "inline", "--mark", "0x315", "--watch", "--interval", "1"]
    with socket.socket() as listener, subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as p:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        summaries = queue.Queue()
        def read():
            for line in p.stdout:
                if line.startswith("#"):
                    summaries.put(int(re.search(r"sockets=(\d+)", line)[1]))
        threading.Thread(target=read, daemon=True).start()
        def wait_count(expected):
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if summaries.get(timeout=10) == expected:
                    return
            raise AssertionError(f"missing socket count {expected}")
        pairs = []
        try:
            wait_count(0)
            for _ in range(2):
                for _ in range(POPULATION):
                    c = socket.create_connection(listener.getsockname())
                    s, _ = listener.accept()
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x315)
                    pairs.append((c, s))
                wait_count(POPULATION)
                while pairs:
                    c, s = pairs.pop()
                    c.close()
                    s.close()
                wait_count(0)
        finally:
            p.terminate()
            p.wait(timeout=5)
            for c, s in pairs:
                c.close()
                s.close()
    print("PASS inline churn: two cycles of 3000 established sockets returning to zero")


if __name__=="__main__":
    os.environ["TZ"]="KST-9"
    setup_veth()
    lifetime()
    churn()
    inline_churn()
    terminal()
    socket_ranking()
    from demo import socket_traffic
    pairs = socket_traffic()
    try:
        for mark, count in [("0", 24), ("0x110", 6)]:
            rows = command(BIN, "socket", "--mark", mark, "--samples", "1", "--details").splitlines()[2:]
            assert len(rows) == count, rows
            for row in rows:
                cells = row.split()
                assert int(cells[6]) > 0 and int(cells[8]) >= int(cells[6]), row
                assert 0 < int(cells[14]) < 1500 and "pmtu_B=1500 " in row, row
        print("PASS demo: marked and unmarked sockets show allocated buffers and MTU 1500")
    finally:
        for client, server in pairs:
            client.close()
            server.close()
