"""Run in an isolated Docker network namespace. Requires NET_ADMIN, NET_RAW, BPF."""
import json
import mmap
import os
import re
import resource
import socket
import struct
import subprocess
import sys
import time

BIN = "./target/release/session-finder"


def command(*args):
    return subprocess.check_output(args, text=True)


def inline():
    pairs = []
    for i in range(4):
        family = socket.AF_INET6 if i % 2 else socket.AF_INET
        with socket.socket(family) as listener:
            listener.bind(("::1" if i % 2 else "127.0.0.1", 0))
            listener.listen()
            client = socket.socket(family)
            client.connect(listener.getsockname())
            server, _ = listener.accept()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x110 + i)
        server.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 90)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, int(i < 2))
        client.sendall(bytes(8192))
        pairs.append((client, server))
    for i, (_, server) in enumerate(pairs):
        mark = hex(0x110 + i)
        out = command(BIN, "inline", "--mark", mark, "--samples", "1")
        rows = out.splitlines()[2:]
        assert len(rows) == 1, out
        cookie, observed_mark, _, _, state, age, rx, tx, buffers = rows[0].split()[:9]
        assert int(buffers) == int(rx) + int(tx)
        assert observed_mark == mark and state == "1" and age == "0", out
        ss = command("ss", "-ntemoHO", "sport", "=", str(server.getsockname()[1]))
        observed = rows[0].split()[out.splitlines()[1].split().index("keepalive_timer")]
        assert observed == ("observed" if i < 2 else "unobserved"), (out, ss)
        values = dict(zip(out.splitlines()[1].split(), rows[0].split()))
        if i < 2:
            assert 0 < int(values["keepalive_expires_ms"]) <= 90000 and values["keepalive_probes_out"] == "0", out
        else:
            assert values["keepalive_expires_ms"] == values["keepalive_probes_out"] == "—", out
        assert ("timer:(keepalive," in ss) == (i < 2), ss
        assert re.search(r"sk:0*" + cookie + r"\b", ss), (ss, out)
        mem = re.search(r"skmem:\(r(\d+),.*?,w(\d+),", ss)
        assert mem and mem.groups() == (rx, tx) and int(rx) >= 8192, (ss, out)
        info = command("ss", "-ntiHO", "sport", "=", str(server.getsockname()[1]))
        expr = f"(ip or ip6) and tcp src port {server.getsockname()[1]} and not dst port 0"
        detail = command(BIN, "socket", "--mark", mark, "--samples", "1", "--filter", expr, "--details")
        for ss_name, field in [("cwnd", "cwnd_segs"), ("mss", "snd_mss_B"), ("bytes_received", "received_B")]:
            match = re.search(r"\b" + ss_name + r":(\d+)", info)
            assert match and re.search(r"\b" + field + "=" + match[1] + r"\b", detail), (info, detail)
    out = command(BIN, "inline", "--mark", "0x110", "--mask", "0xfffc",
                  "--samples", "2", "--interval", "1", "--min-age", "1")
    samples = out.split("# sample=")[1:]
    assert [len(s.splitlines()[2:]) for s in samples] == [0, 4], out
    out = command(BIN, "inline", "--mark", "0x110", "--samples", "1",
                  "--min-age", "60", "--min-memory", "8192")
    assert len(out.splitlines()[2:]) == 1, out
    if os.environ.get("SF_GUEST"):
        args = [BIN, "inline", "--mark", "0x110", "--samples", "1"]
        def private_namespace():
            os.unshare(os.CLONE_NEWNET)
        empty = subprocess.check_output(args, preexec_fn=private_namespace, text=True)
        selected = subprocess.check_output(args + ["--netns", "/proc/1/ns/net"],
                                           preexec_fn=private_namespace, text=True)
        assert len(empty.splitlines()[2:]) == 0 and len(selected.splitlines()[2:]) == 1
    print("PASS inline: four marks, IPv4/IPv6, cookies and memory vs ss, masked match, age")


def frame(reverse, size, service=443, flags=0x10, seq=1, ack=1, options=b""):
    a, b = bytes([192, 0, 2, 1]), bytes([192, 0, 2, 2])
    src, dst = (b, a) if reverse else (a, b)
    ports = (service, 40000) if reverse else (40000, service)
    eth = bytes.fromhex("0200000000020200000000010800")
    assert len(options) <= 40 and len(options) % 4 == 0
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40+size+len(options), 1, 0, 64, 6, 0, src, dst)
    tcp = struct.pack("!HHIIBBHHH", *ports, seq, ack, (5 + len(options)//4) << 4, flags, 4096, 0, 0)
    return eth + ip + tcp + options + bytes(size)


def setup_veth():
    command("ip", "link", "add", "sf-tx", "type", "veth", "peer", "name", "sf-rx")
    for name in ("sf-tx", "sf-rx"):
        command("ip", "link", "set", name, "up")


def mirror():
    # One 4 KiB frame per ring slot. Check the actual frames delivered by TPACKET_V2.
    ring_socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    ring_socket.bind(("sf-rx", 0))
    # Simulate a second consumer that already holds promiscuous membership.
    ring_socket.setsockopt(263, 1, struct.pack("=iHH8s", socket.if_nametoindex("sf-rx"), 1, 0, b""))
    ring_socket.setsockopt(263, 10, struct.pack("I", 1))  # PACKET_VERSION, TPACKET_V2
    ring_socket.setsockopt(263, 5, struct.pack("IIII", 4096, 64, 4096, 64))
    ring = mmap.mmap(ring_socket.fileno(), 4096*64)
    sender = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sender.bind(("sf-tx", 0))
    cmd = [BIN, "mirror", "--iface", "sf-rx", "--port", "443", "--capacity", "1", "--seconds", "8", "--filter", "tcp src port 443 and dst host 192.0.2.1"]
    baseline = json.loads(command("ip", "-details", "-json", "link", "show", "sf-rx"))[0]["promiscuity"]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
        ready = process.stderr.readline()
        assert "attached generic" in ready, ready + process.stderr.read()
        state = json.loads(command("ip", "-details", "-json", "link", "show", "sf-rx"))[0]
        assert state["xdp"]["mode"] == 2 and state["promiscuity"] == baseline + 1, state
        duplicate = subprocess.run(cmd, capture_output=True, text=True)
        assert duplicate.returncode != 0, duplicate
        frames = [frame(False, 100)] * 2 + [frame(True, 0), frame(True, 40), frame(False, 3, 80)]
        other = bytearray(frame(False, 4))
        other[34:36] = struct.pack("!H", 40001)
        frames.extend([bytes(other), frame(False, 100)[:54], bytes.fromhex("02000000000202000000000188b5") + bytes(46)])
        for packet in frames:
            sender.send(packet)
        out, err = process.communicate(timeout=10)
        assert process.returncode == 0, err
    assert re.search(r" 200 40 2 2 sf-rx sf-rx$", out, re.M), out
    assert "tuples=1" in out and "insert_failed=1" in out and "malformed=1" in out, out
    received = []
    for slot in range(64):
        base = slot * 4096
        status, _, snaplen, mac = struct.unpack_from("=IIIH", ring, base)
        if status & 1:
            received.append(ring[base+mac:base+mac+snaplen])
    assert [p for p in received if p in frames] == frames, received
    after = json.loads(command("ip", "-details", "-json", "link", "show", "sf-rx"))[0]
    assert not after.get("xdp") and after["promiscuity"] == baseline, after
    stats = dict(item.split("=") for item in out.splitlines()[0][2:].split())
    assert int(stats["xdp_rx"]) >= len(frames) and int(stats["tracked_packets"]) == 4 and int(stats["filter_rejected"]) == 1 and int(stats["other_protocol"]) >= 1, out
    print("PASS mirror: generic attach, occupied link, 200/40 bytes, 2/2 packets, port filter, TPACKET_V2 pass-through, detach")


POPULATION = 3000


def inline_scale():
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    needed = POPULATION*2+32
    if soft != resource.RLIM_INFINITY and soft < needed:
        if hard != resource.RLIM_INFINITY:
            hard = max(hard, needed)
        resource.setrlimit(resource.RLIMIT_NOFILE, (needed, hard))
    pairs = []
    try:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            for _ in range(POPULATION):
                client = socket.create_connection(listener.getsockname())
                server, _ = listener.accept()
                server.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x314)
                pairs.append((client, server))
            out = command(BIN, "inline", "--mark", "0x314", "--samples", "1")
        assert f"sockets={POPULATION} " in out and len(out.splitlines()[2:]) == 100, out[:200]
    finally:
        for client, server in pairs:
            client.close()
            server.close()
    print(f"PASS inline-scale: {POPULATION} established connections, top 100")


def scale():
    cmd = [BIN, "mirror", "--iface", "sf-rx", "--port", "443", "--seconds", "8", "--capacity", "4096"]
    sender = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sender.bind(("sf-tx", 0))
    packet = bytearray(frame(False, 1))
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
        ready = process.stderr.readline()
        assert "attached generic" in ready, ready + process.stderr.read()
        start = time.monotonic()
        for i in range(POPULATION):
            struct.pack_into("!I", packet, 26, 0x0a000001+i)
            sender.send(packet)
            if i % 256 == 255:
                time.sleep(0.002)
        out, err = process.communicate(timeout=120)
        assert process.returncode == 0, err
    assert f"tuples={POPULATION} " in out and "insert_failed=0" in out, out[:200]
    assert len(out.splitlines()[2:]) == 100, out[:200]
    print("PASS scale:", out.splitlines()[0], "elapsed_s=", round(time.monotonic()-start, 1))


def reconnect():
    # One connection sends 100 bytes and resets. The same endpoints then
    # complete a second handshake and exchange 7 bytes.
    packets = [frame(False, 0, flags=2, seq=100, ack=0, options=bytes.fromhex("020405b4")),
               frame(True, 0, flags=18, seq=200, ack=101),
               frame(False, 100, seq=101, ack=201),
               frame(True, 0, flags=20, seq=201, ack=201),
               frame(False, 0, flags=2, seq=500, ack=0, options=bytes.fromhex("00010204")),
               frame(True, 0, flags=18, seq=800, ack=501, options=bytes([1])*36 + bytes.fromhex("020404b0")),
               frame(False, 7, seq=501, ack=801)]
    cmd = [BIN, "mirror", "--iface", "sf-rx", "--port", "443", "--seconds", "3", "--capacity", "16", "--details"]
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender, subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    ) as process:
        ready = process.stderr.readline()
        assert "attached generic" in ready, ready + process.stderr.read()
        sender.bind(("sf-tx", 0))
        for packet in packets:
            sender.send(packet)
        out, err = process.communicate(timeout=10)
        assert process.returncode == 0, err
    assert re.search(r" 7 0 2 1 sf-rx sf-rx ", out, re.M), f"new connection must own only 7 bytes:\n{out}"
    assert "a_mss=unobserved b_mss=1200 a_max_ip_bytes=47 b_max_ip_bytes=80" in out, out
    print("PASS reconnect: new connection has independent counters")


if __name__ == "__main__":
    modes = sys.argv[1:] or ["inline", "mirror"]
    if any(mode in ("mirror", "scale", "reconnect") for mode in modes):
        setup_veth()
    for mode in modes:
        {"inline": inline, "mirror": mirror, "inline-scale": inline_scale,
         "scale": scale, "reconnect": reconnect}[mode]()
