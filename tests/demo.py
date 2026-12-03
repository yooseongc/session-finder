"""Manual TUI demonstration with guest-only traffic."""
import fcntl
import os
import pty
import re
import select
import signal
import socket
import struct
import subprocess
import termios
import threading
import time
import tty
from pathlib import Path

from lab import BIN, frame, setup_veth


def socket_traffic():
    # This loopback is private to the disposable QEMU guest.
    subprocess.run(["ip", "link", "set", "lo", "mtu", "1500"], check=True)
    pairs = []
    for mark in range(0x110, 0x114):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            for n in range(6):
                client = socket.create_connection(listener.getsockname())
                server, _ = listener.accept()
                server.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
                client.sendall(bytes(4096 * (n + 1)))
                server.sendall(bytes(8192 * (n + 1)))
                pairs.append((client, server))
    return pairs


def traffic():
    setup_veth()
    pairs = socket_traffic()
    def send():
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as tx:
            tx.bind(("sf-tx", 0))
            while True:
                for port in (443, 8443, 9443):
                    tx.send(frame(False, 256, service=port))
                    tx.send(frame(True, 96, service=port))
                time.sleep(0.2)
    threading.Thread(target=send, daemon=True).start()
    return pairs


def run():
    connections = traffic()
    cmdline = Path("/proc/cmdline").read_text()
    rows, cols = (int(re.search(rf"sf_{key}=(\d+)", cmdline)[1]) for key in ("rows", "cols"))
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows or 30, cols or 100, 0, 0))
    saved = termios.tcgetattr(0)
    args = [BIN, "tui", "--interval", "1"]
    if "sf_demo_mode=mirror" in cmdline.split():
        args = [BIN, "mirror", "--iface", "sf-rx", "--capacity", "128", "--seconds", "1", "--tui"]
    p = subprocess.Popen(args, stdin=slave, stdout=slave, stderr=slave,
                         env={**os.environ, "TZ": "KST-9"})
    os.close(slave)
    def follow_size():
        with open("/dev/ttyS1", "r+b", buffering=0) as control:
            tty.setraw(control)
            control.write(b"ready\n")
            while line := control.readline():
                parts = line.split()
                if len(parts) == 2 and all(x.isdigit() for x in parts):
                    height, width = map(int, parts)
                    if 0 < height <= 65535 and 0 < width <= 65535:
                        termios.tcsetwinsize(master, (height, width))
                        if p.poll() is None:
                            p.send_signal(signal.SIGWINCH)
    threading.Thread(target=follow_size, daemon=True).start()
    try:
        tty.setraw(0)
        while p.poll() is None:
            ready, _, _ = select.select([master, 0], [], [], 0.1)
            if 0 in ready:
                os.write(master, os.read(0, 1024))
            if master in ready:
                try:
                    data = os.read(master, 65536)
                except OSError:
                    break
                os.write(1, data)
    finally:
        termios.tcsetattr(0, termios.TCSANOW, saved)
        os.close(master)
        if p.poll() is None:
            p.terminate()
        p.wait()
        for client, server in connections:
            client.close()
            server.close()


if __name__ == "__main__":
    run()
