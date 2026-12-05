"""Measure warmed CLI sampling at rest inside the isolated Linux guest."""
import contextlib
import os
import resource
import socket
import statistics
import struct
import subprocess
import time

from lab import BIN, POPULATION, frame, setup_veth


def measure(mode, count, args, populate=None, exclude=False):
    if exclude:
        args = [*args, "--filter", "tcp dst port 0"]
    expected_rows = 0 if exclude else min(count, 100)
    with subprocess.Popen([BIN, mode, "--watch", *args], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as proc:
        try:
            if populate:
                assert "attached generic" in proc.stderr.readline()
                populate()
            times, cpu, dumps = [], [], []
            rows = 0
            for line in proc.stdout:
                if not line.startswith("# "):
                    if not line.startswith(("cookie ", "observed_ms ")):
                        rows += 1
                    continue
                if times:
                    assert rows == expected_rows, (mode, rows, expected_rows)
                rows = 0
                fields = dict(item.split("=", 1) for item in line[2:].split())
                assert int(fields["sockets" if mode == "socket" else "tuples"]) == count, line
                times.append(time.monotonic())
                with open(f"/proc/{proc.pid}/stat") as status:
                    ticks = status.read().split()
                cpu.append(int(ticks[13]) + int(ticks[14]))
                if "dump_ms" in fields:
                    dumps.append(int(fields["dump_ms"]))
                if len(times) == 12:
                    break
            assert len(times) == 12, "collector stopped"
            # Drop startup and one warm-up interval. Measure 10 intervals.
            intervals = [1000 * (b - a - 1) for a, b in zip(times[1:], times[2:])]
            cpu_ms = 1000 * (cpu[-1] - cpu[1]) / os.sysconf("SC_CLK_TCK") / len(intervals)
            print(f"{mode} n={count} rows={expected_rows} interval_excess_median_ms={statistics.median(intervals):.1f}"
                  f" interval_excess_max_ms={max(intervals):.1f} process_cpu_mean_ms={cpu_ms:.1f}"
                  + (f" dump_median_ms={statistics.median(dumps[2:]):.1f}" if dumps else ""),
                  flush=True)
        finally:
            proc.terminate()
            proc.wait()


def main():
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    needed = 2 * POPULATION + 32
    if soft != resource.RLIM_INFINITY and soft < needed:
        resource.setrlimit(resource.RLIMIT_NOFILE,
                           (needed, max(hard, needed) if hard >= 0 else hard))
    for count in (0, POPULATION):
        with contextlib.ExitStack() as stack:
            listener = stack.enter_context(socket.socket())
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            for _ in range(count):
                stack.enter_context(socket.create_connection(listener.getsockname()))
                server = stack.enter_context(listener.accept()[0])
                server.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x314)
            measure("socket", count, ["--mark", "0x314", "--interval", "1"])
            if count:
                measure("socket", count, ["--mark", "0x314", "--interval", "1"], exclude=True)
    setup_veth()
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender:
        sender.bind(("sf-tx", 0))
        for count in (0, POPULATION):
            def populate():
                packet = bytearray(frame(False, 1))
                for i in range(count):
                    struct.pack_into("!I", packet, 26, 0x0a000001 + i)
                    sender.send(packet)
                    if i % 256 == 255:
                        time.sleep(0.002)
            measure("mirror", count, ["--iface", "sf-rx", "--port", "443", "--capacity",
                                     "4096", "--seconds", "1"], populate)
            if count:
                measure("mirror", count, ["--iface", "sf-rx", "--port", "443", "--capacity",
                                         "4096", "--seconds", "1"], populate, exclude=True)


if __name__ == "__main__":
    main()
