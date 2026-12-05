"""Compare mirror packet rate, key concentration and TCP generation turnover."""
import queue
import socket
import statistics
import struct
import subprocess
import threading
import time

from lab import BIN, POPULATION, frame, setup_veth


def scenario(sender, name, target_pps, spread, reconnect=False):
    args = [BIN, "mirror", "--watch", "--seconds", "1", "--iface", "sf-rx",
            "--capacity", "4096", "--port", "443"]
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
        summaries = queue.Queue()
        def read():
            for line in proc.stdout:
                if line.startswith("# "):
                    summaries.put(dict(term.split("=", 1) for term in line[2:].split()))
        threading.Thread(target=read, daemon=True).start()
        try:
            assert "attached generic" in proc.stderr.readline()
            packet = bytearray(frame(False, 0))
            for i in range(POPULATION):
                struct.pack_into("!I", packet, 26, 0x0a000001 + i)
                sender.send(packet)
                if i % 128 == 127:
                    time.sleep(0.002)
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                baseline = summaries.get(timeout=10)
                if int(baseline["tracked_packets"]) == POPULATION:
                    break
            else:
                raise AssertionError(f"incomplete seed: {baseline}")
            assert int(baseline["tuples"]) == POPULATION
            started = time.monotonic()
            sent = 6 * target_pps
            for i in range(sent):
                index = (i // 2 if reconnect else i) % spread
                struct.pack_into("!I", packet, 26, 0x0a000001 + index)
                struct.pack_into("!I", packet, 38, i + 1)
                packet[47] = (4 if i % 2 == 0 else 2) if reconnect else 16
                sender.send(packet)
                if i % 16 == 15:
                    time.sleep(max(0, started + (i + 1) / target_pps - time.monotonic()))
            elapsed = time.monotonic() - started
            costs = []
            rates = []
            ingress = socket.if_nametoindex("sf-rx")
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                status = summaries.get(timeout=10)
                costs.append(int(status["collect_ms"]))
                assert int(status["interval_ms"]) > 0
                assert int(status["peak60_ms"]) >= costs[-1]
                rates.append(float(status[f"if{ingress}_pps"]))
                if int(status["tracked_packets"]) >= POPULATION + sent:
                    break
            else:
                raise AssertionError(f"incomplete traffic accounting: {status}")
            assert int(status["tuples"]) == POPULATION and int(status["insert_failed"]) == 0, status
            assert int(status["tracked_packets"]) == POPULATION + sent, status
            assert int(status[f"if{ingress}_tcp"]) == POPULATION + sent and max(rates) > 0, status
            print(f"{name} resident={POPULATION} traffic_keys={spread} target_pps={target_pps} "
                  f"sent_pps={sent / elapsed:.0f} tracked={sent} reconnects={sent // 2 if reconnect else 0} "
                  f"sample_median_ms={statistics.median(costs):.1f} contention={status['contention']}")
        finally:
            proc.terminate()
            proc.wait()


if __name__ == "__main__":
    setup_veth()
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender:
        sender.bind(("sf-tx", 0))
        scenario(sender, "uniform-low", 500, POPULATION)
        scenario(sender, "uniform-high", 2500, POPULATION)
        scenario(sender, "concentrated", 2500, 4)
        scenario(sender, "turnover", 2500, POPULATION, reconnect=True)
