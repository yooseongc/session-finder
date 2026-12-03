"""Exercise the Docker tty, QEMU serial side channel and stopped Ratatui screen."""
import os
import re
import queue
import subprocess
import threading
import time
from pathlib import Path


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def run():
    root = Path(__file__).resolve().parents[1]
    container = docker("run", "-dit", "--network", "none", "--mount",
                       f"type=bind,source={root},target=/work,readonly",
                       "session-finder-vm", "demo")
    try:
        with subprocess.Popen(["docker", "attach", "--no-stdin", container],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
            chunks = queue.Queue()
            def read():
                while data := os.read(proc.stdout.fileno(), 65536):
                    chunks.put(data)
            reader = threading.Thread(target=read, daemon=True)
            reader.start()
            def expect(pattern):
                data = bytearray()
                deadline = time.monotonic() + 45
                while time.monotonic() < deadline:
                    try:
                        data.extend(chunks.get(timeout=0.5))
                    except queue.Empty:
                        continue
                    if re.search(pattern, data):
                        return
                raise AssertionError((pattern, bytes(data[-600:])))
            try:
                expect(b"SOCK_DIAG")
                for rows, cols in [(41, 177), (20, 72)]:
                    docker("exec", container, "stty", "-F", "/dev/pts/0",
                           "rows", str(rows), "cols", str(cols))
                    # Footer drawn on the new last row without any keypress.
                    expect(rb"\x1b\[" + str(rows).encode() + rb";\d+H[^\n]*?Tab")
                print("PASS demo resize: stopped form expanded and shrank over QEMU serial")
            finally:
                proc.terminate()
                proc.wait(timeout=10)
                reader.join(timeout=5)
    finally:
        docker("rm", "-f", container)


if __name__ == "__main__":
    run()
