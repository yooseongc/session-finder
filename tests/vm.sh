#!/bin/sh
set -eu
d=$(mktemp -d)
mkdir -p "$d/work/target/release" "$d/work/tests"
cp target/release/session-finder "$d/work/target/release/"
cp tests/lab.py tests/live.py "$d/work/tests/"
case "${1:-}" in traffic) cp tests/traffic.py "$d/work/tests/";; profile) cp tests/profile.py "$d/work/tests/";; demo|live) cp tests/demo.py "$d/work/tests/";; esac
cp tests/guest-init.sh "$d/init"
chmod +x "$d/init" "$d/work/target/release/session-finder"
(cd "$d" && find . | cpio -o -H newc | gzip -1) > /tmp/overlay.gz
cat /guest.cpio.gz /tmp/overlay.gz >/tmp/initrd.gz
suite=${1:-smoke}
if [ "$suite" = demo ]; then
    demo_mode=${2:-socket}
    case "$demo_mode" in mirror|socket) ;; *) echo "Unknown demo mode: $demo_mode" >&2; exit 2;; esac
    set -- $(stty size 2>/dev/null || echo "30 100")
    mkfifo "$d/size.in" "$d/size.out"
    exec 3<&0
    (
        exec 4>"$d/size.in"
        read -r ready <"$d/size.out" || exit
        previous=''
        while true; do
            size=$(stty size <&3 2>/dev/null) || size=''
            if [ "$size" != "$previous" ]; then
                echo "$size" >&4
                previous=$size
            fi
            sleep 0.25
        done
    ) &
    exec qemu-system-x86_64 -accel tcg -cpu max -m 1024 -smp 2 -display none -serial stdio -serial "pipe:$d/size" -monitor none -no-reboot -nic none \
        -kernel /kernel -initrd /tmp/initrd.gz -append "console=ttyS0 rdinit=/init quiet panic=1 sf_suite=demo sf_demo_mode=$demo_mode sf_rows=${1:-30} sf_cols=${2:-100}"
fi
case "$suite" in smoke|scale|reconnect|live|profile|traffic) ;; *) echo "Unknown suite: $suite" >&2; exit 2 ;; esac
status=0
timeout 180 qemu-system-x86_64 -accel tcg -cpu max -m 1024 -smp 2 -nographic -no-reboot -nic none \
    -kernel /kernel -initrd /tmp/initrd.gz -append "console=ttyS0 rdinit=/init quiet panic=1 sf_suite=$suite" > /tmp/serial 2>&1 || status=$?
cat /tmp/serial
if [ "$status" -ne 0 ]; then exit "$status"; fi
grep -q '^SESSION_FINDER_PASS' /tmp/serial
