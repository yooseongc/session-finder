#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export SF_GUEST=1
mount -t devtmpfs dev /dev
mkdir -p /dev/pts
mount -t devpts devpts /dev/pts
mount -t proc proc /proc
mount -t sysfs sys /sys
cd /work
uname -r
mount -t cgroup2 none /sys/fs/cgroup
case " $(cat /proc/cmdline) " in
    *" sf_suite=demo "*) ip link set lo up && modprobe tcp_diag && modprobe veth && python3 -u tests/demo.py </dev/ttyS0 >/dev/ttyS0 2>&1
        poweroff -f; exit ;;
    *" sf_suite=scale "*) set -- tests/lab.py inline-scale scale ;;
    *" sf_suite=reconnect "*) set -- tests/lab.py reconnect ;;
    *" sf_suite=smoke "*) set -- tests/lab.py inline mirror ;;
    *" sf_suite=traffic "*) set -- tests/traffic.py ;;
    *" sf_suite=profile "*) set -- tests/profile.py ;;
    *" sf_suite=live "*) set -- tests/live.py ;;
    *) echo "Unknown lab suite"; poweroff -f; exit 1 ;;
esac
if ip link set lo up && modprobe tcp_diag && modprobe veth && python3 -u "$@"; then
    echo SESSION_FINDER_PASS
fi
poweroff -f
