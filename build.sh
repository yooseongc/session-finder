#!/bin/sh
set -eu
mkdir -p target
cargo +nightly-2025-11-15 rustc --manifest-path ebpf/Cargo.toml --release --target bpfel-unknown-none -Zbuild-std=core -- -C debuginfo=2 --emit=obj="$PWD/target/observe.bc"
opt21 -O2 target/observe.bc -o target/observe.opt.bc
llc21 -march=bpfel -filetype=obj target/observe.opt.bc -o target/observe.o
readelf -h target/observe.o | grep -q 'Linux BPF'
cargo build --release --locked
if readelf -l target/release/session-finder | grep -q INTERP || readelf -d target/release/session-finder | grep -q NEEDED; then
    echo "unexpected runtime dependency in musl executable" >&2
    exit 1
fi
