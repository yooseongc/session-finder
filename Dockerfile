FROM rust:1.93-alpine
RUN apk add --no-cache iproute2 iproute2-ss python3 linux-headers
RUN rustup toolchain install nightly-2025-11-15 --profile minimal --component rust-src
RUN apk add --no-cache llvm21 && rustup component add rustfmt
WORKDIR /work
