# Build/test image for akio-dpdk: Rust plus the distribution's DPDK development packages.
# Used by tools/dpdk/test.sh and the `dpdk` CI job.
FROM rust:1@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f
RUN apt-get update \
 && apt-get install -y --no-install-recommends dpdk-dev libdpdk-dev pkg-config iproute2 iputils-ping \
    radvd ethtool \
 && rm -rf /var/lib/apt/lists/*
RUN rustup component add clippy rustfmt
