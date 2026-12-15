#!/bin/bash
# M15-T21: build the DTLS record/handshake reference bench on the benchmark host.
#
#   build.sh
#
# Builds (each into $W/bin, or $W/t for the Rust target dir):
#   akio   crates/akio-dtls/examples/dtls-bench and dtls-hs-bench (unchanged, the tools the row's
#          earlier A/Bs used) from the tree at $W/src
#   openssl the reference harness tools/openssl-bench.c against OpenSSL 4.1 built at $W/opt
#          (openssl-4.1.0 tag; BIO_s_dgram_mem needs >= 3.2, DTLS 1.3 >= 4.0)
#   pion   tools/pion-bench (pion/dtls v3, Go) — in-memory datagram PacketConns
# and an ECDSA P-256 self-signed certificate for openssl-bench ($W/cert.pem, $W/cert.key).
# Run with the bench lock held (quiet.sh run, or flock -s when only the build runs).
set -euo pipefail
W=${W:-/root/m15t21}
mkdir -p "$W/bin"
cd "$W/src"
CARGO_TARGET_DIR="$W/t" ~/.cargo/bin/cargo build -q --release -p akio-dtls --examples
gcc -O2 -o "$W/bin/openssl-bench" "$W/tools/openssl-bench.c" \
    -I"$W/opt/include" -L"$W/opt/lib" -lssl -lcrypto -Wl,-rpath,"$W/opt/lib"
(cd "$W/tools/pion-bench" && go mod tidy && go build -o "$W/bin/pion-bench" .)
# The cert only needs to be an ECDSA P-256 self-signed one; the distro openssl makes it.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$W/cert.key" -out "$W/cert.pem" -days 30 -subj /CN=dtls-bench 2>/dev/null
LD_LIBRARY_PATH="$W/opt/lib" "$W/opt/bin/openssl" version
echo "built: $(ls "$W"/bin)"
