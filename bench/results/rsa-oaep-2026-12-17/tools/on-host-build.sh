#!/bin/bash
# M15-T46: sync the repository and tools to gpu51 and build all three harnesses there:
#   - akio:    crates/akio-crypto/examples/rsa-oaep-bench.rs -> $W/bin/rsa-oaep-bench
#   - openssl: tools/openssl-oaep-bench.c against /usr/lib/x86_64-linux-gnu/libcrypto.so.3
#              (libssl-dev headers apt-get downloaded and unpacked under $W/dev; nothing
#              installed system-wide) -> $W/bin/openssl-oaep-bench
#   - go:      tools/go-oaep-bench (Go stdlib crypto/rsa, GOMAXPROCS(1)) -> $W/bin/go-oaep-bench
#
# Run on the machine with the git checkout, from the repo root:
#   bench/results/rsa-oaep-2026-12-17/tools/on-host-build.sh
set -euo pipefail
REPO=$(git rev-parse --show-toplevel)
HOST=${HOST:-root@192.168.1.3}
W=${W:-/root/m15t46}
SSH=(ssh -i "$HOME/.ssh/id_ed25519_llm51" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null)
RS=(-a -e "ssh -i $HOME/.ssh/id_ed25519_llm51 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null")

"${SSH[@]}" "$HOST" "mkdir -p $W/src $W/tools $W/bin $W/dev"
rsync "${RS[@]}" --exclude target --exclude .git --exclude .wd2law --exclude .cargo-home \
    "$REPO/" "$HOST:$W/src/"
rsync "${RS[@]}" "$REPO/bench/results/rsa-oaep-2026-12-17/tools/" "$HOST:$W/tools/"

COMMIT=$(git -C "$REPO" rev-parse --short=9 HEAD 2>/dev/null || echo unknown)
"${SSH[@]}" "$HOST" "set -euo pipefail
export PATH=\"/root/.cargo/bin:/usr/local/go/bin:\$PATH\"
echo '$COMMIT' > $W/src/COMMIT
cd $W/src
CARGO_TARGET_DIR=$W/t flock -s /root/bench.lock \
    cargo build -q --release -p akio-crypto --example rsa-oaep-bench
cp $W/t/release/examples/rsa-oaep-bench $W/bin/rsa-oaep-bench

if [ ! -f $W/dev/usr/include/openssl/evp.h ]; then
    mkdir -p $W/dev/debs
    (cd $W/dev/debs && flock -s /root/bench.lock apt-get download libssl-dev >/dev/null 2>&1)
    for d in $W/dev/debs/*.deb; do dpkg-deb -x \"\$d\" $W/dev; done
fi
gcc -O2 -Wall -Wextra -o $W/bin/openssl-oaep-bench \
    $W/tools/openssl-oaep-bench.c \
    -I$W/dev/usr/include -I$W/dev/usr/include/x86_64-linux-gnu \
    /usr/lib/x86_64-linux-gnu/libcrypto.so.3

(cd $W/tools/go-oaep-bench && flock -s /root/bench.lock go build -o $W/bin/go-oaep-bench .)

export KEY2048=$W/src/crates/akio-crypto/tests/data/rsa2048_test_key.pem
export KEY4096=$W/src/crates/akio-crypto/tests/data/rsa4096_test_key.pem
{
    $W/bin/rsa-oaep-bench --check
    $W/bin/openssl-oaep-bench --check
    $W/bin/go-oaep-bench --check
} | tee $W/check.txt

# Verify all three tools hash the exact same SPKI PUBLIC KEY PEM bytes.
uniq_hashes=\$(awk '{ for (i=1;i<=NF;i++) if (\$i ~ /^spki_pem_sha256=/) print \$i }' $W/check.txt | sort -u | wc -l)
if [ \"\$uniq_hashes\" -ne 1 ]; then
    echo 'ERROR: spki_pem_sha256 mismatch across tools!' >&2
    exit 1
fi

{
    echo \"date=\$(date -u +%Y-%m-%dT%H:%M:%SZ)\"
    echo \"host=\$(hostname)\"
    echo \"kernel=\$(uname -srm)\"
    echo \"cpu=\$(lscpu | awk -F: '/Model name/{gsub(/^[ \t]+/,\"\",\$2); print \$2; exit}')\"
    echo \"cpus=\$(nproc)\"
    echo \"commit=$COMMIT\"
    echo \"rustc=\$(rustc --version)\"
    echo \"gcc=\$(gcc --version | head -1)\"
    echo \"go=\$(go version)\"
    echo \"openssl_pkg=\$(dpkg-query -W -f='\${Version}\n' libssl3t64 libssl3 2>/dev/null | head -1 || true)\"
    echo \"loadavg=\$(cat /proc/loadavg)\"
    echo '--- df -h / ---'
    df -h /
} > $W/env.txt
cat $W/env.txt
echo BUILD-OK"
