#!/usr/bin/env bash
# Resumable, rate-limit-aware workspace publisher for akio.
#
# Publishes all publishable workspace crates in topological dependency order,
# skipping crates already live at the target version on crates.io, waiting for
# index propagation after each upload, and automatically pausing until the
# Retry-After / "Please try again after ..." window whenever crates.io enforces
# its new-crate rate limit (HTTP 429).
#
# Usage:
#   tools/release/publish.sh              # publish all unpublished crates
#   tools/release/publish.sh --dry-run    # clean-target workspace dry-run
set -euo pipefail

cd "$(dirname "$0")/../.."

DRY_RUN=0
EXTRA_ARGS=()
for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=1 ;;
        *) EXTRA_ARGS+=("$arg") ;;
    esac
done

if [ "$DRY_RUN" = 1 ]; then
    tmp_target="$(mktemp -d "${TMPDIR:-/tmp}/akio-publish-dryrun.XXXXXX")"
    trap 'rm -rf "$tmp_target"' EXIT
    echo "[publish] running clean-target workspace dry-run in $tmp_target"
    CARGO_TARGET_DIR="$tmp_target" cargo publish --workspace --dry-run "${EXTRA_ARGS[@]}"
    exit 0
fi

# Compute topological publish order of all publishable workspace crates.
PLAN=()
while IFS= read -r line; do
    [ -n "$line" ] && PLAN+=("$line")
done < <(python3 - <<'PY'
import json, subprocess, sys
from collections import deque

meta = json.loads(subprocess.check_output(["cargo", "metadata", "--no-deps", "--format-version", "1"], text=True))
pkgs = {}
for p in meta["packages"]:
    # publish is None (allowed anywhere) or a non-empty list; [] means publish = false.
    if p.get("publish") == []:
        continue
    pkgs[p["name"]] = p

indeg = {n: 0 for n in pkgs}
rdeps = {n: [] for n in pkgs}
for name, p in pkgs.items():
    seen = set()
    for d in p["dependencies"]:
        kind = d.get("kind")
        if kind == "dev":
            continue
        dep = d["name"]
        if dep in pkgs and dep != name and dep not in seen:
            seen.add(dep)
            indeg[name] += 1
            rdeps[dep].append(name)

q = deque(sorted(n for n, deg in indeg.items() if deg == 0))
order = []
while q:
    u = q.popleft()
    order.append((u, pkgs[u]["version"]))
    for v in sorted(rdeps[u]):
        indeg[v] -= 1
        if indeg[v] == 0:
            q.append(v)

if len(order) != len(pkgs):
    sys.exit(f"cycle detected in workspace dependencies: {set(pkgs) - {n for n, _ in order}}")

for name, ver in order:
    print(f"{name} {ver}")
PY
)

total="${#PLAN[@]}"
echo "[publish] $total publishable crates in topological order"

is_live() {
    local name="$1" ver="$2" code
    code="$(curl -sS -o /dev/null -w '%{http_code}' \
        -A "akio-release-script (https://github.com/lesismal/akio)" \
        "https://crates.io/api/v1/crates/${name}/${ver}" || echo 000)"
    [ "$code" = "200" ]
}

parse_retry_wait() {
    python3 - "$1" <<'PY'
import email.utils, re, sys, time
text = open(sys.argv[1], errors="replace").read()
# crates.io message: "Please try again after Thu, 24 Dec 2026 06:25:00 GMT"
m = re.search(r"try again after ([A-Za-z]{3},\s+\d+\s+[A-Za-z]{3}\s+\d{4}\s+\d{2}:\d{2}:\d{2}\s+GMT)", text)
if m:
    dt = email.utils.parsedate_to_datetime(m.group(1))
    wait = int(dt.timestamp() - time.time()) + 15
    print(max(wait, 30))
else:
    print(615)
PY
}

idx=0
published=0
skipped=0
log_file="$(mktemp "${TMPDIR:-/tmp}/akio-publish-step.XXXXXX")"
trap 'rm -f "$log_file"' EXIT

for entry in "${PLAN[@]}"; do
    idx=$((idx + 1))
    name="${entry%% *}"
    ver="${entry#* }"
    if is_live "$name" "$ver"; then
        echo "[publish] ($idx/$total) $name $ver already live — skipping"
        skipped=$((skipped + 1))
        continue
    fi
    while true; do
        echo "[publish] ($idx/$total) publishing $name $ver ..."
        if cargo publish -p "$name" --locked "${EXTRA_ARGS[@]}" >"$log_file" 2>&1; then
            cat "$log_file"
            published=$((published + 1))
            # Wait briefly for crates.io API/index to reflect the newly published crate.
            for _ in $(seq 1 20); do
                if is_live "$name" "$ver"; then
                    break
                fi
                sleep 3
            done
            break
        fi
        cat "$log_file"
        if grep -qiE "already (uploaded|exists)" "$log_file"; then
            echo "[publish] ($idx/$total) $name $ver already uploaded — continuing"
            skipped=$((skipped + 1))
            break
        fi
        if grep -qE "429 Too Many Requests|try again after" "$log_file"; then
            wait_s="$(parse_retry_wait "$log_file")"
            echo "[publish] rate-limited by crates.io on $name $ver; sleeping ${wait_s}s until retry window..."
            sleep "$wait_s"
            continue
        fi
        echo "[publish] ERROR: failed to publish $name $ver (not a rate limit)" >&2
        exit 1
    done
done

echo "[publish] complete: $published newly published, $skipped already live, $total total"
