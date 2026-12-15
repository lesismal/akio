#!/bin/bash
# M15-T25: akio-media's server (crates/akio-media/examples/media-bench-server.rs) against
# mediamtx, same ffmpeg publisher and readers, alternating whole runs, under quiet.sh.
#
#   quiet.sh run tools/run.sh
#
# Env: ROUNDS (5), T (measured seconds, 8), WARM (3), WARM_HLS (5),
#      SCENARIOS ("rtmp rtmp8 rtsp rtsp4 hls"), MTX ($W/mediamtx).
set -euo pipefail
W=${W:-/root/m15t25}
ROUNDS=${ROUNDS:-5}
T=${T:-8}
WARM=${WARM:-3}
WARM_HLS=${WARM_HLS:-5}
SCENARIOS=${SCENARIOS:-"rtmp rtmp8 rtsp rtsp4 hls"}
O=$W/run-$(date +%Y%m%d-%H%M%S)
mkdir -p "$O" "$W/shm"
cd "$W"

if pgrep -x 'mediamtx|ffmpeg' > /dev/null || pgrep -f 'release/examples/media-bench-server' > /dev/null; then
    echo "run.sh: a media bench is running already; not starting over it" >&2
    exit 1
fi
{
    date -Is
    uname -a
    nproc
    uptime
    df -h / | tail -1
    ps -eo pcpu,args --sort=-pcpu | head -6
    ./mediamtx --version
    ffmpeg -version | head -1
    git -C "$W/src" rev-parse HEAD 2>/dev/null || cat "$W/src/COMMIT" 2>/dev/null || echo unknown
} > "$O/env.txt"

pub_url() { case $1 in rtmp|rtmp8|hls) echo "rtmp://127.0.0.1:1935/live/cam";; *) echo "rtsp://127.0.0.1:8554/live/cam";; esac; }
read_url() { case $1 in rtmp|rtmp8) echo "rtmp://127.0.0.1:1935/live/cam";; rtsp|rtsp4) echo "rtsp://127.0.0.1:8554/live/cam";; hls) echo "http://127.0.0.1:8080/live/cam/index.m3u8";; esac; }
readers_of() { case $1 in rtmp) echo 1;; rtmp8) echo 8;; rtsp) echo 1;; rtsp4) echo 4;; hls) echo 1;; esac; }
warm_of() { [ "$1" = hls ] && echo "$WARM_HLS" || echo "$WARM"; }
loadavg() { cut -d' ' -f1 /proc/loadavg; }

start_server() { # server tag -> SRV
    local srv=$1 tag=$2
    if [ "$srv" = akio ]; then
        "$W/t/release/examples/media-bench-server" > "$O/$srv-$tag.log" 2>&1 &
        SRV=$!
    else
        (cd "$W" && exec env MTX_RTMP=yes MTX_RTSP=yes MTX_HLS=yes \
            MTX_HLSADDRESS=:8080 MTX_RTSPADDRESS=:8554 MTX_RTMPADDRESS=:1935 \
            MTX_RTSPTRANSPORTS=tcp MTX_HLSSEGMENTDURATION=2s MTX_HLSPARTDURATION=500ms \
            MTX_WEBRTC=no MTX_SRT=no MTX_API=no MTX_METRICS=no MTX_PPROF=no MTX_PLAYBACK=no \
            ./mediamtx > "$O/$srv-$tag.log" 2>&1) &
        SRV=$!
    fi
    for _ in $(seq 1 150); do
        if (echo > /dev/tcp/127.0.0.1/1935) 2>/dev/null &&
           (echo > /dev/tcp/127.0.0.1/8554) 2>/dev/null &&
           (echo > /dev/tcp/127.0.0.1/8080) 2>/dev/null; then
            return 0
        fi
        sleep 0.1
    done
    echo "run.sh: $srv did not come up" >&2
    return 1
}

wait_stream() { # scenario: wait until the publisher's stream can be read
    local sc=$1 i
    case $sc in
    rtmp|rtmp8)
        for i in $(seq 1 30); do
            timeout 2 ffprobe -hide_banner -loglevel error -i "rtmp://127.0.0.1:1935/live/cam" >/dev/null 2>&1 && return 0
            sleep 0.3
        done ;;
    rtsp|rtsp4)
        for i in $(seq 1 30); do
            timeout 2 ffprobe -hide_banner -loglevel error -rtsp_transport tcp -i "rtsp://127.0.0.1:8554/live/cam" >/dev/null 2>&1 && return 0
            sleep 0.3
        done ;;
    hls)
        for i in $(seq 1 40); do
            # Any playlist answers: akio's is a media playlist (EXT-X-TARGETDURATION),
            # mediamtx's a multivariant one (EXT-X-STREAM-INF).
            timeout 2 wget -qO- "http://127.0.0.1:8080/live/cam/index.m3u8" 2>/dev/null | grep -q 'EXTM3U' && return 0
            sleep 0.3
        done ;;
    esac
    return 1
}

run_one() { # round server scenario
    local r=$1 srv=$2 sc=$3
    local pub rd nr warm tag out
    pub=$(pub_url "$sc"); rd=$(read_url "$sc"); nr=$(readers_of "$sc"); warm=$(warm_of "$sc")
    tag="$srv-$sc-r$r"
    rm -f "$W"/shm/"$srv-$sc-$r-"*.flv
    start_server "$srv" "$tag" || return 1
    local spid=$SRV
    local pubpid
    if [ "${sc#rtsp}" != "$sc" ]; then
        ffmpeg -hide_banner -loglevel error -re -stream_loop -1 -i "$W/stream.flv" \
            -c copy -f rtsp -rtsp_transport tcp "$pub" > "$O/$tag-pub.log" 2>&1 &
    else
        ffmpeg -hide_banner -loglevel error -re -stream_loop -1 -i "$W/stream.flv" \
            -c copy -f flv "$pub" > "$O/$tag-pub.log" 2>&1 &
    fi
    pubpid=$!
    sleep 1
    # Readers start only once the publisher's stream is readable (RTMP/RTSP: ffprobe; HLS: the
    # media playlist), so the same load reaches both servers.
    wait_stream "$sc" || echo "run.sh: stream not ready for $tag" >&2
    if [ "$sc" = hls ]; then sleep 1; fi
    local rpids=()
    for i in $(seq 1 "$nr"); do
        out="$W/shm/$srv-$sc-$r-$i.flv"
        if [ "${sc#rtsp}" != "$sc" ]; then
            # The raw data muxer: akio's RTSP server gives ffmpeg no PTS (decoding works, the
            # FLV and MPEG-TS muxers refuse the packets), so the reader writes the video
            # packets as they arrive. Both servers get the same command.
            ffmpeg -hide_banner -loglevel error -rtsp_transport tcp -i "$rd" \
                -map 0:v -c copy -f data "$out" > "$O/$tag-reader-$i.log" 2>&1 &
        else
            ffmpeg -hide_banner -loglevel error -i "$rd" -c copy -f flv "$out" \
                > "$O/$tag-reader-$i.log" 2>&1 &
        fi
        rpids+=("$!")
    done
    sleep "$warm"
    local c0 b0 c1 b1 t0 t1
    c0=$(awk '{print $14+$15}' "/proc/$spid/stat")
    b0=0
    for i in $(seq 1 "$nr"); do b0=$((b0 + $(stat -c %s "$W/shm/$srv-$sc-$r-$i.flv" 2>/dev/null || echo 0))); done
    t0=$(date +%s.%N)
    sleep "$T"
    c1=$(awk '{print $14+$15}' "/proc/$spid/stat")
    b1=0
    for i in $(seq 1 "$nr"); do b1=$((b1 + $(stat -c %s "$W/shm/$srv-$sc-$r-$i.flv" 2>/dev/null || echo 0))); done
    t1=$(date +%s.%N)
    kill "$pubpid" "${rpids[@]}" 2>/dev/null || true
    wait "$pubpid" "${rpids[@]}" 2>/dev/null || true
    kill "$spid" 2>/dev/null || true
    wait "$spid" 2>/dev/null || true
    rm -f "$W"/shm/"$srv-$sc-$r-"*.flv
    local wall ticks bytes
    wall=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f", b-a}')
    ticks=$((c1 - c0))
    bytes=$((b1 - b0))
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$r" "$(loadavg)" "$srv" "$sc" "$nr" "$wall" "$ticks" \
        "$(awk -v t="$ticks" 'BEGIN{printf "%.1f", t*10}')" "$bytes" \
        "$(awk -v b="$bytes" -v w="$wall" 'BEGIN{printf "%.3f", b/w/1e6}')" \
        "$(awk -v t="$ticks" -v b="$bytes" 'BEGIN{if (b>0) printf "%.2f", t*10000/(b/1e6); else print "NA"}')" \
        | tee -a "$O/rows.tsv"
}

echo -e "round\tload\tserver\tscenario\treaders\twall_s\tticks\tcpu_ms\tdelivered_bytes\tMB_per_s\tcpu_us_per_MB" > "$O/rows.tsv"
for r in $(seq 1 "$ROUNDS"); do
    for sc in $SCENARIOS; do
        if [ $((r % 2)) = 1 ]; then
            run_one "$r" akio "$sc"
            run_one "$r" mediamtx "$sc"
        else
            run_one "$r" mediamtx "$sc"
            run_one "$r" akio "$sc"
        fi
    done
done
echo done > "$O/done"
echo "rows in $O/rows.tsv" >&2
