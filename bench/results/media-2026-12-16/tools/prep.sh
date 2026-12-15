#!/bin/bash
# M15-T25: the test stream every publisher plays (both servers get the same file):
# 1920x1080 25 fps H.264 at 12 Mbit/s + AAC 128 kbit/s, 30 s, FLV (enough bytes for the server CPU
# to show over a few seconds at the 10 ms tick of /proc). ffmpeg only, no system packages.
set -euo pipefail
W=${W:-/root/m15t25}
mkdir -p "$W"
ffmpeg -y -hide_banner -loglevel error \
    -f lavfi -i testsrc2=size=1920x1080:rate=25 -f lavfi -i sine=frequency=440:sample_rate=48000 \
    -t 30 -c:v libx264 -preset veryfast -b:v 12M -maxrate 12M -bufsize 24M -g 50 -c:a aac -b:a 128k -f flv "$W/stream.flv"
ffprobe -hide_banner -loglevel error -show_entries format=duration,bit_rate,size -of default=nw=1 "$W/stream.flv"
