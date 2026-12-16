# M15-T44: akio-media for akit's streaming roles: RTMP start deadline and preamble, RTMP client counters and state hook, SRT push hooks, HLS of two formats, WHEP play wait (ADR-197, akit A263-A267, A295, A297, A298)

**Reported window: two parts of one resumed run on the benchmark host (`gpu51`, `192.168.1.3`):
the first 2026-12-16 19:41:37-19:46:17 local (11:41:37-11:46:17 UTC) reached 102 rows and was
stopped by `STOP` when the external HttpArena `ha-ws-run`/`gcannon` containers appeared; the
resumed part 2026-12-17 00:13:34-00:18:43 local (2026-12-16 16:13:34-16:18:43 UTC) ran the
remaining 115 rows in one `quiet.sh` window. Final set: 217/217 rows, 0 failed/zero-rate rows,
0 retries, 46 rows CONTENDED (all in the first part, from the external containers; kept in
`raw`, labels kept, excluded from the medians/ratios), 0 CONTENDED_lost, 171 clean rows, clean
n per cell 4-7 (minimum 4), no rerun.** base `90815d1e` (the parent of the batch's first
commit), feat `d92490d83` (the batch tip, in main), cur = the branch tree (main `7eb0e71a1` +
this harness; runner commit `74d6a1c56`). The first part's 102 rows with 46 CONTENDED are not a
standalone result set; they are kept in `raw/rows.tsv` and the 46 are excluded. The 56 clean
rows of that part plus the 115 resumed rows (all clean) are the 171 clean rows used; n per cell
is given. Later main work is cur drift, not the batch: `59b5b1ef2` A312
(`HubConfig::on_stream_removed`), `e206fdc2e` (the ADR renumber), tests/docs, `dffa05fb2`
(T25's `media-bench-server`, which is not at base or feat). T43 (`291a9b847f`, the client
server chain/certificate module) merged into main after this measured tree; it does not touch
akio-media and is not in cur here (the branch is based on `7eb0e71a1`).

## What was measured

- The batch is eight contiguous commits: `f363d3c40` A265 (SRT stream-ID query split),
  `dfea54684` A263 (RTMP message bound, refusals, deadline to publish/play, the preamble sent
  once under a lock), `b49bb0daf` A297 (RTMP client over TLS, `rtmps://`), `b3cfa6105` A298
  (RTMP client state hook and counters; SRT push hooks), `f904c6606` A266 (HTTP-FLV and HLS under
  a path prefix; one Hls serving both segment formats), `a48a423fa` A267 (a WHEP offer waits for
  its publisher, a viewer for a republish), `ea3516d16` A295 (MP4 probe skipping the sample
  tables), `d92490d83` A264 (RTSP request hook, DESCRIBE authorized, queries kept, sessionless
  idle bound).
- 12 scenarios × the trees each runs on × 7 rounds, one run per (scenario, tree) per round,
  scenario and tree order rotating, CPUs per scenario, 2 s loads (the sans-io MP4 probe is a
  count row: 200,000 probes, not a 2 s load), warm-up unmeasured, one quiet window:
  - **base/feat/cur**: **rtmp-fanout** (100 RTMP pulls, source 2,000 packets/s; delivered
    packets/s and the server's CPU per packet on CPUs 0-3, load 4-11), **rtmp-push** (unpaced
    sender; messages the server hub received/s and the load's CPU per message), **srt-push**
    (unpaced sender; SRT packets sent/s and the load's CPU per packet), **hls-root** (playlist +
    segment requests/s and the server's CPU per request, default prefix, `ts`), **rtsp-request**
    (DESCRIBE requests/s and the server's CPU per request, default), **rtmp-start** (publish
    starts/s and the server's CPU per start; the default start deadline is armed, never fired),
    **whep-offer** (WHEP offers/s and the server's CPU per offer, publisher live; mock media
    engine, the `WhipServer` offer/hub/answer logic is the real code).
  - **feat/cur only (the new fields do not exist at base)**: **hls-prefix** (prefix `/hls`,
    `ts` + `fmp4`; playlist+segment requests/s and server CPU per request), **whep-wait**
    (`play_wait` 2 s, publisher after 1.5 s; 201s/s, server CPU per offer and the wait time),
    **rtsp-hook** (`on_request` set, returns `None`; DESCRIBE requests/s and server CPU), 
    **rtmps-push** (RTMPS push over TLS, server and client in one process; messages the hub
    received/s and the process's CPU per message, both ends), **mp4-probe** (the sans-io
    `Prober` over `large.mp4`; probes/s, this process's CPU per probe, reads and read bytes per
    probe, against the full `Movie::from_bytes` once).
- **Which scenarios exercise which batch change, and what they do not** (the same table as the
  README):

  | Scenario | Change exercised | Not exercised |
  |---|---|---|
  | RTMP fan-out, 100 players | A263: the egress's per-packet preamble `Option` check; delivered packets/s, server CPU/packet | the start deadline firing, refusals, `max_message_bytes`, play starts |
  | RTMP push send rate | A298: the client's relaxed `fetch_add` per message; messages/s, load CPU/message | `on_state`, reconnect/`Closed`, TLS |
  | SRT push | A298: the per-send hooks `Option` check; SRT packets sent/s, load CPU/packet | `on_connect`/`on_close` bodies, source wait, A265's stream-ID query |
  | HLS root, default | A266: the per-request prefix/format lookup at the defaults; playlist+segment req/s, server CPU/req | prefix/formats (next row), HTTP-FLV, keys, multivariant, parts |
  | HLS `/hls`, ts+fmp4 | A266: prefix `/hls` and both formats; requests/s for both, server CPU/req | HTTP-FLV prefix, per-format keys, multivariant, parts; no base counterpart |
  | RTSP DESCRIBE, default | A264: the per-request `on_request` `Option` check and query handling; req/s, server CPU/req | `on_request` set (next row), `idle_timeout`, authorization refusals, PLAY/SETUP |
  | RTSP DESCRIBE, `on_request` set | A264: the hook `Option` check with a hook set; req/s, server CPU/req | a hook that answers, credentials, `idle_timeout`; no base counterpart |
  | RTMP publish starts | A263: the start-deadline timer armed per connection; starts/s, server CPU/start | a deadline that fires, play starts, refusals |
  | WHEP offers, publisher live | A267: the default `play_wait` 0 offer path; 201s/s, server CPU/offer | real WebRTC media/ICE/DTLS, the wait (next row) |
  | WHEP offers, `play_wait` | A267: offers held for a publisher that arrives after 1.5 s, then answered 201; 201s/s, server CPU/offer, wait time | 404 when the wait expires, 503 past `max_play_waiters`, `close_all`, `republish_wait`, real media; no base counterpart |
  | RTMPS push over TLS | A297: an RTMP push over `rtmps://` (self-signed certificate, both ends in one process); messages/s, process CPU/message (both ends) | reconnect, untrusted roots, `rtmps` pulls, the certificate chain |
  | MP4 probe | A295: the sans-io probe over a file with a large sample table; probes/s, CPU/probe, reads and read bytes/probe, against the full parse | real disk I/O (the image is in memory; the probe is sans-io), other files/boxes/limits, the index build; no base counterpart |

- **Harness and the one difference**: the base-compatible harness (`media_roles_common`,
  `media-roles-server`, `media-roles-bench`) uses only API that predates the batch, so the same
  source is built in base, feat and cur. The new-API harness (`media-roles-feat-server`,
  `media-roles-feat-bench`) is built only for feat and cur, because base lacks the fields
  (`RtmpConfig` `start_timeout`/`max_message_bytes`, `RtmpClientConfig` `on_state`/`stats`/
  `tls`, `HlsConfig` `prefix`/`formats`, `WhipConfig` `play_wait`/`max_play_waiters`,
  `RtspConfig` `on_request`/`idle_timeout`, SRT `push_with`/hooks, `mp4::Prober`). These
  feat/cur-only rows have no base counterpart. The HLS publisher is synthetic (`h264_aac.flv`,
  real time; 1 s segments, no parts; `ts` at the root and `ts`+`fmp4` under `/hls`), RTSP and
  WHEP likewise hold a synthetic publisher; the WHEP media engine is a mock (the server logic is
  real, no WebRTC media). The MP4 probe runs on `$DIR/mp4/large.mp4` (ffmpeg 6.1.1: 5 s of 64x48
  25 fps H.264 + 48 kHz mono AAC, stream-looped 240x, `moov` at the front; 7,040,852 bytes,
  86,401 samples, 686,018-byte `moov`); `Movie::from_bytes` of the same file is timed once for
  comparison, outside the probe's CPU.
- **Hygiene**: each row records the host, commit, 1-minute load, `quiet.state` and the
  `fit-llm`/`qwen4` states before and after, the strata CPU (ms/s) and every other process's
  CPU (ms/s; includes the strata processes as in T40), CONTENDED (fixed rule: fit-llm active,
  or qwen4 active and strata over 2% of a core, or another process over 50 ms/s) and
  CONTENDED_lost (quiet.state missing before/after or fit-llm active before/after).
  CONTENDED/CONTENDED_lost rows stay in `raw/rows.tsv` with their labels and are excluded from
  the medians/ratios; n per cell is the clean rows. The raw rows are in `raw/rows.tsv`; the
  medians and the hygiene table are in `raw/summary.md`.
- **Runner**: short per-row processes (`tools/row.sh`) under a resumable split driver
  (`tools/go.sh` with `setsid nohup`, `window.sh`, `driver.sh`), rows appended to `raw/rows.tsv`
  at once, a no-result row retried up to twice (then `raw/failed.txt`; four failures stop the
  driver), rows already on disk skipped on a resume, a `quiet.sh` window reopened until
  `ALLDONE`. Host ports 100-603 (below the ephemeral range 1024-65535, the servers run as root),
  unique per row, so no client ephemeral port collides with a server; no conntrack wait (a few
  hundred connections a round, well below the table).
- **The external interference and the resume**: the first window (19:41:37, load 2.72 before;
  df 50G) reached row 102 (rounds 1-3 complete, round 4 partial). At 19:43:51 a foreign Docker
  container `ha-ws-run` (images `ha-ws-stock`, then `ha-ws-default`; `/server` pid 3180354 under
  containerd-shim pid 3180330) started at 211-226% CPU, and a `gcannon` load container
  (`agitated_mirzakhani`, image `gcannon:latest`) appeared; neither is ours and neither was
  stopped or changed. `STOP` was written at 19:46:14; the driver exited at the next row
  boundary, the quiet window ended and restored fit-llm, and the local fetch took the 102 rows
  (46 CONTENDED, all from these containers; `other` 72.7-15,590.7 ms/s). The resume at
  00:13:34 ran when `ha-ws-run`/`gcannon` were gone, no `/server`, load 0.00, `quiet.sh`
  available; the driver skipped the 102 saved rows and ran the 115 remaining rows (round 4 from
  row 10 onward, rounds 5-7); all 115 are clean. The external containers/processes were never
  held, killed or changed; `/root/ha-*`, `/root/akio-bench` and other dirs were not touched.

## Result

`raw/rows.tsv` (217 rows, 171 clean); the tables below are `raw/summary.md`.

| Scenario | n (base/feat/cur) | base | feat | cur | feat/base ratio of medians | feat/base same-round median (min-max) | cur/base ratio of medians | cur/base same-round median (min-max) | CPU us/unit base / feat / cur |
|---|---:|---:|---:|---:|---:|---|---:|---|---:|---|
| RTMP fan-out, 100 players (delivered packets/s) | 6/4/7 | 199,973 (199,849-200,013) | 199,987 (199,982-199,998) | 199,978 (199,958-200,000) | 1.000 | 1.000 (1.000-1.001) | 1.000 | 1.000 (1.000-1.001) | 4.90 / 4.95 / 4.90 |
| RTMP push send rate (messages/s in the server hub) | 6/6/6 | 228,320 (226,727-231,107) | 228,208 (227,595-229,631) | 229,288 (228,251-230,371) | 1.000 | 1.003 (0.996-1.006) | 1.004 | 1.007 (0.988-1.012) | 4.38 / 4.38 / 4.36 |
| SRT push (SRT packets sent/s) | 4/5/6 | 88,500 (85,128-94,695) | 92,677 (81,405-94,486) | 87,306 (79,093-95,690) | 1.047 | 0.986 (0.928-1.089) | 0.987 | 1.015 (0.945-1.124) | 13.36 / 12.68 / 13.35 |
| HLS playlist+segment requests/s (root, ts) | 7/6/4 | 94,454 (91,622-99,424) | 94,170 (92,040-98,978) | 98,703 (96,205-99,974) | 0.997 | 0.992 (0.980-0.999) | 1.045 | 1.020 (0.985-1.044) | 10.59 / 10.62 / 9.78 |
| RTSP DESCRIBE requests/s (default config) | 4/5/7 | 105,754 (104,954-107,509) | 102,005 (96,847-105,239) | 107,229 (100,485-108,963) | 0.965 | 0.945 (0.923-1.001) | 1.014 | 0.984 (0.956-1.016) | 9.55 / 9.85 / 9.37 |
| RTMP publish starts/s (start deadline armed) | 6/6/5 | 3,680 (3,666-3,682) | 3,680 (3,673-3,685) | 3,672 (3,665-3,681) | 1.000 | 1.001 (0.997-1.003) | 0.998 | 0.997 (0.995-1.003) | 161.66 / 158.98 / 137.77 |
| WHEP offers/s (publisher live) | 6/5/6 | 155,956 (150,483-159,564) | 158,000 (150,368-159,277) | 157,805 (151,596-162,280) | 1.013 | 1.000 (0.980-1.043) | 1.012 | 1.012 (0.950-1.062) | 20.12 / 19.87 / 19.64 |

| Scenario (new API; feat/cur only) | n (feat/cur) | feat | cur | cur/feat ratio of medians | cur/feat same-round median (min-max) | CPU us/unit feat / cur |
|---|---:|---:|---:|---:|---|---:|---|
| HLS playlist+segment requests/s (/hls, ts+fmp4) | 4/5 | 102,821 (101,279-103,965) | 103,377 (97,488-103,487) | 1.005 | 1.004 (0.993-1.021) | 9.75 / 9.47 |
| WHEP offers/s (play_wait, publisher after 1.5 s) | 7/6 | 80,026 (76,013-82,301) | 80,282 (79,606-82,362) | 1.003 | 1.002 (0.978-1.063) | 19.78 / 19.27 |
| RTSP DESCRIBE requests/s (on_request set) | 6/6 | 106,380 (103,186-106,666) | 105,630 (99,576-108,930) | 0.993 | 1.005 (0.936-1.030) | 9.49 / 9.52 |
| RTMPS push over TLS (messages/s, CPU both ends) | 4/6 | 221,864 (221,047-222,320) | 213,137 (212,493-214,035) | 0.961 | 0.960 (0.956-0.966) | 8.65 / 11.06 |
| MP4 probe (probes/s, CPU in-process) | 5/5 | 813,021 (805,746-817,204) | 803,487 (791,045-828,276) | 0.988 | 0.995 (0.971-1.019) | 1.20 / 1.20 |

Rates are units/s: delivered packets (fan-out), messages the server hub received (RTMP push),
SRT packets sent, HTTP playlist+segment requests, RTSP DESCRIBE requests, publish starts, WHEP
201s, RTMPS messages the server hub received (both ends in one process), MP4 probes (in one
process). CPU us/unit is the server process's CPU for fan-out / HLS / RTSP / RTMP start / WHEP,
the load process's CPU for RTMP push / SRT push / RTMPS (both ends) and MP4 (this process's
threads). Medians and ratios use the clean rows; n is the clean rows per cell; the 46 CONTENDED
rows are kept in `raw` and excluded, as in the T43 report's excluded rows.

- **The fan-out, push and HLS rows of the row's left show no measurable cost.** Fan-out feat/base
  1.000 (same round 1.000, 1.000-1.001), CPU 4.90/4.95 us/packet; RTMP push 1.000 (1.003,
  0.996-1.006), CPU 4.38/4.38 us/message; HLS default root 0.997 (0.992, 0.980-0.999), CPU
  10.59/10.62 us/request; HLS prefix+formats (feat/cur) 1.005 (1.004, 0.993-1.021), CPU
  9.75/9.47. The SRT push row is mixed by its own unpaced rate: medians feat/base 1.047, but
  the same-round median 0.986 (0.928-1.089), cur/base 0.987 (1.015, 0.945-1.124), CPU
  13.36/12.68/13.35 — no consistent direction; the per-event `Option` check is below the noise
  of the unpaced SRT push. No production change follows.
- **RTMP start deadline**: feat/base 1.000 (1.001, 0.997-1.003), CPU 161.66/158.98 us/start
  (cur 137.77, later drift). The timer is armed at the default, never fired; no measurable cost
  of arming it.
- **The RTSP default path is the one measured cost of the batch**: feat/base 0.965 by the ratio
  of medians, same-round 0.945 (0.923-1.001), CPU 9.55 -> 9.85 us/request (+3%); cur/base
  1.014. The `on_request` `Option` check and the query handling A264 adds are visible at ~100k
  DESCRIBE/s; the hook-set row (both feat and cur have it) is 0.993 (1.005, 0.936-1.030), CPU
  9.49/9.52. This is a small cost of the new feature, not a win; no production change, no
  further pass.
- **WHEP**: publisher live feat/base 1.013 (1.000, 0.980-1.043), CPU 20.12/19.87; the wait row
  (feat/cur) is 1.003 (1.002, 0.978-1.063), CPU 19.78/19.27, wait-max 998.73 ms and wait-avg
  0.05 ms (the publisher arrives 1.5 s in; the offers that arrive first wait ~1 s, then 201).
  The default path and the wait path show no drift; there is no base for the wait.
- **RTMPS push (feat/cur)**: 221,864 feat, 213,137 cur, cur/feat 0.961 (0.960, 0.956-0.966), CPU
  both ends 8.65/11.06 us/message. This is later cur drift (A312 etc.), not the batch; A297 has
  no base counterpart (base has no `tls` config). The TLS push itself runs cleanly.
- **MP4 probe (feat/cur)**: 813,021 feat, 803,487 cur probes/s (cur/feat 0.988, 0.995,
  0.971-1.019), 1.20 us/probe self CPU on both; 52 reads and 1,182 read bytes per probe, 86,401
  samples, 686,018-byte `moov`, 7,040,852-byte file; the full `Movie::from_bytes` of the same
  file takes 1,038.0 us (2 tracks). The probe's reads do not grow with the sample table; no base
  counterpart.
- **cur/base drift (later work, not the batch)**: fan-out 1.000, RTMP push 1.004, SRT push
  0.987, HLS root 1.045, RTSP 1.014, RTMP start 0.998, WHEP 1.012; RTMPS cur/feat 0.961, MP4
  0.988. The cur tree is main `7eb0e71a1` + the harness (A312 etc.); the RTMPS and MP4
  feat/cur rows are the new-API reference, not a base A/B.
- **Decision**: the row's left's fan-out, push and HLS default/prefix+formats, and RTMP start /
  WHEP, show no measurable cost; SRT push is noise-bound; the RTSP default path costs ~3.5-5.5%
  by rate and +3% CPU (the new per-request hook/query path); the new-API modes (HLS
  prefix+formats, RTSP hook, RTMPS, MP4 probe, WHEP wait) are measured feat/cur only. No
  production change, no measured win from a further change. The row is benchmarked **yes**,
  optimized **yes (checked, no further pass)**.

## Hygiene and window

| Scenario | rows (base/feat/cur) | other ms/s (min-max) | strata ms/s (min-max) | quiet present | fit-llm active | qwen4 active | CONTENDED rows (base/feat/cur) | CONTENDED_lost rows (base/feat/cur) | errors |
|---|---|---:|---:|---:|---:|---:|---|---|---|
| RTMP fan-out, 100 players | 7/7/7 | 0.0-6546.5 | 0.0-0.0 | 21/21 | 0/21 | 12/21 | 1/3/0 | 0/0/0 | 0 |
| RTMP push send rate | 7/7/7 | 0.0-13911.3 | 0.0-3.6 | 21/21 | 0/21 | 12/21 | 1/1/1 | 0/0/0 | 0 |
| SRT push | 7/7/7 | 0.0-14652.8 | 0.0-3.4 | 21/21 | 0/21 | 12/21 | 3/2/1 | 0/0/0 | 0 |
| HLS root, default | 7/7/7 | 0.0-13481.9 | 0.0-3.3 | 21/21 | 0/21 | 9/21 | 0/1/3 | 0/0/0 | 0 |
| RTSP DESCRIBE, default | 7/7/7 | 0.0-14293.7 | 0.0-0.0 | 21/21 | 0/21 | 9/21 | 3/2/0 | 0/0/0 | 0 |
| RTMP publish starts | 7/7/7 | 0.0-4804.4 | 0.0-0.0 | 21/21 | 0/21 | 9/21 | 1/1/2 | 0/0/0 | 0 |
| WHEP offers, publisher live | 7/7/7 | 0.0-5035.9 | 0.0-4.0 | 21/21 | 0/21 | 12/21 | 1/2/1 | 0/0/0 | 0 |
| HLS /hls, ts+fmp4 | -/7/7 | 7.3-7130.4 | 0.0-2.4 | 14/14 | 0/14 | 8/14 | -/3/2 | -/0/0 | 0 |
| WHEP offers, play_wait | -/7/7 | 4.0-3534.3 | 0.0-4.0 | 14/14 | 0/14 | 8/14 | -/0/1 | -/0/0 | 0 |
| RTSP DESCRIBE, on_request | -/7/7 | 0.0-13278.8 | 0.0-0.0 | 14/14 | 0/14 | 8/14 | -/1/1 | -/0/0 | 0 |
| RTMPS push over TLS | -/7/7 | 4.3-12880.5 | 0.0-0.0 | 14/14 | 0/14 | 8/14 | -/3/1 | -/0/0 | 0 |
| MP4 probe | -/7/7 | 0.0-15590.7 | 0.0-0.0 | 14/14 | 0/14 | 8/14 | -/2/2 | -/0/0 | 0 |

- 217 rows, all 7 rounds for every (scenario, tree); no failed/zero-rate row, no retry; 171
  clean, 46 CONTENDED (all in the first part, from `ha-ws-run`/`gcannon`, `other`
  72.7-15,590.7 ms/s), 0 CONTENDED_lost; every `quiet.state` present before and after, fit-llm
  inactive before and after (the quiet window); qwen4 was inactive in the first 102 rows and
  active in the resumed 115, with strata 0.0-4.0 ms/s (never over the 20 ms/s rule); clean rows'
  other 0.0-44.4 ms/s and strata 0.0-4.0. Load 0.00-7.58 (the benchmark's own included; 0.00
  at the resume start, 0.97 after the window; idle before the first part except the previous
  T43 run's 2.72 decaying). The first part's 102 rows with 46 CONTENDED are kept in `raw` and
  excluded; the n per cell is 4-7. Clean n per cell is never below 4, so the all-217 rerun
  (option 2) was not taken; the resume (option 1) was.
- Host: handed over twice: at the first window `before.txt` (19:40:35) shows df 50G, load 2.72,
  fit-llm active, qwen4 inactive, ffmpeg 6.1.1, 6 users; at 19:46:39 after the stop df 49G, fit
  active, qwen4 inactive, quiet.state absent, `/root/t44` kept with 102 rows; at the resume
  00:13:26 df 49G, load 0.00, no containers, no `/server`, quiet.state absent, quiet.sh
  available, fit active, qwen4 active. After the resume (00:18:46): 217 rows, df 49G, load 0.97,
  fit active, qwen4 active, conntrack 22,429, 7 users. After the clean (00:19:49,
  `raw/host-after-clean.txt`): `/root/t44` absent, df 50G, load 0.39, no containers, no
  `/server`, no benchmark process, fit-llm/qwen4/gnome-remote-desktop active, quiet.state absent,
  conntrack 554. The external containers were not touched; `/root/ha-*`, `/root/akio-bench` and
  other dirs were not touched. `quiet.sh`'s pre-existing `fitconf-control-plane` container start
  error remains; it is not ours. 6-7 users logged in (the host's).

## Not measured

The RTMP start deadline firing and play starts; RTMP refusals (`Denied` codes),
`max_message_bytes`; the RTMP client `on_state` hook and reconnect/`Closed` paths; the SRT push
`on_connect`/`on_close` hooks, `source_wait` and A265's stream-ID query; `on_request` answering,
RTSP credentials, DESCRIBE authorization and `idle_timeout`; HTTP-FLV, HLS keys, multivariant
and LL-HLS parts; real WebRTC media/ICE/DTLS, WHEP 404 expiry, `max_play_waiters` 503,
`close_all` and `republish_wait`; RTMPS reconnect and untrusted roots; MP4 disk I/O, other
files/boxes/limits, the index build; TLS on the other protocols; other codecs/streams, sizes,
connection counts, threads, CPUs, io_uring and other scheduling modes, real networks; any
production change. The first part's 46 CONTENDED rows are kept in `raw` and excluded from the
ratios; they are not results.

## Reproduce

```sh
bench/results/media-roles-2026-12-16/tools/run.sh 7
bench/results/media-roles-2026-12-16/tools/run.sh fetch
bench/results/media-roles-2026-12-16/tools/run.sh clean
```

One command extracts base and feat, syncs both and the worktree, builds the harnesses on the
host, prepares the MP4 fixture, launches the split driver under quiet.sh, polls until
`ALLDONE`/`STOP`, fetches `raw/`, and writes `raw/summary.md`. On external interference the
driver stops on `STOP`; after the host is quiet, remove `raw/STOP`, relaunch `go.sh` with the
same env, and the driver skips the saved rows. If a cell's clean n is below 2, clean and rerun
the full 217 fresh instead of pooling a thin set. Local (akio): `cargo build --release -p
akio-media --example media-roles-server --example media-roles-bench --example
media-roles-feat-server --example media-roles-feat-bench`.

## Files

- `tools/run.sh`, `on-host-build.sh`, `row.sh`, `driver.sh`, `window.sh`, `go.sh`, `medians.py`:
  the runner and the analysis (medians exclude CONTENDED/CONTENDED_lost and print n per cell).
- `raw/rows.tsv`: 217 rows, 171 clean, 46 CONTENDED; `raw/failed.txt` absent (0 failed); `raw/`
  also has the per-row server/load logs, `driver.log`, `row.log`, `run.log`, `env.txt`,
  `before.txt`, `after.txt` and `host-after-clean.txt`.
- `raw/summary.md`: the tables above.
- `README.md`: the method (no numbers originally; the run result is this report).
