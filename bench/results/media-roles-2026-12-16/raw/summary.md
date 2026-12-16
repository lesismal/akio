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

Rates and CPU us/unit use only the clean rows: CONTENDED and CONTENDED_lost rows stay in raw with their labels and are excluded; n is the clean rows per cell. Rates are units/s: delivered packets (fan-out), messages the server hub received (RTMP push), SRT packets sent (SRT push), HTTP playlist+segment requests (HLS), RTSP DESCRIBE requests, publish starts, WHEP 201s, RTMPS messages the server hub received (both ends in one process), MP4 probes (in one process). CPU us/unit is the server process's CPU for fan-out / HLS / RTSP / RTMP start / WHEP, the load process's CPU for RTMP push / SRT push / RTMPS (both ends) and MP4 (this process's threads). A row that failed after 3 attempts is in raw/failed.txt and absent here; the feat/cur-only rows have no base counterpart (the new fields do not exist there).

| Scenario | rows (base/feat/cur) | other ms/s (min-max) | strata ms/s (min-max) | quiet present | fit-llm active | qwen4 active | CONTENDED rows (base/feat/cur) | CONTENDED_lost rows (base/feat/cur) | errors |
|---|---|---:|---:|---:|---:|---:|---|---|---|
| RTMP fan-out, 100 players (delivered packets/s) | 7/7/7 | 0.0-6546.5 | 0.0-0.0 | 21/21 | 0/21 | 12/21 | 1/3/0 | 0/0/0 | 0 |
| RTMP push send rate (messages/s in the server hub) | 7/7/7 | 0.0-13911.3 | 0.0-3.6 | 21/21 | 0/21 | 12/21 | 1/1/1 | 0/0/0 | 0 |
| SRT push (SRT packets sent/s) | 7/7/7 | 0.0-14652.8 | 0.0-3.4 | 21/21 | 0/21 | 12/21 | 3/2/1 | 0/0/0 | 0 |
| HLS playlist+segment requests/s (root, ts) | 7/7/7 | 0.0-13481.9 | 0.0-3.3 | 21/21 | 0/21 | 9/21 | 0/1/3 | 0/0/0 | 0 |
| RTSP DESCRIBE requests/s (default config) | 7/7/7 | 0.0-14293.7 | 0.0-0.0 | 21/21 | 0/21 | 9/21 | 3/2/0 | 0/0/0 | 0 |
| RTMP publish starts/s (start deadline armed) | 7/7/7 | 0.0-4804.4 | 0.0-0.0 | 21/21 | 0/21 | 9/21 | 1/1/2 | 0/0/0 | 0 |
| WHEP offers/s (publisher live) | 7/7/7 | 0.0-5035.9 | 0.0-4.0 | 21/21 | 0/21 | 12/21 | 1/2/1 | 0/0/0 | 0 |
| HLS playlist+segment requests/s (/hls, ts+fmp4) | -/7/7 | 7.3-7130.4 | 0.0-2.4 | 14/14 | 0/14 | 8/14 | -/3/2 | -/0/0 | 0 |
| WHEP offers/s (play_wait, publisher after 1.5 s) | -/7/7 | 4.0-3534.3 | 0.0-4.0 | 14/14 | 0/14 | 8/14 | -/0/1 | -/0/0 | 0 |
| RTSP DESCRIBE requests/s (on_request set) | -/7/7 | 0.0-13278.8 | 0.0-0.0 | 14/14 | 0/14 | 8/14 | -/1/1 | -/0/0 | 0 |
| RTMPS push over TLS (messages/s, CPU both ends) | -/7/7 | 4.3-12880.5 | 0.0-0.0 | 14/14 | 0/14 | 8/14 | -/3/1 | -/0/0 | 0 |
| MP4 probe (probes/s, CPU in-process) | -/7/7 | 0.0-15590.7 | 0.0-0.0 | 14/14 | 0/14 | 8/14 | -/2/2 | -/0/0 | 0 |

CONTENDED is the fixed rule (fit-llm active, or qwen4 active and strata over 2% of a core, or another process over 50 ms/s); other-ms/s is every process alive across the row except the benchmark server/load processes and the harness shell (it includes the strata processes as in T40); strata-ms/s is the strata processes alone (a negative value means the strata process set changed during the row). CONTENDED_lost marks a row whose quiet window was not held. Rows stay in raw with their labels; CONTENDED and CONTENDED_lost rows are excluded from the medians and ratios, and n per cell is the clean rows.

Settings from the first row of each scenario (extras):
- RTMP fan-out, 100 players (delivered packets/s): players=100 source-rate=2000
- RTMP push send rate (messages/s in the server hub): source-rate=0
- SRT push (SRT packets sent/s): source-rate=0 send-drop=0 send-drop-total=0
- HLS playlist+segment requests/s (root, ts): prefix= formats=ts threads=2 playlists=92122 segments=92122
- RTSP DESCRIBE requests/s (default config): threads=2
- RTMP publish starts/s (start deadline armed): workers=4
- WHEP offers/s (publisher live): threads=4 wait-avg-ms=0.03 wait-max-ms=13.70
- HLS playlist+segment requests/s (/hls, ts+fmp4): prefix=/hls formats=ts,fmp4 threads=2 playlists=94040 segments=94040
- WHEP offers/s (play_wait, publisher after 1.5 s): threads=4 wait-avg-ms=0.05 wait-max-ms=998.73
- RTSP DESCRIBE requests/s (on_request set): threads=2
- RTMPS push over TLS (messages/s, CPU both ends): cpu=both-ends source-rate=0
- MP4 probe (probes/s, CPU in-process): cpu=in-process reads-per-probe=52 read-bytes-per-probe=1182 samples=86401 moov-bytes=686018 parse-us=1038.0 file-bytes=7040852 track-counts=2
