| Scenario | base req/s | feat req/s | cur req/s | feat/base ratio of medians | feat/base same-round median (min-max) | cur/base ratio of medians | cur/base same-round median (min-max) | CPU us/req base / feat / cur |
|---|---:|---:|---:|---:|---|---:|---|---:|---|
| HTTP/1.1 keep-alive (origin) | 544,542 (540,058-547,907) | 542,882 (539,804-544,316) | 507,154 (499,408-509,962) | 0.997 | 0.996 (0.992-1.003) | 0.931 | 0.930 (0.911-0.943) | 7.35 / 7.37 / 7.46 |
| HTTP/1.1 pipelined 16 (origin) | 4,049,464 (4,006,240-4,078,288) | 4,050,064 (4,031,656-4,156,880) | 4,959,920 (4,770,816-5,008,200) | 1.000 | 0.998 (0.993-1.038) | 1.225 | 1.226 (1.173-1.237) | 0.99 / 0.99 / 0.79 |
| h2c (HTTP/2 cleartext) | 3,103,024 (3,050,968-3,127,032) | 3,060,584 (2,994,416-3,099,576) | 2,875,016 (2,830,504-2,888,648) | 0.986 | 0.983 (0.958-1.015) | 0.927 | 0.925 (0.912-0.944) | 1.29 / 1.31 / 1.39 |
| HTTP/3 | 699,290 (685,252-715,604) | 698,105 (672,259-720,197) | 822,354 (797,423-833,687) | 0.998 | 1.005 (0.961-1.021) | 1.176 | 1.176 (1.114-1.217) | -- / -- / -- |
| HTTP/1.1 absolute form | 343,989 (342,721-363,537) | 337,629 (334,340-347,044) | 343,549 (337,389-353,746) | 0.982 | 0.982 (0.955-0.985) | 0.999 | 0.996 (0.973-1.003) | 12.81 / 13.00 / 12.88 |
| HTTP/1.1 origin (in-process control) | 345,208 (343,236-353,290) | 344,708 (341,920-363,491) | 349,887 (346,419-352,383) | 0.999 | 1.002 (0.989-1.029) | 1.014 | 1.009 (0.997-1.019) | 12.85 / 12.83 / 12.77 |

req/s medians (min-max) of the rows present; the ratio of the medians and the median (min-max) of the same-round ratios, labelled. CPU us/req is the server's CPU per request for h1-keepalive / h1-pipelined / h2c (the /proc/<server pid>/stat CPU over the timed load divided by h2load's total requests) and the in-process benchmark's CPU per request (both ends, /proc/self/task in the window) for h1-absolute / h1-origin-control; HTTP/3 prints no CPU. A row that failed after 3 attempts is in raw/failed.txt and is absent here.

| Scenario | rows base / feat / cur | other ms/s (min-max) | strata ms/s (min-max) | quiet present | fit-llm active | qwen4 active | CONTENDED rows base / feat / cur | CONTENDED_lost rows base / feat / cur |
|---|---|---:|---:|---:|---:|---:|---|---|
| HTTP/1.1 keep-alive (origin) | 7/7/6 | 0.0-34.4 | 0.0-0.0 | 20/20 | 0/20 | 20/20 | 0/0/0 | 0/0/0 |
| HTTP/1.1 pipelined 16 (origin) | 7/7/7 | 0.0-631.2 | 0.0-0.0 | 21/21 | 0/21 | 21/21 | 0/0/1 | 0/0/0 |
| h2c (HTTP/2 cleartext) | 7/7/7 | 0.0-24.8 | 0.0-0.0 | 21/21 | 0/21 | 21/21 | 0/0/0 | 0/0/0 |
| HTTP/3 | 7/7/7 | 0.0-24.9 | 0.0-0.0 | 21/21 | 0/21 | 21/21 | 0/0/0 | 0/0/0 |
| HTTP/1.1 absolute form | 7/7/7 | 0.0-16.0 | 0.0-0.0 | 21/21 | 0/21 | 21/21 | 0/0/0 | 0/0/0 |
| HTTP/1.1 origin (in-process control) | 7/7/7 | 0.0-16.0 | 0.0-0.0 | 21/21 | 0/21 | 21/21 | 0/0/0 | 0/0/0 |

CONTENDED is the fixed rule (fit-llm active, or qwen4 active and strata over 2% of a core, or another process over 50 ms/s); other-ms/s is every process alive across the row except the benchmark/load processes and the harness shell (it includes the strata processes as in T40); strata-ms/s is the strata processes alone. CONTENDED_lost marks a row whose quiet window was not held: quiet.state missing before or after, or fit-llm active before or after. Rows stay, labels kept; no row is dropped.

| HTTP/3 | datagrams out/req base / feat / cur | datagrams in/req base / feat / cur |
|---|---:|---:|
| quic-bench h3 | 0.10 / 0.09 / 0.06 | 0.10 / 0.09 / 0.07 |
