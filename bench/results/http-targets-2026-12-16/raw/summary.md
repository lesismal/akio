| Scenario | base req/s | feat req/s | cur req/s | feat/base ratio of medians | feat/base same-round median (min-max) | cur/base ratio of medians | cur/base same-round median (min-max) | CPU us/req base / feat / cur |
|---|---:|---:|---:|---:|---|---:|---|---:|---|
| HTTP/1.1 keep-alive (origin) | 543,295 (539,236-559,522) | 542,038 (539,788-547,220) | 501,928 (495,730-508,298) | 0.998 | 0.997 (0.965-1.014) | 0.924 | 0.923 (0.894-0.942) | 7.37 / 7.37 / 7.47 |
| HTTP/1.1 pipelined 16 (origin) | 4,039,392 (4,021,944-4,084,792) | 4,042,216 (3,996,336-4,104,032) | 4,991,240 (4,880,176-5,012,736) | 1.001 | 1.002 (0.989-1.008) | 1.236 | 1.234 (1.208-1.246) | 0.99 / 0.99 / 0.79 |
| h2c (HTTP/2 cleartext) | 3,108,856 (3,082,752-3,127,056) | 3,093,176 (3,083,824-3,104,480) | 2,875,288 (2,797,136-2,885,280) | 0.995 | 0.996 (0.988-1.003) | 0.925 | 0.923 (0.905-0.936) | 1.29 / 1.29 / 1.38 |
| HTTP/3 | 704,399 (668,173-718,346) | 720,405 (683,499-729,744) | 832,368 (807,289-844,572) | 1.023 | 1.012 (0.968-1.092) | 1.182 | 1.191 (1.158-1.208) | -- / -- / -- |
| HTTP/1.1 absolute form | 344,522 (342,890-345,879) | 335,635 (334,478-337,431) | 342,471 (339,819-343,696) | 0.974 | 0.974 (0.971-0.984) | 0.994 | 0.993 (0.984-1.001) | 12.82 / 13.01 / 12.93 |
| HTTP/1.1 origin (in-process control) | 345,289 (343,349-359,462) | 347,007 (344,055-356,842) | 349,751 (344,689-358,445) | 1.005 | 0.998 (0.987-1.027) | 1.013 | 1.005 (0.992-1.018) | 12.77 / 12.84 / 12.72 |

req/s medians (min-max) of the rows present; the ratio of the medians and the median (min-max) of the same-round ratios, labelled. CPU us/req is the server's CPU per request for h1-keepalive / h1-pipelined / h2c (the /proc/<server pid>/stat CPU over the timed load divided by h2load's total requests) and the in-process benchmark's CPU per request (both ends, /proc/self/task in the window) for h1-absolute / h1-origin-control; HTTP/3 prints no CPU. A row that failed after 3 attempts is in raw/failed.txt and is absent here.

| Scenario | rows base / feat / cur | other ms/s (min-max) | strata ms/s (min-max) | quiet present | fit-llm active | qwen4 active | CONTENDED rows base / feat / cur | CONTENDED_lost rows base / feat / cur |
|---|---|---:|---:|---:|---:|---:|---|---|
| HTTP/1.1 keep-alive (origin) | 7/7/7 | 0.0-594.9 | -15796.5-4.9 | 21/21 | 0/21 | 21/21 | 1/0/0 | 0/0/0 |
| HTTP/1.1 pipelined 16 (origin) | 7/7/7 | 0.0-374.0 | 0.0-0.0 | 21/21 | 0/21 | 21/21 | 0/1/1 | 0/0/0 |
| h2c (HTTP/2 cleartext) | 7/7/7 | 0.0-19.8 | 0.0-5.0 | 21/21 | 0/21 | 21/21 | 0/0/0 | 0/0/0 |
| HTTP/3 | 7/7/7 | 0.0-536.8 | 0.0-0.0 | 21/21 | 0/21 | 21/21 | 0/0/1 | 0/0/0 |
| HTTP/1.1 absolute form | 7/7/7 | 0.0-419.2 | 0.0-0.0 | 21/21 | 0/21 | 21/21 | 1/0/0 | 0/0/0 |
| HTTP/1.1 origin (in-process control) | 7/7/7 | 0.0-71.9 | -12814.4-4.0 | 21/21 | 0/21 | 21/21 | 0/0/1 | 0/0/0 |

CONTENDED is the fixed rule (fit-llm active, or qwen4 active and strata over 2% of a core, or another process over 50 ms/s); other-ms/s is every process alive across the row except the benchmark/load processes and the harness shell (it includes the strata processes as in T40); strata-ms/s is the strata processes alone. CONTENDED_lost marks a row whose quiet window was not held: quiet.state missing before or after, or fit-llm active before or after. Rows stay, labels kept; no row is dropped.

| HTTP/3 | datagrams out/req base / feat / cur | datagrams in/req base / feat / cur |
|---|---:|---:|
| quic-bench h3 | 0.09 / 0.09 / 0.06 | 0.09 / 0.09 / 0.07 |
