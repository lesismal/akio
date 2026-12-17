| Scenario | n (base/feat/cur) | base | feat | cur | feat/base ratio of medians | feat/base same-round median (min-max) | cur/base ratio of medians | cur/base same-round median (min-max) | CPU us/unit base / feat / cur |
|---|---:|---:|---:|---:|---:|---|---:|---|---:|---|
| fit headers through a 1-instance pool (calls/s) | 7/7/7 | 90,737 (87,960-91,162) | 91,393 (89,855-92,665) | 93,378 (92,277-94,752) | 1.007 | 1.013 (1.002-1.022) | 1.029 | 1.035 (1.024-1.050) | 14.29 / 14.24 / 13.84 |
| fit headers, 8 in flight, 1 instance (calls/s) | 7/7/7 | 160,116 (157,440-163,336) | 163,549 (158,275-164,956) | 168,284 (162,582-169,357) | 1.021 | 1.010 (0.990-1.048) | 1.051 | 1.040 (0.998-1.069) | 8.70 / 8.64 / 8.43 |
| accept path, one held instance (accepts/s) | 7/6/7 | 20,163,830 (19,432,402-20,532,374) | 11,635,266 (11,367,379-11,843,061) | 11,600,390 (11,407,910-11,912,358) | 0.577 | 0.576 (0.568-0.609) | 0.575 | 0.576 (0.556-0.613) | 0.04 / 0.06 / 0.08 |

| Scenario (new API; feat/cur only) | n (feat/cur) | feat | cur | cur/feat ratio of medians | cur/feat same-round median (min-max) | CPU us/unit feat / cur |
|---|---:|---:|---:|---:|---|---:|---|
| accept + held JobHandles (accepts/s) | 7/7 | 10,796,587 (10,565,087-11,066,366) | 10,762,055 (10,039,215-10,852,032) | 0.997 | 0.993 (0.930-1.023) | 0.08 / 0.08 |
| running job interrupted beside a witness (stops/s) | 6/6 | 40,673 (39,223-42,555) | 46,742 (46,475-46,956) | 1.149 | 1.141 (1.103-1.191) | 31.66 / 27.86 |
| queued jobs withdrawn from the back (withdrawals/s) | 7/7 | 871,305 (830,116-901,597) | 874,192 (852,664-889,016) | 1.003 | 0.994 (0.970-1.071) | 0.00 / 0.00 |

Rates and CPU us/unit use only the clean rows: CONTENDED and CONTENDED_lost rows stay in raw with their labels and are excluded; n is the clean rows per cell. Rates are units/s: fit headers calls (pool, pool-busy), accepts (accept, queue-hold), stops (stop-run), queued withdrawals (stop-queue). CPU us/unit is this process's CPU (all its threads, /proc/self/task) per unit. The base-compatible rows (pool, pool-busy, accept) run base/feat/cur; the new-API rows (queue-hold, stop-run, stop-queue: JobHandle, JobError::Interrupted, PoolStats::withdrawn) are feat/cur only and have no base counterpart. The counting allocator is installed in every mode. pool, pool-busy and stop-run are 2 s windows; accept, queue-hold and stop-queue are count rows (N accepted jobs / M withdrawals); the accept and queue-hold jobs do not run while the witness holds the instance (the teardown after the release may run some; the report notes it). A row that failed after 3 attempts is in raw/failed.txt and absent here.

| Scenario | n (base/feat/cur or feat/cur) | bytes/job base/feat/cur | allocs/job base/feat/cur | handle size (B) |
|---|---:|---|---|---:|
| accept path, one held instance (accepts/s) | 7/6/7 | 40.0 / 80.0 / 80.0 | 1.00 / 2.00 / 2.00 | -- |
| accept + held JobHandles (accepts/s) | 7/7 | 80.0 / 80.0 | 2.00 / 2.00 | 32 |

| Scenario | n (feat/cur) | stop p50 us feat/cur | stop p99 us feat/cur | stop max us feat/cur | queue / interrupted |
|---|---:|---|---|---|---|
| running job interrupted beside a witness (stops/s) | 6/6 | 17.98 / 15.04 | 21.38 / 18.34 | 273.17 / 172.48 | -- |
| queued jobs withdrawn from the back (withdrawals/s) | 7/7 | 1.13 / 1.12 | 1.45 / 1.45 | 5.59 / 6.02 | 4096/2048 |

| Scenario | rows (base/feat/cur) | other ms/s (min-max) | strata ms/s (min-max) | quiet present | fit-llm active | qwen4 active | CONTENDED rows (base/feat/cur) | CONTENDED_lost rows (base/feat/cur) | errors |
|---|---|---:|---:|---:|---:|---:|---|---|---|
| fit headers through a 1-instance pool (calls/s) | 7/7/7 | 0.0-20.6 | -12820.1-4.1 | 21/21 | 0/21 | 21/21 | 0/0/0 | 0/0/0 | 0 |
| fit headers, 8 in flight, 1 instance (calls/s) | 7/7/7 | 0.0-17.0 | 0.0-4.4 | 21/21 | 0/21 | 21/21 | 0/0/0 | 0/0/0 | 0 |
| accept path, one held instance (accepts/s) | 7/7/7 | 0.0-161.3 | 0.0-0.0 | 21/21 | 0/21 | 21/21 | 0/1/0 | 0/0/0 | 0 |
| accept + held JobHandles (accepts/s) | -/7/7 | 0.0-0.0 | 0.0-0.0 | 14/14 | 0/14 | 14/14 | -/0/0 | -/0/0 | 0 |
| running job interrupted beside a witness (stops/s) | -/7/7 | 0.0-367.5 | 0.0-13915.6 | 14/14 | 0/14 | 14/14 | -/1/1 | -/0/0 | 0 |
| queued jobs withdrawn from the back (withdrawals/s) | -/7/7 | 0.0-0.0 | 0.0-0.0 | 14/14 | 0/14 | 14/14 | -/0/0 | -/0/0 | 0 |

CONTENDED is the fixed rule (fit-llm active, or qwen4 active and strata over 2% of a core, or another process over 50 ms/s); other-ms/s is every process alive across the row except the bench process (the pool's threads are in it) and the harness shell (it includes the same strata processes as in T40); strata-ms/s is the strata processes alone (a negative value means the strata process set changed during the row). CONTENDED_lost marks a row whose quiet window was not held. Rows stay in raw with their labels; CONTENDED and CONTENDED_lost rows are excluded from the medians and ratios, and n per cell is the clean rows.

Settings from the first row of each scenario (extras):
- fit headers through a 1-instance pool (calls/s): guest=headers instances=1 in-flight=1
- fit headers, 8 in flight, 1 instance (calls/s): guest=headers instances=1 in-flight=8
- accept path, one held instance (accepts/s): guest=spin bytes-per-job=40.0 allocs-per-job=1.00 ran-before=0 ran-after-teardown=22 witness-ok=1 queue=524288
- accept + held JobHandles (accepts/s): guest=spin bytes-per-job=80.0 allocs-per-job=2.00 handle-size=32 ran-before=0 ran-after-teardown=25509 witness-ok=1 queue=524288
- running job interrupted beside a witness (stops/s): guest=spin stop-p50-us=14.96 stop-p99-us=18.36 stop-max-us=195.66 traps=93328 remade=93328 withdrawn=0 witness-ok=1
- queued jobs withdrawn from the back (withdrawals/s): guest=spin queue=4096 interrupted=2048 withdrawn=2048 ran=2048 done-interrupted=2048 done-ok=2048 stop-p50-us=1.11 stop-p99-us=1.51 stop-max-us=3.87 witness-ok=1
