| Scenario | n (base/feat/cur) | base | feat | cur | feat/base ratio of medians | feat/base same-round median (min-max) | cur/base ratio of medians | cur/base same-round median (min-max) | CPU us/req base / feat / cur |
|---|---:|---:|---:|---:|---:|---|---:|---|---|
| Client GET /plaintext, no Expect (req/s) | 7/6/7 | 297,792 (291,716-301,373) | 294,925 (292,287-297,086) | 295,129 (290,551-314,239) | 0.990 | 0.998 (0.970-1.010) | 0.991 | 0.996 (0.988-1.043) | 12.76 / 12.75 / 12.67 |
| Client POST /echo 1 KiB, no Expect (req/s) | 7/7/7 | 275,922 (273,003-278,863) | 273,988 (268,950-288,324) | 273,593 (271,413-279,960) | 0.993 | 0.994 (0.970-1.048) | 0.992 | 1.002 (0.976-1.018) | 13.37 / 13.45 / 13.29 |
| Client POST /stream 1 KiB, no Expect (req/s) | 7/7/7 | 275,558 (272,074-285,856) | 270,763 (267,911-277,074) | 272,412 (267,344-288,010) | 0.983 | 0.982 (0.937-1.006) | 0.989 | 0.984 (0.952-1.053) | 13.44 / 13.61 / 13.43 |
| Raw client POST /echo 1 KiB + Expect: 100-continue (req/s) | 7/7/7 | 170,339 (169,943-172,651) | 170,406 (168,183-171,424) | 173,770 (172,426-175,130) | 1.000 | 0.996 (0.986-1.008) | 1.020 | 1.019 (1.011-1.023) | 25.69 / 25.69 / 25.24 |

| Scenario (new API; feat/cur only) | n (feat/cur) | feat | cur | cur/feat ratio of medians | cur/feat same-round median (min-max) | CPU us/req feat / cur |
|---|---:|---:|---:|---:|---|---|
| Client + buffered server Expect: 100-continue 1 KiB (req/s) | 7/6 | 155,899 (153,098-156,878) | 154,998 (153,071-158,514) | 0.994 | 1.001 (0.981-1.010) | 25.12 / 25.13 |
| Client + Streaming handler Expect: 100-continue 1 KiB (req/s) | 7/7 | 155,062 (151,836-157,504) | 154,934 (153,263-159,836) | 0.999 | 0.996 (0.984-1.040) | 25.24 / 25.16 |
| Client + detached Streaming Expect: 100-continue 1 KiB (req/s) | 7/7 | 155,067 (153,374-155,696) | 154,696 (153,772-155,596) | 0.998 | 1.000 (0.991-1.005) | 25.27 / 25.27 |
| Client + Streaming early 417 reject, 64 KiB skipped (req/s) | 7/6 | 42,908 (42,290-43,132) | 42,517 (41,324-42,835) | 0.991 | 0.989 (0.963-1.008) | 60.00 / 65.00 |

| Scenario | rows (base/feat/cur) | other ms/s (min-max) | strata ms/s (min-max) | quiet present | fit-llm active | qwen4 active | CONTENDED rows (base/feat/cur) | CONTENDED_lost rows (base/feat/cur) | errors |
|---|---|---:|---:|---:|---:|---:|---|---|---:|
| Client GET /plaintext, no Expect (req/s) | 7/7/7 | 0.0-13.0 | 0.0-16902.4 | 21/21 | 0/21 | 21/21 | 0/1/0 | 0/0/0 | 0 |
| Client POST /echo 1 KiB, no Expect (req/s) | 7/7/7 | 0.0-21.7 | 0.0-4.3 | 21/21 | 0/21 | 21/21 | 0/0/0 | 0/0/0 | 0 |
| Client POST /stream 1 KiB, no Expect (req/s) | 7/7/7 | 0.0-17.4 | 0.0-4.3 | 21/21 | 0/21 | 21/21 | 0/0/0 | 0/0/0 | 0 |
| Raw client POST /echo 1 KiB + Expect: 100-continue (req/s) | 7/7/7 | 0.0-30.4 | 0.0-4.3 | 21/21 | 0/21 | 21/21 | 0/0/0 | 0/0/0 | 0 |
| Client + buffered server Expect: 100-continue 1 KiB (req/s) | -/7/7 | 0.0-17.4 | -16892.4-16892.4 | 14/14 | 0/14 | 14/14 | -/0/1 | -/0/0 | 0 |
| Client + Streaming handler Expect: 100-continue 1 KiB (req/s) | -/7/7 | 0.0-13.0 | 0.0-0.0 | 14/14 | 0/14 | 14/14 | -/0/0 | -/0/0 | 0 |
| Client + detached Streaming Expect: 100-continue 1 KiB (req/s) | -/7/7 | 0.0-26.0 | 0.0-4.3 | 14/14 | 0/14 | 14/14 | -/0/0 | -/0/0 | 0 |
| Client + Streaming early 417 reject, 64 KiB skipped (req/s) | -/7/7 | 0.0-188.7 | 0.0-0.0 | 14/14 | 0/14 | 14/14 | -/0/1 | -/0/0 | 0 |
