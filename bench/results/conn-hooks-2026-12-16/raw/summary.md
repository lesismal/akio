| Load | base conns/s | feat conns/s | cur conns/s | feat/base | same-round | cur/base | same-round | CPU us/conn base / feat / cur | connect errors base / feat / cur |
|---|---:|---:|---:|---:|---|---:|---|---:|---|
| TCP churn | 76,519 (75,884-79,558) | 76,885 (76,041-79,425) | 78,229 (76,365-82,714) | 1.000 | 0.998 (0.997-1.013) | 1.000 | 1.029 (0.998-1.052) | 73.66 / 73.00 / 79.27 | 0 / 0 / 0 |
| HTTP/1.1 short | 85,819 (85,392-92,219) | 85,718 (62,639-91,402) | 89,780 (88,265-96,510) | 1.000 | 0.995 (0.734-1.001) | 1.000 | 1.046 (1.030-1.051) | 75.50 / 76.58 / 74.85 | 0 / 0 / 0 |

| Load | tree | plain conns/s | hooks conns/s | hooks/plain | same-round | deadline conns/s | deadline/plain | same-round | CPU us/conn plain / hooks / deadline |
|---|---|---:|---:|---:|---|---:|---:|---|---:|
| TCP churn | feat | 76,885 (76,041-79,425) | 77,951 (75,662-79,564) | 1.000 | 1.003 (0.982-1.034) | 73,744 (69,823-76,774) | 1.000 | 0.963 (0.879-0.999) | 73.00 / 73.12 / 76.34 |
| TCP churn | cur | 78,229 (76,365-82,714) | 82,090 (79,447-82,852) | 1.000 | 1.023 (0.994-1.061) | 76,774 (74,905-79,325) | 1.000 | 0.968 (0.919-1.005) | 79.27 / 70.96 / 73.66 |
| HTTP/1.1 short | feat | 85,718 (62,639-91,402) | 85,751 (68,430-90,954) | 1.000 | 1.000 (0.956-1.092) | 82,827 (82,263-87,901) | 1.000 | 0.962 (0.927-1.403) | 76.58 / 75.91 / 75.88 |
| HTTP/1.1 short | cur | 89,780 (88,265-96,510) | 89,364 (37,519-95,519) | 1.000 | 0.990 (0.425-1.005) | 84,680 (83,917-90,947) | 1.000 | 0.940 (0.898-1.030) | 74.85 / 74.91 / 75.32 |

on_accept / on_close: plain has no hooks (counts 0: yes); every hooks/deadline row has closed = accepted > 0 (on_close once per connection): yes; accepted in the hooks rows: 11,309,099; connect errors: 0; conntrack table-full kernel lines during the timed runs: 0.

| Tree | Mode | connections | VmRSS before MiB | VmRSS after MiB | per connection B | over plain B |
|---|---|---:|---:|---:|---:|---:|
| base | plain | 100,000 | 3.9 | 72.9 | 723 (723-723) | -- |
| feat | plain | 100,000 | 3.8 | 74.3 | 739 (739-739) | -- |
| feat | hooks | 100,000 | 3.9 | 80.6 | 803 (803-803) | +64 |
| feat | deadline | 100,000 | 3.9 | 87.3 | 874 (873-874) | +135 |
| cur | plain | 100,000 | 3.9 | 92.9 | 933 (933-934) | -- |
| cur | hooks | 100,000 | 3.8 | 98.9 | 997 (997-998) | +64 |
| cur | deadline | 100,000 | 3.8 | 105.8 | 1,069 (1,069-1,069) | +136 |

connect errors in the memory measurements: not counted (mem-client retries); conntrack table-full kernel lines during the memory measurements: 0.
