
### socks tcp-bulk (MiB/s)

| case | after | before |
|---|---:|---:|
| tcp_bulk_64k_epoll | 14,331 (±1%) | 14,179 (±1%) |
| tcp_bulk_64k_uring | 6,680 (±10%) | 6,815 (±14%) |

### socks tcp-bulk proxy CPU (us/MiB)

| case | after | before |
|---|---:|---:|
| tcp_bulk_64k_epoll | 279 (±1%) | 282 (±1%) |
| tcp_bulk_64k_uring | 599 (±8%) | 574 (±3%) |

### socks tcp-echo (msgs/s)

| case | after | before |
|---|---:|---:|
| tcp_echo_64b_p1_epoll | 331,050 (±2%) | 330,350 (±2%) |
| tcp_echo_64b_p16_epoll | 1,221,475 (±0%) | 1,223,493 (±5%) |
| tcp_echo_1k_p8_epoll | 985,393 (±0%) | 987,625 (±0%) |
| tcp_echo_64b_p16_uring | 1,199,058 (±0%) | 1,200,310 (±0%) |

### socks tcp-echo proxy CPU (us/msg)

| case | after | before |
|---|---:|---:|
| tcp_echo_64b_p1_epoll | 12 (±2%) | 12 (±2%) |
| tcp_echo_64b_p16_epoll | 3 (±0%) | 3 (±6%) |
| tcp_echo_1k_p8_epoll | 4 (±0%) | 4 (±1%) |
| tcp_echo_64b_p16_uring | 3 (±0%) | 3 (±1%) |

### socks udp-echo (rt/s)

| case | after | before |
|---|---:|---:|
| udp_echo_64b_ip | 345,915 (±1%) | 341,740 (±1%) |
| udp_echo_1k_ip | 441,027 (±13%) | 428,166 (±7%) |
| udp_echo_64b_domain | 344,962 (±1%) | 338,341 (±1%) |

### socks udp-echo proxy CPU (us/rt)

| case | after | before |
|---|---:|---:|
| udp_echo_64b_ip | 12 (±1%) | 12 (±0%) |
| udp_echo_1k_ip | 9 (±1%) | 9 (±1%) |
| udp_echo_64b_domain | 11 (±1%) | 12 (±0%) |

### Ratios (after / before)

| suite | case | before median | after median | after / before | per-round range |
|---|---|---:|---:|---:|---|
| socks tcp-bulk (MiB/s) | tcp_bulk_64k_epoll | 14,178.71 | 14,330.90 | 1.011× | 0.992–1.020 |
| socks tcp-bulk proxy CPU (us/MiB) | tcp_bulk_64k_epoll | 282.10 | 278.88 | 0.989× | 0.980–1.008 |
| socks tcp-bulk (MiB/s) | tcp_bulk_64k_uring | 6,815.36 | 6,680.09 | 0.980× | 0.911–1.316 |
| socks tcp-bulk proxy CPU (us/MiB) | tcp_bulk_64k_uring | 573.91 | 598.77 | 1.043× | 0.899–1.098 |
| socks tcp-echo (msgs/s) | tcp_echo_64b_p1_epoll | 330,350.20 | 331,049.90 | 1.002× | 0.952–1.030 |
| socks tcp-echo proxy CPU (us/msg) | tcp_echo_64b_p1_epoll | 11.89 | 11.86 | 0.998× | 0.971–1.044 |
| socks tcp-echo (msgs/s) | tcp_echo_64b_p16_epoll | 1,223,493.40 | 1,221,475.00 | 0.998× | 0.996–1.113 |
| socks tcp-echo proxy CPU (us/msg) | tcp_echo_64b_p16_epoll | 3.19 | 3.19 | 1.000× | 0.892–1.003 |
| socks tcp-echo (msgs/s) | tcp_echo_1k_p8_epoll | 987,625.40 | 985,392.70 | 0.998× | 0.994–1.011 |
| socks tcp-echo proxy CPU (us/msg) | tcp_echo_1k_p8_epoll | 4.02 | 4.03 | 1.003× | 0.989–1.008 |
| socks tcp-echo (msgs/s) | tcp_echo_64b_p16_uring | 1,200,309.60 | 1,199,057.80 | 0.999× | 0.997–1.002 |
| socks tcp-echo proxy CPU (us/msg) | tcp_echo_64b_p16_uring | 3.08 | 3.09 | 1.002× | 0.998–1.003 |
| socks udp-echo (rt/s) | udp_echo_64b_ip | 341,739.50 | 345,914.60 | 1.012× | 0.999–1.024 |
| socks udp-echo proxy CPU (us/rt) | udp_echo_64b_ip | 11.63 | 11.51 | 0.989× | 0.978–0.999 |
| socks udp-echo (rt/s) | udp_echo_1k_ip | 428,166.10 | 441,027.00 | 1.030× | 0.781–1.196 |
| socks udp-echo proxy CPU (us/rt) | udp_echo_1k_ip | 9.33 | 9.05 | 0.970× | 0.955–0.980 |
| socks udp-echo (rt/s) | udp_echo_64b_domain | 338,341.30 | 344,962.30 | 1.020× | 1.005–1.040 |
| socks udp-echo proxy CPU (us/rt) | udp_echo_64b_domain | 11.75 | 11.47 | 0.976× | 0.969–0.985 |
