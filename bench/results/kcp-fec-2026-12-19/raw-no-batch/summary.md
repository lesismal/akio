## Bulk (median of rounds; 512 MB unless stated in raw/run.log)

| Cell | Variant | Mbit/s | CPU ms/MB | timeout | fast | retrans | recovered | RcvbufErrors |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| aes FEC 0/0 | main | 3007.00 | 4.04 | 52 | 144402 | 144467 | 0 | 10037 |
| aes FEC 0/0 | M15-T56 | 3135.00 | 3.89 | 104 | 147844 | 147948 | 0 | 10096 |
| aes FEC 0/0 | kcp-go v5 | 2156.00 | 8.18 | – | – | 0 | – | 0 |
| aes FEC 10/3 | main | 1138.00 | 9.16 | 189 | 218078 | 218254 | 0 | 16358 |
| aes FEC 10/3 | M15-T56 | 1477.00 | 7.27 | 225 | 217479 | 217681 | 0 | 15937 |
| aes FEC 10/3 | kcp-go v5 | 1619.00 | 10.74 | – | – | 0 | – | 0 |
| none FEC 0/0 | main | 7901.00 | 1.68 | 62 | 27298 | 27360 | 0 | 1744 |
| none FEC 0/0 | M15-T56 | 10917.00 | 1.33 | 0 | 4215 | 4215 | 0 | 258 |
| none FEC 0/0 | kcp-go v5 | 3003.00 | 6.94 | – | – | 228 | – | 228 |
| none FEC 10/3 | main | 2015.00 | 5.25 | 0 | 152143 | 152143 | 0 | 11339 |
| none FEC 10/3 | M15-T56 | 2830.00 | 3.73 | 65 | 95087 | 95136 | 0 | 7201 |
| none FEC 10/3 | kcp-go v5 | 2191.00 | 9.16 | – | – | 0 | – | 0 |
| plain FEC 0/0 | main | 18850.00 | 0.98 | 0 | 1764 | 1764 | 0 | 117 |
| plain FEC 0/0 | M15-T56 | 19148.00 | 0.96 | 0 | 1240 | 1240 | 0 | 83 |
| plain FEC 0/0 | kcp-go v5 | 3252.00 | 6.53 | – | – | 0 | – | 0 |

## Echo (median of rounds; 64 B × 64 in flight)

| Cell | Variant | msg/s | CPU µs/msg | RcvbufErrors |
|---|---|---:|---:|---:|
| aes FEC 0/0 | main | 309911.00 | 7.06 | 0 |
| aes FEC 0/0 | M15-T56 | 320584.00 | 6.72 | 0 |
| aes FEC 0/0 | kcp-go v5 | 206652.00 | 20.23 | 0 |
| aes FEC 10/3 | main | 226950.00 | 9.02 | 0 |
| aes FEC 10/3 | M15-T56 | 246646.00 | 8.21 | 0 |
| aes FEC 10/3 | kcp-go v5 | 155897.00 | 26.09 | 0 |
| none FEC 0/0 | main | 328549.00 | 6.56 | 0 |
| none FEC 0/0 | M15-T56 | 351002.00 | 6.05 | 0 |
| none FEC 0/0 | kcp-go v5 | 208652.00 | 20.49 | 0 |
| none FEC 10/3 | main | 245202.00 | 8.25 | 0 |
| none FEC 10/3 | M15-T56 | 277971.00 | 7.28 | 0 |
| none FEC 10/3 | kcp-go v5 | 159112.00 | 26.20 | 0 |
| plain FEC 0/0 | main | 420576.00 | 4.82 | 0 |
| plain FEC 0/0 | M15-T56 | 424754.00 | 4.77 | 0 |
| plain FEC 0/0 | kcp-go v5 | 207308.00 | 20.73 | 0 |

## Opt ratios (medians)

| Cell | kind | M15-T56 / main | M15-T56 / kcp-go v5 |
|---|---|---:|---:|
| aes FEC 0/0 | bulk | 1.043 | 1.454 |
| aes FEC 10/3 | bulk | 1.298 | 0.912 |
| none FEC 0/0 | bulk | 1.382 | 3.635 |
| none FEC 10/3 | bulk | 1.404 | 1.292 |
| plain FEC 0/0 | bulk | 1.016 | 5.888 |
| aes FEC 0/0 | echo | 1.034 | 1.551 |
| aes FEC 10/3 | echo | 1.087 | 1.582 |
| none FEC 0/0 | echo | 1.068 | 1.682 |
| none FEC 10/3 | echo | 1.134 | 1.747 |
| plain FEC 0/0 | echo | 1.010 | 2.049 |
