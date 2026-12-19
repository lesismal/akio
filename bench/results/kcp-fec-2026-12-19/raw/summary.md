## Bulk (median of rounds; 512 MB unless stated in raw/run.log)

| Cell | Variant | Mbit/s | CPU ms/MB | timeout | fast | retrans | recovered | RcvbufErrors |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| aes FEC 0/0 | main | 3043.00 | 4.06 | 0 | 150866 | 150866 | 0 | 10351 |
| aes FEC 0/0 | M15-T56 | 3171.00 | 3.83 | 23 | 143318 | 143341 | 0 | 9728 |
| aes FEC 0/0 | kcp-go v5 | 2158.00 | 8.19 | – | – | 0 | – | 0 |
| aes FEC 10/3 | main | 1164.00 | 9.06 | 251 | 212110 | 212130 | 0 | 16008 |
| aes FEC 10/3 | M15-T56 | 2372.00 | 5.86 | 0 | 0 | 0 | 0 | 0 |
| aes FEC 10/3 | kcp-go v5 | 1630.00 | 10.70 | – | – | 0 | – | 0 |
| none FEC 0/0 | main | 8497.00 | 1.62 | 0 | 21455 | 21455 | 0 | 1348 |
| none FEC 0/0 | M15-T56 | 10910.00 | 1.33 | 0 | 3193 | 3193 | 0 | 184 |
| none FEC 0/0 | kcp-go v5 | 3000.00 | 6.94 | – | – | 0 | – | 0 |
| none FEC 10/3 | main | 2137.00 | 5.04 | 62 | 152461 | 152485 | 0 | 11212 |
| none FEC 10/3 | M15-T56 | 4119.00 | 3.63 | 0 | 0 | 0 | 0 | 0 |
| none FEC 10/3 | kcp-go v5 | 2224.00 | 9.10 | – | – | 0 | – | 0 |
| plain FEC 0/0 | main | 19547.00 | 0.96 | 0 | 1468 | 1468 | 0 | 107 |
| plain FEC 0/0 | M15-T56 | 19486.00 | 0.96 | 0 | 1036 | 1036 | 0 | 78 |
| plain FEC 0/0 | kcp-go v5 | 3298.00 | 6.42 | – | – | 74 | – | 74 |

## Echo (median of rounds; 64 B × 64 in flight)

| Cell | Variant | msg/s | CPU µs/msg | RcvbufErrors |
|---|---|---:|---:|---:|
| aes FEC 0/0 | main | 306434.00 | 7.11 | 0 |
| aes FEC 0/0 | M15-T56 | 322680.00 | 6.61 | 0 |
| aes FEC 0/0 | kcp-go v5 | 206632.00 | 20.17 | 0 |
| aes FEC 10/3 | main | 226414.00 | 9.01 | 0 |
| aes FEC 10/3 | M15-T56 | 245380.00 | 8.22 | 0 |
| aes FEC 10/3 | kcp-go v5 | 155261.00 | 26.22 | 0 |
| none FEC 0/0 | main | 331567.00 | 6.48 | 0 |
| none FEC 0/0 | M15-T56 | 350078.00 | 6.06 | 0 |
| none FEC 0/0 | kcp-go v5 | 208055.00 | 20.57 | 0 |
| none FEC 10/3 | main | 245855.00 | 8.25 | 0 |
| none FEC 10/3 | M15-T56 | 277281.00 | 7.34 | 0 |
| none FEC 10/3 | kcp-go v5 | 159231.00 | 26.18 | 0 |
| plain FEC 0/0 | main | 423831.00 | 4.78 | 0 |
| plain FEC 0/0 | M15-T56 | 419032.00 | 4.85 | 0 |
| plain FEC 0/0 | kcp-go v5 | 208393.00 | 20.65 | 0 |

## Opt ratios (medians)

| Cell | kind | M15-T56 / main | M15-T56 / kcp-go v5 |
|---|---|---:|---:|
| aes FEC 0/0 | bulk | 1.042 | 1.469 |
| aes FEC 10/3 | bulk | 2.038 | 1.455 |
| none FEC 0/0 | bulk | 1.284 | 3.637 |
| none FEC 10/3 | bulk | 1.927 | 1.852 |
| plain FEC 0/0 | bulk | 0.997 | 5.908 |
| aes FEC 0/0 | echo | 1.053 | 1.562 |
| aes FEC 10/3 | echo | 1.084 | 1.580 |
| none FEC 0/0 | echo | 1.056 | 1.683 |
| none FEC 10/3 | echo | 1.128 | 1.741 |
| plain FEC 0/0 | echo | 0.989 | 2.011 |
