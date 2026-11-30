## composite

| framework | h1 (median of rounds; r1/r2/r3) | h2 (median of rounds; r1/r2/r3) | h3 (median of rounds; r1/r2/r3) | grpc (median of rounds; r1/r2/r3) | ws (median of rounds; r1/r2/r3) | sum |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **7161** (#4) <sub>7184/7129/7161</sub> | **3861** (#2) <sub>3842/3861/3866</sub> | **1940** (#4) <sub>1930/1947/1940</sub> | **1975** (#3) <sub>1976/1966/1975</sub> | **2628** (#5) <sub>2608/2628/2652</sub> | 17565 |
| akio-evloop | **7496** (#1) <sub>7523/7496/7404</sub> | **3879** (#1) <sub>3889/3866/3879</sub> | **1949** (#3) <sub>1949/1954/1943</sub> | **1977** (#2) <sub>1977/1968/1978</sub> | **2798** (#3) <sub>2798/2792/2805</sub> | 18099 |
| aegon | **7350** (#3) <sub>7350/7280/7385</sub> | **3031** (#3) <sub>3036/3031/3021</sub> | **1965** (#2) <sub>1961/1971/1965</sub> | **1998** (#1) <sub>1998/2000/1997</sub> | **2993** (#1) <sub>2995/2993/2987</sub> | 17338 |
| viltrum | **7495** (#2) <sub>7495/7538/7432</sub> | **2931** (#4) <sub>2950/2928/2931</sub> | — | — | **2849** (#2) <sub>2849/2846/2864</sub> | 13275 |
| ntex | **5909** (#6) <sub>5909/5896/5952</sub> | — | — | — | — | 5909 |
| dusty | **6559** (#5) <sub>6534/6577/6559</sub> | — | — | — | **2781** (#4) <sub>2781/2780/2796</sub> | 9340 |
| actix | **5610** (#7) <sub>5610/5524/5620</sub> | **371** (#6) <sub>376/371/367</sub> | — | — | — | 5981 |
| fib | **5021** (#8) <sub>5021/5051/4999</sub> | **2418** (#5) <sub>2418/2389/2433</sub> | **2000** (#1) <sub>2000/1998/2000</sub> | **1068** (#4) <sub>1080/1063/1068</sub> | — | 10507 |

## points per scored profile (median-of-rounds results through HttpArena's scorer, 0–1000)

| profile | akio-steal | akio-evloop | aegon | viltrum | ntex | dusty | actix | fib |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 8gbit | 944 | 1000 | 889 | 854 | 794 | 875 | 756 | 461 |
| async | 790 | 684 | 703 | 1000 | 628 | 775 | 540 | 596 |
| baseline | 860 | 901 | 1000 | 962 | 834 | 894 | 741 | 771 |
| baseline-h2 | 995 | 1000 | 676 | 766 | — | — | 198 | 571 |
| baseline-h2c | 996 | 1000 | 681 | 771 | — | — | — | 557 |
| baseline-h3 | 949 | 953 | 972 | — | — | — | — | 1000 |
| echo-ws | 828 | 897 | 1000 | 918 | — | 907 | — | — |
| echo-ws-limited | 952 | 1000 | 995 | 999 | — | 990 | — | — |
| echo-ws-pipeline | 835 | 899 | 1000 | 932 | — | 877 | — | — |
| json-comp | 975 | 1000 | 867 | 826 | 643 | 535 | 497 | 401 |
| json-h2c | 870 | 884 | 1000 | 901 | — | — | — | 556 |
| json-tls | 1000 | 997 | 922 | 931 | 760 | 725 | 863 | 783 |
| latency-10k | 955 | 976 | 1000 | 966 | 867 | 860 | 901 | 698 |
| latency-1m | 676 | 958 | 1000 | 954 | 468 | 908 | 445 | 412 |
| limited-conn | 948 | 997 | 981 | 1000 | 922 | 958 | 839 | 893 |
| static-h2 | 998 | 1000 | 672 | 502 | — | — | 177 | 730 |
| static-h3 | 989 | 995 | 994 | — | — | — | — | 1000 |
| unary-grpc | 974 | 976 | 1000 | — | — | — | — | 528 |
| unary-grpc-tls | 999 | 1000 | 999 | — | — | — | — | 542 |

## per test

Median of 3 rounds (each round's figure is benchmark.sh's best of 3 runs). `±` half the min–max spread of the rounds. CPU = HttpArena's average docker-stats CPU% during the best run (800% = all 8 server CPUs); Mem = its peak. Fixed-rate rows give CPU µs per request (exact, cgroup) and the achieved rate ratio.


### baseline · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.05M | 0.7% | 3.38ms | 11.6ms | 800 | 47 MiB |
| akio-evloop | 1.10M | 1.0% | 3.61ms | 7.17ms | 817 | 43 MiB |
| aegon | **1.23M** | 0.8% | 3.29ms | 3.99ms | 769 | 136 MiB |
| viltrum | 1.18M | 0.8% | 3.41ms | 6.78ms | 770 | 39 MiB |
| ntex | 1.02M | 0.8% | 4.00ms | 4.83ms | 781 | 166 MiB |
| dusty | 1.10M | 1.4% | 1.33ms | 24.4ms | 832 | 194 MiB |
| actix | 908k | 0.7% | 4.40ms | 5.20ms | 799 | 170 MiB |
| fib | 945k | 0.8% | 4.34ms | 8.36ms | 846 | 67 MiB |

### pipelined · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 7.15M | 0.8% | 8.21ms | 26.4ms | 838 | 49 MiB |
| akio-evloop | 7.35M | 1.4% | 8.83ms | 9.15ms | 830 | 45 MiB |
| aegon | 8.84M | 0.9% | 7.38ms | 8.18ms | 820 | 148 MiB |
| viltrum | **9.31M** | 1.4% | 7.04ms | 7.97ms | 818 | 41 MiB |
| ntex | 5.98M | 0.9% | 11.0ms | 12.3ms | 804 | 175 MiB |
| dusty | 1.34M | 1.3% | 49.2ms | 108.0ms | 764 | 200 MiB |
| actix | 5.18M | 0.6% | 12.5ms | 12.8ms | 823 | 230 MiB |
| fib | 5.46M | 0.5% | 12.3ms | 22.8ms | 831 | 69 MiB |

### limited-conn · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 830k | 0.2% | 3.47ms | 26.2ms | 762 | 60 MiB |
| akio-evloop | 873k | 1.4% | 4.44ms | 8.70ms | 798 | 54 MiB |
| aegon | 859k | 1.2% | 4.28ms | 6.93ms | 739 | 201 MiB |
| viltrum | **875k** | 1.1% | 4.22ms | 6.47ms | 776 | 43 MiB |
| ntex | 807k | 0.6% | 5.18ms | 10.1ms | 807 | 182 MiB |
| dusty | 839k | 0.7% | 3.82ms | 22.1ms | 746 | 221 MiB |
| actix | 734k | 0.8% | 3.63ms | 20.9ms | 772 | 184 MiB |
| fib | 782k | 0.7% | 4.79ms | 12.1ms | 735 | 87 MiB |

### async · 32000c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 697k | 0.7% | 38.4ms | 127.7ms | 809 | 305 MiB |
| akio-evloop | 603k | 1.1% | 55.0ms | 57.0ms | 770 | 264 MiB |
| aegon | 620k | 0.4% | 49.7ms | 60.6ms | 804 | 927 MiB |
| viltrum | **882k** | 1.5% | 36.0ms | 38.2ms | 794 | 225 MiB |
| ntex | 554k | 0.9% | 58.4ms | 72.0ms | 821 | 692 MiB |
| dusty | 684k | 0.4% | 11.9ms | 233.0ms | 821 | 1434 MiB |
| actix | 476k | 0.4% | 68.9ms | 71.0ms | 832 | 1434 MiB |
| fib | 526k | 0.4% | 58.7ms | 98.0ms | 812 | 521 MiB |

### latency-10k · 1024c

| framework | achieved req/s | rate ratio | CPU µs/req | p50 | p99 | mean | Mem peak |
|---|---:|---:|---:|---:|---:|---:|---:|
| akio-steal | 10.0k | 0.997 | 9.40 | 33µs | 54µs | 47µs | 14 MiB |
| akio-evloop | 10.0k | 0.997 | 9.31 | 33µs | 51µs | 41µs | 13 MiB |
| aegon | 10.0k | 0.998 | 8.93 | 33µs | 49µs | 40µs | 52 MiB |
| viltrum | 10.0k | 0.997 | 9.49 | 33µs | 49µs | 42µs | 11 MiB |
| ntex | 10.0k | 0.998 | 11.68 | 35µs | 52µs | 45µs | 68 MiB |
| dusty | 10.0k | 0.997 | 12.13 | 34µs | 54µs | 42µs | 51 MiB |
| actix | 10.0k | 0.998 | 10.90 | 34µs | 51µs | 43µs | 63 MiB |
| fib | 10.0k | 0.997 | 19.32 | 38µs | 54µs | 52µs | 37 MiB |

### latency-1m · 1024c

| framework | achieved req/s | rate ratio | CPU µs/req | p50 | p99 | mean | Mem peak |
|---|---:|---:|---:|---:|---:|---:|---:|
| akio-steal | 998k | 0.998 | 7.48 | 725µs | 13.5ms | 1.56ms | 17 MiB |
| akio-evloop | 997k | 0.997 | 7.65 | 97µs | 2.58ms | 186µs | 17 MiB |
| aegon | 997k | 0.997 | 6.97 | 90µs | 2.50ms | 192µs | 55 MiB |
| viltrum | 997k | 0.997 | 7.27 | 89µs | 3.25ms | 223µs | 14 MiB |
| ntex | 982k | 0.982 | 8.01 | 236µs | 1048.3ms | 150.0ms | 81 MiB |
| dusty | 998k | 0.998 | 7.90 | 81µs | 3.62ms | 229µs | 54 MiB |
| actix | 946k | 0.946 | 8.42 | 515.2ms | 1044.7ms | 517.6ms | 66 MiB |
| fib | 930k | 0.930 | 8.45 | 516.5ms | 2090.5ms | 680.3ms | 42 MiB |

### json-comp · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 274k | 0.5% | 11.7ms | 53.5ms | 806 | 52 MiB |
| akio-evloop | **281k** | 0.4% | 14.1ms | 38.6ms | 807 | 49 MiB |
| aegon | 245k | 0.8% | 16.7ms | 31.1ms | 849 | 238 MiB |
| viltrum | 231k | 0.2% | 17.4ms | 41.3ms | 846 | 41 MiB |
| ntex | 181k | 0.5% | 22.6ms | 37.8ms | 832 | 219 MiB |
| dusty | 148k | 0.2% | 1.07ms | 661.6ms | 782 | 68 MiB |
| actix | 138k | 0.1% | 29.0ms | 49.2ms | 787 | 225 MiB |
| fib | 111k | 0.3% | 41.8ms | 60.7ms | 824 | 338 MiB |

### json-comp · 16384c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 264k | 1.0% | 40.1ms | 425.5ms | 808 | 164 MiB |
| akio-evloop | **270k** | 0.4% | 47.8ms | 371.2ms | 871 | 132 MiB |
| aegon | 234k | 0.7% | 69.7ms | 106.4ms | 803 | 804 MiB |
| viltrum | 225k | 0.2% | 72.4ms | 111.5ms | 870 | 147 MiB |
| ntex | 174k | 1.2% | 92.5ms | 142.2ms | 792 | 475 MiB |
| dusty | 147k | 0.1% | 1.07ms | 2710.0ms | 770 | 89 MiB |
| actix | 136k | 0.2% | 117.9ms | 168.2ms | 788 | 535 MiB |
| fib | 110k | 0.2% | 145.8ms | 217.7ms | 838 | 544 MiB |

### json-tls · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **446k** | 1.0% | – | – | 707 | 96 MiB |
| akio-evloop | 445k | 1.3% | – | – | 632 | 89 MiB |
| aegon | 411k | 1.0% | – | – | 668 | 682 MiB |
| viltrum | 415k | 1.1% | – | – | 620 | 146 MiB |
| ntex | 339k | 0.6% | – | – | 760 | 244 MiB |
| dusty | 323k | 0.6% | – | – | 812 | 395 MiB |
| actix | 385k | 2.1% | – | – | 760 | 238 MiB |
| fib | 349k | 0.4% | – | – | 791 | 130 MiB |

### 8gbit · 512c

| framework | achieved req/s | rate ratio | CPU µs/req | p50 | p99 | mean | Mem peak |
|---|---:|---:|---:|---:|---:|---:|---:|
| akio-steal | 49k | 0.990 | 19.68 | 44µs | 66µs | 61µs | 29 MiB |
| akio-evloop | 49k | 0.990 | 17.56 | 42µs | 63µs | 61µs | 27 MiB |
| aegon | 49k | 0.989 | 20.60 | 45µs | 70µs | 83µs | 111 MiB |
| viltrum | 49k | 0.983 | 22.04 | 45µs | 255µs | 57µs | 23 MiB |
| ntex | 49k | 0.980 | 26.25 | 50µs | 78µs | 82µs | 86 MiB |
| dusty | 49k | 0.986 | 23.57 | 45µs | 72µs | 56µs | 56 MiB |
| actix | 49k | 0.986 | 24.31 | 48µs | 87µs | 142µs | 63 MiB |
| fib | 49k | 0.984 | 30.94 | 48µs | 2.43ms | 339µs | 39 MiB |

### static-tls · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **333k** | 0.9% | – | – | 626 | 54 MiB |
| akio-evloop | 332k | 0.8% | – | – | 498 | 49 MiB |
| aegon | 318k | 0.6% | – | – | 626 | 306 MiB |
| ntex | 131k | 0.8% | – | – | 790 | 1741 MiB |
| dusty | 207k | 1.2% | – | – | 792 | 117 MiB |
| actix | 153k | 2.0% | – | – | 796 | 951 MiB |
| fib | 324k | 0.2% | – | – | 568 | 60 MiB |

Not subscribed: viltrum.

### baseline-h2 · 256c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 6.66M | 0.3% | 1.90ms | 4.88ms | 720 | 16 MiB |
| akio-evloop | **6.69M** | 0.4% | 1.90ms | 3.54ms | 655 | 15 MiB |
| aegon | 4.78M | 0.5% | 5.05ms | 7.49ms | 807 | 302 MiB |
| viltrum | 5.11M | 2.0% | 4.48ms | 10.5ms | 779 | 20 MiB |
| actix | 1.46M | 1.3% | 17.2ms | 21.8ms | 805 | 186 MiB |
| fib | 4.17M | 0.2% | 5.72ms | 11.1ms | 776 | 125 MiB |

Not subscribed: ntex, dusty.

### baseline-h2 · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 6.42M | 0.2% | 7.72ms | 19.4ms | 691 | 39 MiB |
| akio-evloop | **6.46M** | 0.5% | 7.69ms | 15.1ms | 661 | 38 MiB |
| aegon | 4.11M | 0.7% | 24.0ms | 63.7ms | 772 | 1331 MiB |
| viltrum | 4.96M | 0.3% | 16.7ms | 36.6ms | 805 | 58 MiB |
| actix | 1.15M | 1.7% | 85.0ms | 126.9ms | 767 | 595 MiB |
| fib | 3.34M | 0.2% | 27.9ms | 133.7ms | 759 | 342 MiB |

Not subscribed: ntex, dusty.

### static-h2 · 256c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 791k | 1.0% | 9.57ms | 18.9ms | 773 | 213 MiB |
| akio-evloop | **795k** | 0.0% | 8.84ms | 18.9ms | 778 | 194 MiB |
| aegon | 534k | 1.1% | 14.3ms | 20.2ms | 779 | 198 MiB |
| viltrum | 399k | 0.4% | 20.1ms | 26.3ms | 791 | 70 MiB |
| actix | 142k | 1.6% | 4.35ms | 742.0ms | 813 | 1434 MiB |
| fib | 609k | 0.1% | 12.1ms | 23.9ms | 775 | 368 MiB |

Not subscribed: ntex, dusty.

### static-h2 · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **774k** | 0.5% | 30.8ms | 125.0ms | 804 | 258 MiB |
| akio-evloop | 773k | 0.4% | 36.9ms | 76.3ms | 766 | 260 MiB |
| aegon | 519k | 0.8% | 60.7ms | 81.4ms | 808 | 685 MiB |
| viltrum | 388k | 0.5% | 58.2ms | 106.2ms | 804 | 144 MiB |
| actix | 135k | 5.1% | 85.8ms | 2350.0ms | 780 | 2458 MiB |
| fib | 534k | 0.7% | 55.0ms | 133.6ms | 802 | 1019 MiB |

Not subscribed: ntex, dusty.

### baseline-h2c · 256c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **7.07M** | 0.3% | 1.80ms | 3.68ms | 748 | 10 MiB |
| akio-evloop | 7.05M | 0.3% | 1.81ms | 4.10ms | 692 | 10 MiB |
| aegon | 5.10M | 0.2% | 4.64ms | 8.04ms | 780 | 292 MiB |
| viltrum | 5.27M | 0.6% | 4.43ms | 10.4ms | 780 | 12 MiB |
| fib | 4.43M | 0.4% | 5.39ms | 9.69ms | 772 | 131 MiB |

Not subscribed: ntex, dusty, actix.

### baseline-h2c · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 6.82M | 0.4% | 7.38ms | 16.3ms | 717 | 22 MiB |
| akio-evloop | **6.89M** | 0.3% | 7.29ms | 14.5ms | 672 | 21 MiB |
| aegon | 4.45M | 0.3% | 22.4ms | 41.7ms | 808 | 1229 MiB |
| viltrum | 5.22M | 0.7% | 18.2ms | 37.5ms | 807 | 31 MiB |
| fib | 3.60M | 0.7% | 26.7ms | 51.4ms | 802 | 392 MiB |

Not subscribed: ntex, dusty, actix.

### baseline-h2c · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 6.22M | 0.3% | 31.7ms | 50.0ms | 631 | 62 MiB |
| akio-evloop | **6.24M** | 0.3% | 31.6ms | 50.2ms | 642 | 61 MiB |
| aegon | 4.19M | 0.7% | 92.5ms | 205.6ms | 761 | 4608 MiB |
| viltrum | 5.07M | 0.4% | 75.9ms | 144.1ms | 755 | 106 MiB |
| fib | 3.21M | 1.6% | 118.2ms | 296.6ms | 801 | 1536 MiB |

Not subscribed: ntex, dusty, actix.

### json-h2c · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.16M | 2.3% | 21.8ms | 95.2ms | 807 | 36 MiB |
| akio-evloop | 1.17M | 0.1% | 27.2ms | 33.6ms | 772 | 38 MiB |
| aegon | **1.37M** | 1.5% | 23.8ms | 34.9ms | 808 | 1434 MiB |
| viltrum | 1.21M | 0.4% | 27.1ms | 33.3ms | 786 | 83 MiB |
| fib | 777k | 0.8% | 42.4ms | 83.3ms | 804 | 1126 MiB |

Not subscribed: ntex, dusty, actix.

### json-h2c · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.15M | 2.4% | 76.6ms | 447.5ms | 765 | 93 MiB |
| akio-evloop | 1.17M | 0.5% | 109.4ms | 140.7ms | 769 | 90 MiB |
| aegon | **1.28M** | 1.3% | 98.6ms | 159.0ms | 813 | 5632 MiB |
| viltrum | 1.18M | 0.1% | 108.5ms | 142.8ms | 772 | 229 MiB |
| fib | 696k | 1.0% | 181.9ms | 327.4ms | 760 | 3584 MiB |

Not subscribed: ntex, dusty, actix.

### baseline-h3 · 64c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.99M | 0.2% | 1.76ms | 2.43ms | 261 | 30 MiB |
| akio-evloop | 1.99M | 0.3% | 1.75ms | 2.42ms | 263 | 27 MiB |
| aegon | 2.03M | 0.5% | 2.00ms | 3.05ms | 395 | 96 MiB |
| fib | **2.09M** | 0.1% | 1.51ms | 3.26ms | 491 | 74 MiB |

Not subscribed: viltrum, ntex, dusty, actix.

### static-h3 · 64c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 397k | 0.1% | 5.83ms | 44.7ms | 567 | 224 MiB |
| akio-evloop | 399k | 0.3% | 5.80ms | 43.8ms | 563 | 229 MiB |
| aegon | 399k | 0.6% | 9.87ms | 18.4ms | 742 | 95 MiB |
| fib | **401k** | 0.6% | 5.86ms | 37.0ms | 687 | 105 MiB |

Not subscribed: viltrum, ntex, dusty, actix.

### unary-grpc · 256c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 3.18M | 0.3% | 4.05ms | 8.34ms | 696 | 50 MiB |
| akio-evloop | 3.19M | 0.2% | 4.05ms | 6.95ms | 627 | 67 MiB |
| aegon | **3.28M** | 0.3% | 3.93ms | 8.69ms | 621 | 304 MiB |
| fib | 1.82M | 0.9% | 12.6ms | 29.5ms | 771 | 208 MiB |

Not subscribed: viltrum, ntex, dusty, actix.

### unary-grpc · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 3.06M | 0.1% | 16.4ms | 22.5ms | 701 | 167 MiB |
| akio-evloop | 3.07M | 0.2% | 16.4ms | 23.7ms | 638 | 183 MiB |
| aegon | **3.13M** | 0.5% | 16.3ms | 37.2ms | 689 | 1229 MiB |
| fib | 1.57M | 0.6% | 59.3ms | 129.0ms | 765 | 822 MiB |

Not subscribed: viltrum, ntex, dusty, actix.

### unary-grpc-tls · 256c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 3.09M | 0.0% | 4.16ms | 8.63ms | 665 | 58 MiB |
| akio-evloop | 3.10M | 0.1% | 4.15ms | 5.64ms | 615 | 73 MiB |
| aegon | **3.10M** | 0.2% | 4.11ms | 9.57ms | 628 | 309 MiB |
| fib | 1.77M | 0.4% | 12.8ms | 33.7ms | 770 | 195 MiB |

Not subscribed: viltrum, ntex, dusty, actix.

### unary-grpc-tls · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **2.92M** | 0.2% | 17.0ms | 34.7ms | 663 | 192 MiB |
| akio-evloop | 2.92M | 0.4% | 17.0ms | 25.0ms | 634 | 228 MiB |
| aegon | 2.90M | 0.5% | 17.2ms | 46.2ms | 707 | 1013 MiB |
| fib | 1.49M | 0.7% | 61.1ms | 206.6ms | 802 | 672 MiB |

Not subscribed: viltrum, ntex, dusty, actix.

### echo-ws · 512c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.13M | 1.1% | 459µs | 895µs | 729 | 12 MiB |
| akio-evloop | 1.31M | 1.5% | 365µs | 761µs | 777 | 11 MiB |
| aegon | **1.50M** | 1.7% | 345µs | 456µs | 798 | 48 MiB |
| viltrum | 1.33M | 1.1% | 366µs | 788µs | 775 | 8 MiB |
| dusty | 1.35M | 1.7% | 373µs | 501µs | 813 | 28 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.21M | 1.0% | 2.90ms | 10.4ms | 818 | 49 MiB |
| akio-evloop | 1.28M | 1.2% | 3.05ms | 6.18ms | 768 | 44 MiB |
| aegon | **1.46M** | 1.9% | 2.82ms | 3.07ms | 798 | 199 MiB |
| viltrum | 1.31M | 0.8% | 3.02ms | 6.03ms | 809 | 39 MiB |
| dusty | 1.26M | 0.8% | 1.17ms | 23.7ms | 775 | 193 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws · 16384c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.02M | 1.1% | 11.2ms | 52.1ms | 757 | 167 MiB |
| akio-evloop | 1.06M | 1.2% | 15.6ms | 16.9ms | 756 | 164 MiB |
| aegon | **1.11M** | 0.9% | 14.6ms | 16.8ms | 817 | 703 MiB |
| viltrum | 1.09M | 1.3% | 14.8ms | 16.6ms | 820 | 142 MiB |
| dusty | 1.08M | 0.9% | 1.34ms | 129.0ms | 789 | 759 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws-pipeline · 512c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 16.26M | 3.4% | 528µs | 953µs | 746 | 12 MiB |
| akio-evloop | 18.89M | 1.2% | 401µs | 839µs | 775 | 12 MiB |
| aegon | **21.45M** | 2.1% | 389µs | 469µs | 764 | 47 MiB |
| viltrum | 19.41M | 1.1% | 402µs | 873µs | 781 | 9 MiB |
| dusty | 18.82M | 2.0% | 432µs | 681µs | 785 | 28 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws-pipeline · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 17.49M | 1.1% | 3.20ms | 12.1ms | 829 | 49 MiB |
| akio-evloop | 18.29M | 1.3% | 3.47ms | 6.94ms | 815 | 45 MiB |
| aegon | **20.51M** | 1.5% | 3.19ms | 3.67ms | 806 | 198 MiB |
| viltrum | 18.81M | 1.0% | 3.40ms | 6.68ms | 814 | 40 MiB |
| dusty | 17.17M | 1.4% | 1.36ms | 24.5ms | 786 | 193 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws-pipeline · 16384c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 14.75M | 1.2% | 12.9ms | 57.2ms | 761 | 167 MiB |
| akio-evloop | 15.05M | 1.1% | 17.3ms | 19.2ms | 757 | 163 MiB |
| aegon | **16.11M** | 1.0% | 16.2ms | 18.2ms | 820 | 702 MiB |
| viltrum | 15.90M | 1.6% | 16.4ms | 18.3ms | 824 | 142 MiB |
| dusty | 14.96M | 1.2% | 1.54ms | 129.3ms | 797 | 760 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws-limited · 512c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 794k | 3.0% | 419µs | 967µs | 714 | 20 MiB |
| akio-evloop | 855k | 1.1% | 346µs | 625µs | 795 | 19 MiB |
| aegon | 852k | 1.4% | 346µs | 774µs | 698 | 83 MiB |
| viltrum | 851k | 1.0% | 340µs | 883µs | 732 | 13 MiB |
| dusty | **856k** | 0.9% | 316µs | 624µs | 761 | 37 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws-limited · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 812k | 1.7% | 3.63ms | 10.0ms | 765 | 66 MiB |
| akio-evloop | 833k | 0.8% | 3.91ms | 5.72ms | 790 | 55 MiB |
| aegon | 828k | 1.2% | 3.80ms | 7.33ms | 696 | 281 MiB |
| viltrum | **835k** | 0.9% | 3.90ms | 6.18ms | 759 | 42 MiB |
| dusty | 815k | 1.0% | 4.00ms | 5.59ms | 795 | 224 MiB |

Not subscribed: ntex, actix, fib.

## akio work stealing vs event loops

| test | steal req/s | evloop req/s | steal / evloop | per-round ratio (range) | steal CPU% / µs/req | evloop CPU% / µs/req | steal Mem | evloop Mem | steal p99 | evloop p99 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline 4096c | 1.05M | 1.10M | 0.954 | 0.959 (0.954–0.964) | 800% | 817% | 47 | 43 | 11.6ms | 7.17ms |
| pipelined 4096c | 7.15M | 7.35M | 0.972 | 0.977 (0.961–0.977) | 838% | 830% | 49 | 45 | 26.4ms | 9.15ms |
| limited-conn 4096c | 830k | 873k | 0.951 | 0.951 (0.947–0.971) | 762% | 798% | 60 | 54 | 26.2ms | 8.70ms |
| async 32000c | 697k | 603k | 1.155 | 1.169 (1.155–1.177) | 809% | 770% | 305 | 264 | 127.7ms | 57.0ms |
| latency-10k 1024c | 10.0k | 10.0k | cpu/req 1.010 | 1.001 (1.001–1.010) | 9.40 µs | 9.31 µs | 14 | 13 | 54µs | 51µs |
| latency-1m 1024c | 998k | 997k | cpu/req 0.978 | 0.978 (0.976–0.980) | 7.48 µs | 7.65 µs | 17 | 17 | 13.5ms | 2.58ms |
| json-comp 4096c | 274k | 281k | 0.973 | 0.978 (0.965–0.978) | 806% | 807% | 52 | 49 | 53.5ms | 38.6ms |
| json-comp 16384c | 264k | 270k | 0.978 | 0.984 (0.968–0.986) | 808% | 871% | 164 | 132 | 425.5ms | 371.2ms |
| json-tls 4096c | 446k | 445k | 1.003 | 1.003 (1.000–1.006) | 707% | 632% | 96 | 89 | – | – |
| 8gbit 512c | 49k | 49k | cpu/req 1.121 | 1.134 (1.112–1.141) | 19.68 µs | 17.56 µs | 29 | 27 | 66µs | 63µs |
| static-tls 1024c | 333k | 332k | 1.004 | 1.006 (1.003–1.009) | 626% | 498% | 54 | 49 | – | – |
| baseline-h2 256c | 6.66M | 6.69M | 0.995 | 1.000 (0.992–1.000) | 720% | 655% | 16 | 15 | 4.88ms | 3.54ms |
| baseline-h2 1024c | 6.42M | 6.46M | 0.994 | 0.997 (0.994–1.003) | 691% | 661% | 39 | 38 | 19.4ms | 15.1ms |
| static-h2 256c | 791k | 795k | 0.995 | 0.995 (0.977–0.996) | 773% | 778% | 213 | 194 | 18.9ms | 18.9ms |
| static-h2 1024c | 774k | 773k | 1.001 | 1.003 (0.998–1.007) | 804% | 766% | 258 | 260 | 125.0ms | 76.3ms |
| baseline-h2c 256c | 7.07M | 7.05M | 1.002 | 1.002 (1.002–1.002) | 748% | 692% | 10 | 10 | 3.68ms | 4.10ms |
| baseline-h2c 1024c | 6.82M | 6.89M | 0.989 | 0.994 (0.985–0.994) | 717% | 672% | 22 | 21 | 16.3ms | 14.5ms |
| baseline-h2c 4096c | 6.22M | 6.24M | 0.997 | 1.000 (0.994–1.002) | 631% | 642% | 62 | 61 | 50.0ms | 50.2ms |
| json-h2c 1024c | 1.16M | 1.17M | 0.984 | 0.984 (0.965–1.010) | 807% | 772% | 36 | 38 | 95.2ms | 33.6ms |
| json-h2c 4096c | 1.15M | 1.17M | 0.984 | 0.991 (0.960–1.003) | 765% | 769% | 93 | 90 | 447.5ms | 140.7ms |
| baseline-h3 64c | 1.99M | 1.99M | 0.996 | 0.996 (0.992–1.002) | 261% | 263% | 30 | 27 | 2.43ms | 2.42ms |
| static-h3 64c | 397k | 399k | 0.994 | 0.995 (0.989–0.997) | 567% | 563% | 224 | 229 | 44.7ms | 43.8ms |
| unary-grpc 256c | 3.18M | 3.19M | 0.996 | 0.996 (0.996–0.998) | 696% | 627% | 50 | 67 | 8.34ms | 6.95ms |
| unary-grpc 1024c | 3.06M | 3.07M | 1.000 | 1.000 (0.999–1.001) | 701% | 638% | 167 | 183 | 22.5ms | 23.7ms |
| unary-grpc-tls 256c | 3.09M | 3.10M | 0.998 | 0.998 (0.998–1.000) | 665% | 615% | 58 | 73 | 8.63ms | 5.64ms |
| unary-grpc-tls 1024c | 2.92M | 2.92M | 1.001 | 1.001 (0.997–1.002) | 663% | 634% | 192 | 228 | 34.7ms | 25.0ms |
| echo-ws 512c | 1.13M | 1.31M | 0.866 | 0.881 (0.860–0.883) | 729% | 777% | 12 | 11 | 895µs | 761µs |
| echo-ws 4096c | 1.21M | 1.28M | 0.948 | 0.952 (0.948–0.955) | 818% | 768% | 49 | 44 | 10.4ms | 6.18ms |
| echo-ws 16384c | 1.02M | 1.06M | 0.960 | 0.976 (0.951–0.978) | 757% | 756% | 167 | 164 | 52.1ms | 16.9ms |
| echo-ws-pipeline 512c | 16.26M | 18.89M | 0.861 | 0.865 (0.861–0.901) | 746% | 775% | 12 | 12 | 953µs | 839µs |
| echo-ws-pipeline 4096c | 17.49M | 18.29M | 0.957 | 0.958 (0.957–0.964) | 829% | 815% | 49 | 45 | 12.1ms | 6.94ms |
| echo-ws-pipeline 16384c | 14.75M | 15.05M | 0.980 | 0.983 (0.963–1.004) | 761% | 757% | 167 | 163 | 57.2ms | 19.2ms |
| echo-ws-limited 512c | 794k | 855k | 0.930 | 0.942 (0.894–0.943) | 714% | 795% | 20 | 19 | 967µs | 625µs |
| echo-ws-limited 4096c | 812k | 833k | 0.974 | 0.986 (0.960–0.989) | 765% | 790% | 66 | 55 | 10.0ms | 5.72ms |
