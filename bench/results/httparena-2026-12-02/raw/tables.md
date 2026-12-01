## composite

| framework | h1 (median of rounds; r1/r2/r3) | h2 (median of rounds; r1/r2/r3) | h3 (median of rounds; r1/r2/r3) | grpc (median of rounds; r1/r2/r3) | ws (median of rounds; r1/r2/r3) | sum |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **7144** (#4) <sub>7080/7156/7144</sub> | **3995** (#1) <sub>3995/3980/3999</sub> | **1945** (#4) <sub>1945/1945/1944</sub> | **1971** (#2) <sub>1971/1971/1969</sub> | **2630** (#5) <sub>2603/2637/2630</sub> | 17684 |
| akio-evloop | **7832** (#1) <sub>7788/7851/7832</sub> | **3961** (#2) <sub>3961/3996/3958</sub> | **1949** (#3) <sub>1946/1949/1950</sub> | **1964** (#3) <sub>1960/1964/1967</sub> | **2949** (#2) <sub>2935/2955/2949</sub> | 18655 |
| aegon | **7178** (#3) <sub>7197/7178/7144</sub> | **2733** (#3) <sub>2733/2744/2725</sub> | **1967** (#2) <sub>1966/1967/1970</sub> | **2000** (#1) <sub>2000/2000/2000</sub> | **2994** (#1) <sub>2964/2998/2994</sub> | 16872 |
| viltrum | **7283** (#2) <sub>7252/7342/7283</sub> | **2657** (#4) <sub>2665/2657/2642</sub> | — | — | **2847** (#3) <sub>2913/2847/2841</sub> | 12787 |
| ntex | **5770** (#6) <sub>5831/5753/5770</sub> | — | — | — | — | 5770 |
| dusty | **6452** (#5) <sub>6559/6418/6452</sub> | — | — | — | **2788** (#4) <sub>2829/2788/2772</sub> | 9240 |
| actix | **5498** (#7) <sub>5537/5493/5498</sub> | **379** (#6) <sub>380/357/379</sub> | — | — | — | 5877 |
| fib | **4964** (#8) <sub>5066/4964/4923</sub> | **2249** (#5) <sub>2263/2246/2249</sub> | **2000** (#1) <sub>2000/1993/2000</sub> | **1075** (#4) <sub>1075/1076/1075</sub> | — | 10288 |

## points per scored profile (median-of-rounds results through HttpArena's scorer, 0–1000)

| profile | akio-steal | akio-evloop | aegon | viltrum | ntex | dusty | actix | fib |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 8gbit | 926 | 1000 | 888 | 864 | 764 | 888 | 768 | 479 |
| async | 803 | 927 | 710 | 1000 | 641 | 786 | 553 | 601 |
| baseline | 834 | 1000 | 973 | 942 | 814 | 873 | 728 | 753 |
| baseline-h2 | 1000 | 1000 | 683 | 765 | — | — | 199 | 573 |
| baseline-h2c | 1000 | 998 | 688 | 772 | — | — | — | 561 |
| baseline-h3 | 952 | 953 | 967 | — | — | — | — | 1000 |
| echo-ws | 830 | 975 | 1000 | 920 | — | 911 | — | — |
| echo-ws-limited | 968 | 993 | 993 | 1000 | — | 991 | — | — |
| echo-ws-pipeline | 832 | 980 | 1000 | 931 | — | 883 | — | — |
| json-comp | 937 | 1000 | 692 | 657 | 511 | 426 | 395 | 320 |
| json-h2c | 999 | 1000 | 686 | 616 | — | — | — | 382 |
| json-tls | 1000 | 999 | 928 | 938 | 763 | 730 | 871 | 793 |
| latency-10k | 985 | 961 | 1000 | 970 | 886 | 871 | 907 | 720 |
| latency-1m | 697 | 967 | 1000 | 948 | 479 | 900 | 445 | 414 |
| limited-conn | 968 | 992 | 985 | 1000 | 924 | 980 | 838 | 900 |
| static-h2 | 1000 | 976 | 679 | 506 | — | — | 177 | 736 |
| static-h3 | 994 | 995 | 1000 | — | — | — | — | 994 |
| unary-grpc | 970 | 970 | 1000 | — | — | — | — | 531 |
| unary-grpc-tls | 997 | 992 | 1000 | — | — | — | — | 542 |

## per test

Median of 3 rounds (each round's figure is benchmark.sh's best of 3 runs). `±` half the min–max spread of the rounds. CPU = HttpArena's average docker-stats CPU% during the best run (800% = all 8 server CPUs); Mem = its peak. Fixed-rate rows give CPU µs per request (exact, cgroup) and the achieved rate ratio.


### baseline · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.05M | 0.6% | 3.33ms | 12.2ms | 841 | 46 MiB |
| akio-evloop | **1.26M** | 0.9% | 3.25ms | 4.03ms | 810 | 82 MiB |
| aegon | 1.23M | 0.8% | 3.33ms | 3.61ms | 811 | 137 MiB |
| viltrum | 1.19M | 1.1% | 3.35ms | 6.55ms | 817 | 39 MiB |
| ntex | 1.03M | 0.3% | 3.98ms | 4.74ms | 787 | 173 MiB |
| dusty | 1.10M | 0.6% | 1.32ms | 24.4ms | 794 | 193 MiB |
| actix | 919k | 0.4% | 4.35ms | 5.00ms | 858 | 169 MiB |
| fib | 950k | 0.2% | 4.32ms | 8.26ms | 852 | 68 MiB |

### pipelined · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 7.66M | 0.8% | 7.56ms | 25.6ms | 887 | 48 MiB |
| akio-evloop | 8.43M | 0.8% | 7.82ms | 8.24ms | 797 | 84 MiB |
| aegon | 8.83M | 0.6% | 7.45ms | 7.88ms | 873 | 147 MiB |
| viltrum | **9.29M** | 3.8% | 7.13ms | 7.65ms | 819 | 40 MiB |
| ntex | 6.01M | 0.3% | 10.9ms | 11.9ms | 805 | 165 MiB |
| dusty | 1.35M | 0.8% | 48.9ms | 107.7ms | 806 | 200 MiB |
| actix | 5.18M | 0.3% | 12.6ms | 12.9ms | 866 | 228 MiB |
| fib | 5.48M | 0.2% | 12.3ms | 22.8ms | 828 | 70 MiB |

### limited-conn · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 850k | 2.7% | 3.47ms | 24.6ms | 801 | 61 MiB |
| akio-evloop | 871k | 1.1% | 4.21ms | 7.17ms | 727 | 95 MiB |
| aegon | 866k | 0.8% | 4.27ms | 6.76ms | 744 | 204 MiB |
| viltrum | **878k** | 3.9% | 4.22ms | 6.52ms | 732 | 44 MiB |
| ntex | 812k | 0.7% | 5.20ms | 10.1ms | 763 | 186 MiB |
| dusty | 861k | 0.4% | 3.47ms | 21.0ms | 760 | 214 MiB |
| actix | 736k | 0.4% | 2.54ms | 34.6ms | 815 | 182 MiB |
| fib | 790k | 0.9% | 4.97ms | 11.3ms | 747 | 82 MiB |

### async · 32000c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 704k | 1.6% | 38.9ms | 120.0ms | 812 | 305 MiB |
| akio-evloop | 812k | 4.4% | 38.9ms | 49.0ms | 772 | 327 MiB |
| aegon | 623k | 0.4% | 49.8ms | 60.3ms | 809 | 946 MiB |
| viltrum | **877k** | 0.8% | 36.3ms | 38.2ms | 796 | 224 MiB |
| ntex | 562k | 0.3% | 57.8ms | 64.8ms | 818 | 715 MiB |
| dusty | 689k | 0.1% | 11.9ms | 198.2ms | 819 | 1434 MiB |
| actix | 485k | 0.5% | 67.7ms | 72.3ms | 833 | 1434 MiB |
| fib | 527k | 0.2% | 58.5ms | 94.6ms | 827 | 512 MiB |

### latency-10k · 1024c

| framework | achieved req/s | rate ratio | CPU µs/req | p50 | p99 | mean | Mem peak |
|---|---:|---:|---:|---:|---:|---:|---:|
| akio-steal | 10.0k | 0.997 | 9.38 | 33µs | 56µs | 42µs | 14 MiB |
| akio-evloop | 10.0k | 0.998 | 9.81 | 33µs | 50µs | 45µs | 48 MiB |
| aegon | 10.0k | 0.998 | 9.00 | 33µs | 50µs | 46µs | 52 MiB |
| viltrum | 10.0k | 0.997 | 9.52 | 33µs | 51µs | 47µs | 11 MiB |
| ntex | 10.0k | 0.998 | 11.56 | 35µs | 53µs | 46µs | 71 MiB |
| dusty | 10.0k | 0.997 | 12.06 | 34µs | 55µs | 45µs | 51 MiB |
| actix | 10.0k | 0.998 | 10.77 | 34µs | 55µs | 49µs | 61 MiB |
| fib | 10.0k | 0.998 | 19.25 | 38µs | 55µs | 49µs | 38 MiB |

### latency-1m · 1024c

| framework | achieved req/s | rate ratio | CPU µs/req | p50 | p99 | mean | Mem peak |
|---|---:|---:|---:|---:|---:|---:|---:|
| akio-steal | 997k | 0.997 | 7.37 | 698µs | 9.38ms | 1.08ms | 18 MiB |
| akio-evloop | 997k | 0.997 | 7.23 | 82µs | 2.12ms | 162µs | 54 MiB |
| aegon | 997k | 0.997 | 7.03 | 73µs | 1.89ms | 141µs | 55 MiB |
| viltrum | 997k | 0.997 | 7.28 | 82µs | 2.67ms | 172µs | 14 MiB |
| ntex | 990k | 0.990 | 7.98 | 267µs | 656.6ms | 74.1ms | 83 MiB |
| dusty | 997k | 0.997 | 7.89 | 77µs | 2.95ms | 185µs | 54 MiB |
| actix | 953k | 0.953 | 8.37 | 426.4ms | 935.7ms | 438.8ms | 73 MiB |
| fib | 929k | 0.929 | 8.40 | 622.3ms | 1670.7ms | 663.1ms | 41 MiB |

### json-comp · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 332k | 0.4% | 9.48ms | 46.1ms | 860 | 52 MiB |
| akio-evloop | **357k** | 0.3% | 11.4ms | 14.3ms | 851 | 93 MiB |
| aegon | 246k | 0.3% | 16.6ms | 27.5ms | 804 | 240 MiB |
| viltrum | 231k | 0.2% | 17.8ms | 41.2ms | 801 | 41 MiB |
| ntex | 181k | 0.2% | 22.5ms | 34.9ms | 833 | 222 MiB |
| dusty | 148k | 0.2% | 1.06ms | 660.4ms | 777 | 69 MiB |
| actix | 138k | 0.3% | 27.9ms | 44.9ms | 784 | 225 MiB |
| fib | 111k | 0.3% | 41.5ms | 62.3ms | 825 | 274 MiB |

### json-comp · 16384c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 318k | 0.5% | 31.6ms | 381.8ms | 876 | 118 MiB |
| akio-evloop | **337k** | 0.3% | 47.6ms | 63.5ms | 802 | 227 MiB |
| aegon | 235k | 0.3% | 69.4ms | 109.7ms | 807 | 810 MiB |
| viltrum | 225k | 0.2% | 72.2ms | 114.8ms | 802 | 146 MiB |
| ntex | 174k | 0.2% | 92.4ms | 138.0ms | 789 | 516 MiB |
| dusty | 148k | 0.1% | 1.07ms | 2710.0ms | 770 | 82 MiB |
| actix | 136k | 0.4% | 117.9ms | 152.8ms | 840 | 548 MiB |
| fib | 111k | 0.2% | 145.1ms | 216.6ms | 838 | 522 MiB |

### json-tls · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **446k** | 0.5% | – | – | 653 | 93 MiB |
| akio-evloop | 445k | 1.6% | – | – | 508 | 124 MiB |
| aegon | 414k | 0.9% | – | – | 671 | 700 MiB |
| viltrum | 418k | 0.3% | – | – | 622 | 145 MiB |
| ntex | 340k | 0.6% | – | – | 760 | 244 MiB |
| dusty | 325k | 0.1% | – | – | 777 | 396 MiB |
| actix | 388k | 0.5% | – | – | 763 | 238 MiB |
| fib | 354k | 1.3% | – | – | 798 | 128 MiB |

### 8gbit · 512c

| framework | achieved req/s | rate ratio | CPU µs/req | p50 | p99 | mean | Mem peak |
|---|---:|---:|---:|---:|---:|---:|---:|
| akio-steal | 49k | 0.989 | 19.90 | 44µs | 67µs | 73µs | 28 MiB |
| akio-evloop | 49k | 0.990 | 17.59 | 41µs | 63µs | 65µs | 127 MiB |
| aegon | 50k | 0.991 | 20.78 | 45µs | 70µs | 86µs | 112 MiB |
| viltrum | 49k | 0.983 | 21.83 | 44µs | 241µs | 59µs | 23 MiB |
| ntex | 49k | 0.988 | 25.46 | 50µs | 89µs | 119µs | 97 MiB |
| dusty | 49k | 0.986 | 23.10 | 45µs | 70µs | 58µs | 56 MiB |
| actix | 49k | 0.987 | 24.60 | 47µs | 81µs | 132µs | 79 MiB |
| fib | 49k | 0.985 | 30.95 | 48µs | 1.65ms | 342µs | 39 MiB |

### static-tls · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **332k** | 1.4% | – | – | 638 | 49 MiB |
| akio-evloop | 329k | 0.5% | – | – | 493 | 99 MiB |
| aegon | 319k | 0.9% | – | – | 626 | 307 MiB |
| ntex | 132k | 0.4% | – | – | 829 | 2150 MiB |
| dusty | 210k | 1.1% | – | – | 791 | 118 MiB |
| actix | 155k | 1.8% | – | – | 792 | 1229 MiB |
| fib | 325k | 0.1% | – | – | 568 | 58 MiB |

Not subscribed: viltrum.

### baseline-h2 · 256c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 6.67M | 0.8% | 1.90ms | 5.25ms | 707 | 15 MiB |
| akio-evloop | **6.67M** | 0.5% | 1.91ms | 3.43ms | 653 | 49 MiB |
| aegon | 4.79M | 0.1% | 5.05ms | 7.92ms | 807 | 310 MiB |
| viltrum | 5.11M | 0.4% | 4.47ms | 10.3ms | 780 | 19 MiB |
| actix | 1.45M | 0.5% | 17.3ms | 21.6ms | 804 | 193 MiB |
| fib | 4.18M | 0.4% | 5.68ms | 11.2ms | 774 | 128 MiB |

Not subscribed: ntex, dusty.

### baseline-h2 · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 6.42M | 0.1% | 7.71ms | 16.4ms | 670 | 37 MiB |
| akio-evloop | **6.42M** | 0.1% | 7.72ms | 18.8ms | 635 | 75 MiB |
| aegon | 4.15M | 0.6% | 24.2ms | 65.1ms | 805 | 1229 MiB |
| viltrum | 4.90M | 0.7% | 17.8ms | 36.7ms | 804 | 57 MiB |
| actix | 1.15M | 0.3% | 85.2ms | 128.6ms | 766 | 619 MiB |
| fib | 3.33M | 0.7% | 27.4ms | 136.9ms | 765 | 396 MiB |

Not subscribed: ntex, dusty.

### static-h2 · 256c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **782k** | 2.4% | 9.45ms | 20.3ms | 769 | 146 MiB |
| akio-evloop | 764k | 1.7% | 9.80ms | 13.5ms | 775 | 290 MiB |
| aegon | 536k | 1.0% | 14.8ms | 19.8ms | 806 | 195 MiB |
| viltrum | 398k | 0.7% | 19.0ms | 27.6ms | 815 | 67 MiB |
| actix | 139k | 6.2% | 7.76ms | 596.4ms | 797 | 1434 MiB |
| fib | 610k | 0.4% | 11.8ms | 26.4ms | 801 | 387 MiB |

Not subscribed: ntex, dusty.

### static-h2 · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **770k** | 0.8% | 29.6ms | 133.8ms | 804 | 266 MiB |
| akio-evloop | 751k | 2.1% | 40.7ms | 49.3ms | 803 | 252 MiB |
| aegon | 516k | 0.4% | 61.5ms | 88.9ms | 773 | 674 MiB |
| viltrum | 388k | 0.6% | 52.0ms | 111.1ms | 772 | 142 MiB |
| actix | 136k | 9.3% | 156.8ms | 2010.0ms | 778 | 2560 MiB |
| fib | 532k | 0.5% | 55.3ms | 123.1ms | 800 | 1024 MiB |

Not subscribed: ntex, dusty.

### baseline-h2c · 256c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **7.07M** | 0.3% | 1.80ms | 4.76ms | 727 | 10 MiB |
| akio-evloop | 7.03M | 0.6% | 1.81ms | 3.17ms | 697 | 46 MiB |
| aegon | 5.12M | 0.1% | 4.94ms | 8.12ms | 810 | 298 MiB |
| viltrum | 5.24M | 1.1% | 4.39ms | 10.8ms | 775 | 12 MiB |
| fib | 4.43M | 0.2% | 5.37ms | 10.2ms | 775 | 134 MiB |

Not subscribed: ntex, dusty, actix.

### baseline-h2c · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 6.85M | 0.2% | 7.36ms | 14.1ms | 686 | 21 MiB |
| akio-evloop | **6.85M** | 0.5% | 7.33ms | 13.4ms | 681 | 58 MiB |
| aegon | 4.49M | 0.8% | 22.6ms | 41.9ms | 774 | 1229 MiB |
| viltrum | 5.23M | 0.1% | 18.5ms | 37.1ms | 806 | 31 MiB |
| fib | 3.62M | 0.5% | 26.6ms | 55.2ms | 799 | 394 MiB |

Not subscribed: ntex, dusty, actix.

### baseline-h2c · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **6.23M** | 0.5% | 31.6ms | 50.0ms | 634 | 66 MiB |
| akio-evloop | 6.22M | 0.3% | 31.8ms | 51.5ms | 586 | 101 MiB |
| aegon | 4.25M | 0.8% | 91.7ms | 203.6ms | 763 | 4710 MiB |
| viltrum | 5.09M | 1.5% | 76.8ms | 124.4ms | 759 | 107 MiB |
| fib | 3.25M | 1.4% | 117.2ms | 303.0ms | 802 | 956 MiB |

Not subscribed: ntex, dusty, actix.

### json-h2c · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.96M | 0.2% | 13.4ms | 52.4ms | 774 | 33 MiB |
| akio-evloop | **1.97M** | 0.2% | 16.4ms | 18.2ms | 772 | 72 MiB |
| aegon | 1.38M | 1.2% | 23.2ms | 34.2ms | 806 | 1434 MiB |
| viltrum | 1.21M | 0.6% | 26.5ms | 33.5ms | 789 | 83 MiB |
| fib | 778k | 0.5% | 42.3ms | 81.1ms | 806 | 1126 MiB |

Not subscribed: ntex, dusty, actix.

### json-h2c · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **1.92M** | 0.3% | 49.8ms | 234.4ms | 770 | 93 MiB |
| akio-evloop | 1.92M | 0.5% | 66.6ms | 82.0ms | 778 | 122 MiB |
| aegon | 1.29M | 0.9% | 98.2ms | 155.7ms | 812 | 5632 MiB |
| viltrum | 1.18M | 0.5% | 108.6ms | 159.5ms | 771 | 237 MiB |
| fib | 707k | 0.7% | 178.4ms | 302.9ms | 805 | 3789 MiB |

Not subscribed: ntex, dusty, actix.

### baseline-h3 · 64c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.99M | 0.3% | 1.74ms | 2.41ms | 255 | 28 MiB |
| akio-evloop | 1.99M | 0.1% | 1.75ms | 2.42ms | 258 | 29 MiB |
| aegon | 2.02M | 0.1% | 2.01ms | 3.10ms | 394 | 94 MiB |
| fib | **2.09M** | 0.3% | 1.52ms | 3.33ms | 493 | 64 MiB |

Not subscribed: viltrum, ntex, dusty, actix.

### static-h3 · 64c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 399k | 0.6% | 5.84ms | 43.0ms | 561 | 224 MiB |
| akio-evloop | 399k | 0.5% | 5.81ms | 43.6ms | 565 | 229 MiB |
| aegon | **401k** | 0.4% | 9.61ms | 17.2ms | 745 | 86 MiB |
| fib | 399k | 0.6% | 5.88ms | 36.9ms | 682 | 132 MiB |

Not subscribed: viltrum, ntex, dusty, actix.

### unary-grpc · 256c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 3.16M | 0.4% | 4.05ms | 10.3ms | 680 | 70 MiB |
| akio-evloop | 3.16M | 0.1% | 4.08ms | 5.92ms | 625 | 134 MiB |
| aegon | **3.27M** | 0.1% | 3.95ms | 8.90ms | 626 | 312 MiB |
| fib | 1.82M | 0.7% | 12.5ms | 29.4ms | 767 | 206 MiB |

Not subscribed: viltrum, ntex, dusty, actix.

### unary-grpc · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 3.04M | 0.2% | 16.5ms | 35.1ms | 678 | 176 MiB |
| akio-evloop | 3.05M | 0.1% | 16.6ms | 23.5ms | 666 | 256 MiB |
| aegon | **3.13M** | 0.4% | 16.3ms | 37.5ms | 684 | 1229 MiB |
| fib | 1.58M | 1.2% | 59.2ms | 134.4ms | 800 | 734 MiB |

Not subscribed: viltrum, ntex, dusty, actix.

### unary-grpc-tls · 256c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 3.07M | 0.3% | 4.18ms | 6.61ms | 672 | 57 MiB |
| akio-evloop | 3.06M | 0.2% | 4.19ms | 6.62ms | 617 | 126 MiB |
| aegon | **3.10M** | 0.7% | 4.16ms | 8.52ms | 616 | 315 MiB |
| fib | 1.78M | 0.5% | 12.8ms | 33.2ms | 771 | 220 MiB |

Not subscribed: viltrum, ntex, dusty, actix.

### unary-grpc-tls · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **2.92M** | 0.4% | 17.1ms | 27.1ms | 695 | 202 MiB |
| akio-evloop | 2.90M | 0.2% | 17.2ms | 28.9ms | 641 | 273 MiB |
| aegon | 2.91M | 0.2% | 17.2ms | 46.4ms | 688 | 996 MiB |
| fib | 1.48M | 0.4% | 61.7ms | 164.3ms | 767 | 720 MiB |

Not subscribed: viltrum, ntex, dusty, actix.

### echo-ws · 512c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.13M | 1.2% | 451µs | 899µs | 713 | 12 MiB |
| akio-evloop | 1.46M | 1.4% | 350µs | 409µs | 762 | 47 MiB |
| aegon | **1.51M** | 3.8% | 336µs | 462µs | 766 | 48 MiB |
| viltrum | 1.34M | 0.5% | 363µs | 794µs | 769 | 10 MiB |
| dusty | 1.36M | 0.2% | 369µs | 476µs | 776 | 28 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.22M | 1.3% | 2.90ms | 10.4ms | 774 | 49 MiB |
| akio-evloop | 1.41M | 0.8% | 2.88ms | 3.22ms | 795 | 85 MiB |
| aegon | **1.46M** | 2.0% | 2.80ms | 3.22ms | 799 | 198 MiB |
| viltrum | 1.32M | 0.2% | 3.00ms | 5.97ms | 768 | 39 MiB |
| dusty | 1.26M | 0.7% | 1.16ms | 23.7ms | 817 | 193 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws · 16384c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.04M | 0.8% | 12.0ms | 51.2ms | 757 | 168 MiB |
| akio-evloop | 1.12M | 1.2% | 14.8ms | 16.0ms | 748 | 209 MiB |
| aegon | **1.12M** | 0.4% | 14.5ms | 16.6ms | 781 | 703 MiB |
| viltrum | 1.10M | 0.3% | 14.7ms | 16.3ms | 768 | 142 MiB |
| dusty | 1.09M | 0.5% | 1.33ms | 129.0ms | 788 | 758 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws-pipeline · 512c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 16.20M | 0.1% | 538µs | 926µs | 728 | 12 MiB |
| akio-evloop | 21.00M | 0.9% | 395µs | 453µs | 775 | 47 MiB |
| aegon | **21.64M** | 0.8% | 381µs | 542µs | 767 | 49 MiB |
| viltrum | 19.48M | 0.5% | 393µs | 872µs | 814 | 9 MiB |
| dusty | 19.01M | 0.3% | 423µs | 575µs | 787 | 28 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws-pipeline · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 17.44M | 0.4% | 3.23ms | 11.8ms | 788 | 50 MiB |
| akio-evloop | 20.11M | 1.2% | 3.25ms | 4.12ms | 810 | 85 MiB |
| aegon | **20.60M** | 0.8% | 3.20ms | 3.57ms | 805 | 198 MiB |
| viltrum | 18.90M | 0.4% | 3.40ms | 6.47ms | 816 | 39 MiB |
| dusty | 17.19M | 0.4% | 1.35ms | 24.3ms | 831 | 193 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws-pipeline · 16384c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 14.95M | 1.1% | 13.3ms | 65.1ms | 767 | 167 MiB |
| akio-evloop | 16.13M | 1.2% | 16.3ms | 18.3ms | 748 | 208 MiB |
| aegon | **16.18M** | 2.3% | 16.2ms | 17.8ms | 769 | 712 MiB |
| viltrum | 16.00M | 0.4% | 16.2ms | 17.8ms | 823 | 142 MiB |
| dusty | 15.36M | 0.5% | 1.50ms | 129.4ms | 850 | 759 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws-limited · 512c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 813k | 4.1% | 416µs | 912µs | 715 | 21 MiB |
| akio-evloop | 857k | 1.4% | 319µs | 663µs | 735 | 54 MiB |
| aegon | 858k | 1.0% | 329µs | 775µs | 728 | 80 MiB |
| viltrum | 862k | 0.7% | 321µs | 978µs | 765 | 12 MiB |
| dusty | **865k** | 0.6% | 323µs | 612µs | 797 | 37 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws-limited · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 833k | 0.7% | 3.95ms | 8.40ms | 794 | 65 MiB |
| akio-evloop | 831k | 1.0% | 3.75ms | 6.64ms | 750 | 99 MiB |
| aegon | 831k | 0.9% | 3.84ms | 6.30ms | 726 | 288 MiB |
| viltrum | **839k** | 1.1% | 3.88ms | 6.02ms | 724 | 43 MiB |
| dusty | 820k | 0.3% | 3.94ms | 5.51ms | 756 | 227 MiB |

Not subscribed: ntex, actix, fib.

## akio work stealing vs event loops

| test | steal req/s | evloop req/s | steal / evloop | per-round ratio (range) | steal CPU% / µs/req | evloop CPU% / µs/req | steal Mem | evloop Mem | steal p99 | evloop p99 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline 4096c | 1.05M | 1.26M | 0.834 | 0.841 (0.828–0.842) | 841% | 810% | 46 | 82 | 12.2ms | 4.03ms |
| pipelined 4096c | 7.66M | 8.43M | 0.909 | 0.910 (0.909–0.911) | 887% | 797% | 48 | 84 | 25.6ms | 8.24ms |
| limited-conn 4096c | 850k | 871k | 0.976 | 0.967 (0.936–0.977) | 801% | 727% | 61 | 95 | 24.6ms | 7.17ms |
| async 32000c | 704k | 812k | 0.867 | 0.867 (0.866–0.918) | 812% | 772% | 305 | 327 | 120.0ms | 49.0ms |
| latency-10k 1024c | 10.0k | 10.0k | cpu/req 0.956 | 0.952 (0.934–0.956) | 9.38 µs | 9.81 µs | 14 | 48 | 56µs | 50µs |
| latency-1m 1024c | 997k | 997k | cpu/req 1.019 | 1.015 (1.014–1.022) | 7.37 µs | 7.23 µs | 18 | 54 | 9.38ms | 2.12ms |
| json-comp 4096c | 332k | 357k | 0.930 | 0.928 (0.926–0.931) | 860% | 851% | 52 | 93 | 46.1ms | 14.3ms |
| json-comp 16384c | 318k | 337k | 0.944 | 0.942 (0.939–0.951) | 876% | 802% | 118 | 227 | 381.8ms | 63.5ms |
| json-tls 4096c | 446k | 445k | 1.001 | 1.001 (0.990–1.012) | 653% | 508% | 93 | 124 | – | – |
| 8gbit 512c | 49k | 49k | cpu/req 1.131 | 1.114 (1.097–1.142) | 19.90 µs | 17.59 µs | 28 | 127 | 67µs | 63µs |
| static-tls 1024c | 332k | 329k | 1.010 | 1.008 (0.990–1.010) | 638% | 493% | 49 | 99 | – | – |
| baseline-h2 256c | 6.67M | 6.67M | 1.000 | 0.992 (0.991–1.009) | 707% | 653% | 15 | 49 | 5.25ms | 3.43ms |
| baseline-h2 1024c | 6.42M | 6.42M | 1.000 | 1.000 (1.000–1.000) | 670% | 635% | 37 | 75 | 16.4ms | 18.8ms |
| static-h2 256c | 782k | 764k | 1.024 | 1.024 (0.976–1.061) | 769% | 775% | 146 | 290 | 20.3ms | 13.5ms |
| static-h2 1024c | 770k | 751k | 1.024 | 1.013 (0.995–1.043) | 804% | 803% | 266 | 252 | 133.8ms | 49.3ms |
| baseline-h2c 256c | 7.07M | 7.03M | 1.006 | 1.007 (1.006–1.011) | 727% | 697% | 10 | 46 | 4.76ms | 3.17ms |
| baseline-h2c 1024c | 6.85M | 6.85M | 0.999 | 0.999 (0.995–1.000) | 686% | 681% | 21 | 58 | 14.1ms | 13.4ms |
| baseline-h2c 4096c | 6.23M | 6.22M | 1.002 | 0.997 (0.995–1.007) | 634% | 586% | 66 | 101 | 50.0ms | 51.5ms |
| json-h2c 1024c | 1.96M | 1.97M | 0.998 | 1.000 (0.998–1.001) | 774% | 772% | 33 | 72 | 52.4ms | 18.2ms |
| json-h2c 4096c | 1.92M | 1.92M | 1.001 | 1.002 (0.999–1.010) | 770% | 778% | 93 | 122 | 234.4ms | 82.0ms |
| baseline-h3 64c | 1.99M | 1.99M | 0.999 | 0.998 (0.996–1.002) | 255% | 258% | 28 | 29 | 2.41ms | 2.42ms |
| static-h3 64c | 399k | 399k | 0.998 | 0.998 (0.997–0.998) | 561% | 565% | 224 | 229 | 43.0ms | 43.6ms |
| unary-grpc 256c | 3.16M | 3.16M | 1.002 | 1.002 (1.000–1.005) | 680% | 625% | 70 | 134 | 10.3ms | 5.92ms |
| unary-grpc 1024c | 3.04M | 3.05M | 1.000 | 1.000 (1.000–1.002) | 678% | 666% | 176 | 256 | 35.1ms | 23.5ms |
| unary-grpc-tls 256c | 3.07M | 3.06M | 1.003 | 1.001 (1.001–1.007) | 672% | 617% | 57 | 126 | 6.61ms | 6.62ms |
| unary-grpc-tls 1024c | 2.92M | 2.90M | 1.008 | 1.008 (1.002–1.011) | 695% | 641% | 202 | 273 | 27.1ms | 28.9ms |
| echo-ws 512c | 1.13M | 1.46M | 0.778 | 0.795 (0.776–0.797) | 713% | 762% | 12 | 47 | 899µs | 409µs |
| echo-ws 4096c | 1.22M | 1.41M | 0.863 | 0.863 (0.860–0.869) | 774% | 795% | 49 | 85 | 10.4ms | 3.22ms |
| echo-ws 16384c | 1.04M | 1.12M | 0.929 | 0.929 (0.925–0.934) | 757% | 748% | 168 | 209 | 51.2ms | 16.0ms |
| echo-ws-pipeline 512c | 16.20M | 21.00M | 0.772 | 0.772 (0.770–0.783) | 728% | 775% | 12 | 47 | 926µs | 453µs |
| echo-ws-pipeline 4096c | 17.44M | 20.11M | 0.867 | 0.868 (0.867–0.883) | 788% | 810% | 50 | 85 | 11.8ms | 4.12ms |
| echo-ws-pipeline 16384c | 14.95M | 16.13M | 0.927 | 0.930 (0.927–0.933) | 767% | 748% | 167 | 208 | 65.1ms | 18.3ms |
| echo-ws-limited 512c | 813k | 857k | 0.949 | 0.937 (0.886–0.949) | 715% | 735% | 21 | 54 | 912µs | 663µs |
| echo-ws-limited 4096c | 833k | 831k | 1.002 | 1.002 (1.001–1.005) | 794% | 750% | 65 | 99 | 8.40ms | 6.64ms |
