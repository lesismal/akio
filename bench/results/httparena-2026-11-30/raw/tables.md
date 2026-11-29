## composite

| framework | h1 (median of rounds; r1/r2/r3) | h2 (median of rounds; r1/r2/r3) | h3 (median of rounds; r1/r2/r3) | grpc (median of rounds; r1/r2/r3) | ws (median of rounds; r1/r2/r3) | sum |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **6887** (#4) <sub>6887/6914/6885</sub> | **3841** (#2) <sub>3841/3843/3799</sub> | **1947** (#3) <sub>1950/1947/1938</sub> | **1970** (#3) <sub>1970/1968/1970</sub> | **2560** (#5) <sub>2583/2560/2555</sub> | 17206 |
| akio-evloop | **7279** (#3) <sub>7279/7229/7283</sub> | **3843** (#1) <sub>3846/3838/3843</sub> | **1940** (#4) <sub>1938/1947/1940</sub> | **1967** (#2) <sub>1967/1967/1976</sub> | **2709** (#4) <sub>2716/2709/2697</sub> | 17739 |
| aegon | **7518** (#2) <sub>7513/7522/7518</sub> | **3035** (#3) <sub>3033/3042/3035</sub> | **1961** (#2) <sub>1962/1961/1957</sub> | **2000** (#1) <sub>2000/2000/1998</sub> | **2992** (#1) <sub>2993/2992/2991</sub> | 17506 |
| viltrum | **7587** (#1) <sub>7583/7587/7627</sub> | **2924** (#4) <sub>2932/2924/2918</sub> | — | — | **2848** (#2) <sub>2848/2853/2840</sub> | 13359 |
| ntex | **5999** (#6) <sub>5970/5999/6015</sub> | — | — | — | — | 5999 |
| dusty | **6646** (#5) <sub>6646/6636/6651</sub> | — | — | — | **2782** (#3) <sub>2782/2785/2772</sub> | 9428 |
| actix | **5666** (#7) <sub>5676/5664/5666</sub> | **380** (#6) <sub>382/375/380</sub> | — | — | — | 6046 |
| fib | **5095** (#8) <sub>5120/5095/5074</sub> | **2410** (#5) <sub>2412/2410/2406</sub> | **1994** (#1) <sub>1993/1994/1999</sub> | **1072** (#4) <sub>1070/1072/1086</sub> | — | 10570 |

## points per scored profile (median-of-rounds results through HttpArena's scorer, 0–1000)

| profile | akio-steal | akio-evloop | aegon | viltrum | ntex | dusty | actix | fib |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 8gbit | 930 | 1000 | 896 | 852 | 763 | 884 | 757 | 490 |
| async | 803 | 684 | 711 | 1000 | 632 | 781 | 544 | 595 |
| baseline | 828 | 870 | 1000 | 965 | 833 | 894 | 737 | 771 |
| baseline-h2 | 996 | 1000 | 680 | 771 | — | — | 198 | 572 |
| baseline-h2c | 996 | 1000 | 689 | 772 | — | — | — | 559 |
| baseline-h3 | 950 | 948 | 961 | — | — | — | — | 1000 |
| echo-ws | 799 | 853 | 1000 | 918 | — | 909 | — | — |
| echo-ws-limited | 959 | 995 | 992 | 1000 | — | 990 | — | — |
| echo-ws-pipeline | 809 | 862 | 1000 | 932 | — | 881 | — | — |
| json-comp | 909 | 922 | 1000 | 945 | 736 | 613 | 569 | 458 |
| json-h2c | 847 | 842 | 1000 | 884 | — | — | — | 549 |
| json-tls | 1000 | 999 | 932 | 942 | 773 | 733 | 882 | 761 |
| latency-10k | 879 | 963 | 1000 | 963 | 872 | 851 | 910 | 709 |
| latency-1m | 625 | 853 | 1000 | 939 | 440 | 920 | 439 | 411 |
| limited-conn | 926 | 978 | 980 | 1000 | 926 | 976 | 834 | 895 |
| static-h2 | 994 | 1000 | 668 | 500 | — | — | 182 | 727 |
| static-h3 | 992 | 990 | 1000 | — | — | — | — | 993 |
| unary-grpc | 970 | 971 | 1000 | — | — | — | — | 532 |
| unary-grpc-tls | 999 | 999 | 1000 | — | — | — | — | 545 |

## per test

Median of 3 rounds (each round's figure is benchmark.sh's best of 3 runs). `±` half the min–max spread of the rounds. CPU = HttpArena's average docker-stats CPU% during the best run (800% = all 8 server CPUs); Mem = its peak. Fixed-rate rows give CPU µs per request (exact, cgroup) and the achieved rate ratio.


### baseline · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.02M | 0.3% | 3.46ms | 12.4ms | 800 | 130 MiB |
| akio-evloop | 1.08M | 0.3% | 3.72ms | 7.36ms | 781 | 132 MiB |
| aegon | **1.24M** | 0.7% | 3.32ms | 3.60ms | 772 | 138 MiB |
| viltrum | 1.19M | 0.3% | 3.34ms | 6.58ms | 817 | 39 MiB |
| ntex | 1.03M | 0.4% | 3.98ms | 4.65ms | 825 | 178 MiB |
| dusty | 1.10M | 0.2% | 1.32ms | 24.3ms | 833 | 193 MiB |
| actix | 912k | 0.5% | 4.38ms | 5.06ms | 857 | 167 MiB |
| fib | 954k | 0.5% | 4.30ms | 8.22ms | 847 | 68 MiB |

### pipelined · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 6.69M | 0.1% | 8.46ms | 29.6ms | 885 | 144 MiB |
| akio-evloop | 6.92M | 0.6% | 9.46ms | 9.75ms | 879 | 139 MiB |
| aegon | 8.86M | 0.5% | 7.36ms | 7.91ms | 826 | 147 MiB |
| viltrum | **9.37M** | 0.3% | 6.95ms | 7.64ms | 825 | 40 MiB |
| ntex | 6.03M | 0.1% | 11.0ms | 11.9ms | 804 | 181 MiB |
| dusty | 1.36M | 0.7% | 49.0ms | 107.5ms | 804 | 200 MiB |
| actix | 5.19M | 0.2% | 12.6ms | 13.0ms | 829 | 238 MiB |
| fib | 5.48M | 0.1% | 12.3ms | 22.6ms | 835 | 70 MiB |

### limited-conn · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 814k | 0.2% | 3.49ms | 28.8ms | 807 | 139 MiB |
| akio-evloop | 859k | 0.3% | 4.14ms | 9.97ms | 800 | 160 MiB |
| aegon | 862k | 0.3% | 4.28ms | 6.39ms | 744 | 201 MiB |
| viltrum | **879k** | 0.1% | 4.21ms | 6.16ms | 775 | 43 MiB |
| ntex | 814k | 0.7% | 4.97ms | 9.94ms | 767 | 184 MiB |
| dusty | 857k | 0.6% | 3.55ms | 20.3ms | 755 | 216 MiB |
| actix | 733k | 0.6% | 3.50ms | 27.4ms | 813 | 192 MiB |
| fib | 787k | 1.1% | 4.93ms | 12.3ms | 741 | 79 MiB |

### async · 32000c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 708k | 0.1% | 37.3ms | 127.1ms | 809 | 427 MiB |
| akio-evloop | 603k | 0.3% | 54.7ms | 56.7ms | 763 | 373 MiB |
| aegon | 627k | 0.2% | 49.5ms | 60.0ms | 807 | 928 MiB |
| viltrum | **881k** | 0.4% | 36.1ms | 38.1ms | 797 | 224 MiB |
| ntex | 557k | 0.3% | 58.5ms | 65.3ms | 819 | 927 MiB |
| dusty | 688k | 0.2% | 11.9ms | 200.3ms | 819 | 1434 MiB |
| actix | 480k | 0.7% | 68.5ms | 70.6ms | 829 | 1434 MiB |
| fib | 524k | 0.1% | 58.8ms | 96.8ms | 816 | 493 MiB |

### latency-10k · 1024c

| framework | achieved req/s | rate ratio | CPU µs/req | p50 | p99 | mean | Mem peak |
|---|---:|---:|---:|---:|---:|---:|---:|
| akio-steal | 10.0k | 0.997 | 11.69 | 33µs | 56µs | 38µs | 91 MiB |
| akio-evloop | 10.0k | 0.997 | 9.54 | 33µs | 50µs | 41µs | 97 MiB |
| aegon | 10.0k | 0.998 | 8.92 | 33µs | 49µs | 40µs | 52 MiB |
| viltrum | 10.0k | 0.997 | 9.48 | 33µs | 50µs | 42µs | 11 MiB |
| ntex | 10.0k | 0.998 | 11.53 | 35µs | 52µs | 44µs | 69 MiB |
| dusty | 10.0k | 0.998 | 12.17 | 34µs | 55µs | 44µs | 51 MiB |
| actix | 10.0k | 0.998 | 10.74 | 34µs | 51µs | 41µs | 61 MiB |
| fib | 10.0k | 0.998 | 19.12 | 38µs | 54µs | 48µs | 38 MiB |

### latency-1m · 1024c

| framework | achieved req/s | rate ratio | CPU µs/req | p50 | p99 | mean | Mem peak |
|---|---:|---:|---:|---:|---:|---:|---:|
| akio-steal | 997k | 0.997 | 7.76 | 845µs | 12.0ms | 1.50ms | 101 MiB |
| akio-evloop | 997k | 0.997 | 7.79 | 110µs | 3.55ms | 240µs | 100 MiB |
| aegon | 997k | 0.997 | 6.99 | 77µs | 1.50ms | 132µs | 55 MiB |
| viltrum | 997k | 0.997 | 7.27 | 83µs | 2.40ms | 166µs | 14 MiB |
| ntex | 983k | 0.983 | 8.00 | 574µs | 1363.5ms | 143.2ms | 81 MiB |
| dusty | 997k | 0.997 | 7.91 | 75µs | 2.08ms | 146µs | 54 MiB |
| actix | 955k | 0.955 | 8.35 | 400.0ms | 850.2ms | 408.6ms | 72 MiB |
| fib | 937k | 0.937 | 8.40 | 463.0ms | 1858.0ms | 597.6ms | 42 MiB |

### json-comp · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 222k | 0.5% | 14.0ms | 71.8ms | 849 | 153 MiB |
| akio-evloop | 225k | 0.3% | 17.6ms | 48.3ms | 850 | 175 MiB |
| aegon | **247k** | 0.2% | 16.4ms | 26.2ms | 802 | 237 MiB |
| viltrum | 231k | 0.1% | 17.1ms | 42.1ms | 849 | 42 MiB |
| ntex | 180k | 0.2% | 22.6ms | 37.9ms | 832 | 222 MiB |
| dusty | 148k | 0.1% | 1.07ms | 662.2ms | 780 | 67 MiB |
| actix | 138k | 0.5% | 29.0ms | 49.5ms | 794 | 216 MiB |
| fib | 111k | 0.3% | 41.1ms | 62.9ms | 782 | 349 MiB |

### json-comp · 16384c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 216k | 0.1% | 52.6ms | 380.2ms | 862 | 297 MiB |
| akio-evloop | 220k | 1.0% | 59.0ms | 462.8ms | 800 | 279 MiB |
| aegon | **235k** | 0.3% | 69.0ms | 108.4ms | 807 | 780 MiB |
| viltrum | 225k | 0.3% | 72.1ms | 112.8ms | 802 | 146 MiB |
| ntex | 175k | 0.7% | 92.0ms | 136.9ms | 792 | 540 MiB |
| dusty | 148k | 0.2% | 1.07ms | 2720.0ms | 770 | 81 MiB |
| actix | 136k | 0.3% | 118.5ms | 150.9ms | 839 | 570 MiB |
| fib | 110k | 0.3% | 146.0ms | 217.0ms | 776 | 545 MiB |

### json-tls · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **444k** | 0.6% | – | – | 691 | 198 MiB |
| akio-evloop | 444k | 0.2% | – | – | 677 | 227 MiB |
| aegon | 414k | 0.1% | – | – | 664 | 693 MiB |
| viltrum | 418k | 0.1% | – | – | 608 | 145 MiB |
| ntex | 343k | 0.5% | – | – | 762 | 243 MiB |
| dusty | 326k | 0.6% | – | – | 774 | 397 MiB |
| actix | 392k | 0.1% | – | – | 760 | 238 MiB |
| fib | 338k | 2.7% | – | – | 734 | 132 MiB |

### 8gbit · 512c

| framework | achieved req/s | rate ratio | CPU µs/req | p50 | p99 | mean | Mem peak |
|---|---:|---:|---:|---:|---:|---:|---:|
| akio-steal | 49k | 0.990 | 20.25 | 44µs | 65µs | 66µs | 118 MiB |
| akio-evloop | 50k | 0.992 | 17.94 | 42µs | 61µs | 60µs | 119 MiB |
| aegon | 50k | 0.991 | 20.46 | 44µs | 70µs | 84µs | 111 MiB |
| viltrum | 49k | 0.983 | 21.84 | 44µs | 335µs | 58µs | 23 MiB |
| ntex | 49k | 0.982 | 25.65 | 49µs | 81µs | 119µs | 89 MiB |
| dusty | 49k | 0.987 | 23.40 | 45µs | 69µs | 57µs | 55 MiB |
| actix | 49k | 0.988 | 24.88 | 47µs | 82µs | 138µs | 77 MiB |
| fib | 49k | 0.982 | 30.46 | 48µs | 1.42ms | 338µs | 38 MiB |

### static-tls · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **333k** | 0.1% | – | – | 637 | 224 MiB |
| akio-evloop | 331k | 0.3% | – | – | 508 | 243 MiB |
| aegon | 322k | 0.4% | – | – | 639 | 306 MiB |
| ntex | 131k | 0.1% | – | – | 828 | 2355 MiB |
| dusty | 207k | 0.6% | – | – | 796 | 123 MiB |
| actix | 155k | 0.7% | – | – | 790 | 1126 MiB |
| fib | 325k | 0.8% | – | – | 567 | 59 MiB |

Not subscribed: viltrum.

### baseline-h2 · 256c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 6.65M | 0.1% | 1.91ms | 4.97ms | 679 | 99 MiB |
| akio-evloop | **6.69M** | 0.0% | 1.90ms | 3.77ms | 633 | 101 MiB |
| aegon | 4.79M | 0.1% | 5.24ms | 8.23ms | 780 | 304 MiB |
| viltrum | 5.15M | 0.2% | 4.35ms | 9.80ms | 778 | 19 MiB |
| actix | 1.45M | 0.6% | 17.3ms | 21.8ms | 807 | 189 MiB |
| fib | 4.18M | 0.2% | 5.63ms | 12.3ms | 774 | 131 MiB |

Not subscribed: ntex, dusty.

### baseline-h2 · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 6.43M | 0.2% | 7.72ms | 15.7ms | 656 | 121 MiB |
| akio-evloop | **6.44M** | 0.0% | 7.70ms | 15.2ms | 620 | 118 MiB |
| aegon | 4.14M | 0.9% | 23.4ms | 63.0ms | 807 | 1229 MiB |
| viltrum | 4.97M | 1.0% | 17.3ms | 36.1ms | 804 | 58 MiB |
| actix | 1.15M | 0.3% | 85.1ms | 127.6ms | 766 | 642 MiB |
| fib | 3.33M | 0.9% | 28.0ms | 139.5ms | 769 | 370 MiB |

Not subscribed: ntex, dusty.

### static-h2 · 256c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 789k | 2.1% | 9.50ms | 19.5ms | 778 | 448 MiB |
| akio-evloop | **796k** | 0.3% | 8.61ms | 18.6ms | 802 | 422 MiB |
| aegon | 534k | 0.3% | 14.7ms | 19.5ms | 776 | 164 MiB |
| viltrum | 398k | 0.2% | 19.1ms | 29.5ms | 786 | 70 MiB |
| actix | 146k | 2.2% | 21.5ms | 734.8ms | 816 | 1536 MiB |
| fib | 608k | 0.1% | 12.1ms | 25.2ms | 799 | 382 MiB |

Not subscribed: ntex, dusty.

### static-h2 · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 774k | 0.7% | 28.8ms | 118.1ms | 770 | 432 MiB |
| akio-evloop | **776k** | 0.7% | 37.6ms | 77.1ms | 766 | 471 MiB |
| aegon | 515k | 0.2% | 60.3ms | 87.2ms | 770 | 675 MiB |
| viltrum | 388k | 0.3% | 51.0ms | 109.2ms | 810 | 138 MiB |
| actix | 140k | 4.8% | 151.8ms | 2050.0ms | 776 | 2560 MiB |
| fib | 535k | 0.2% | 55.0ms | 120.2ms | 799 | 999 MiB |

Not subscribed: ntex, dusty.

### baseline-h2c · 256c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **7.06M** | 0.4% | 1.80ms | 3.58ms | 718 | 84 MiB |
| akio-evloop | 7.05M | 0.2% | 1.80ms | 2.54ms | 697 | 90 MiB |
| aegon | 5.14M | 0.1% | 4.98ms | 6.93ms | 782 | 297 MiB |
| viltrum | 5.24M | 0.6% | 4.50ms | 10.4ms | 809 | 11 MiB |
| fib | 4.44M | 0.2% | 5.29ms | 10.5ms | 774 | 135 MiB |

Not subscribed: ntex, dusty, actix.

### baseline-h2c · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 6.85M | 0.0% | 7.36ms | 19.4ms | 665 | 98 MiB |
| akio-evloop | **6.89M** | 0.2% | 7.31ms | 11.7ms | 655 | 104 MiB |
| aegon | 4.51M | 0.4% | 21.9ms | 42.8ms | 809 | 1229 MiB |
| viltrum | 5.25M | 0.2% | 18.1ms | 36.0ms | 770 | 31 MiB |
| fib | 3.64M | 0.3% | 26.3ms | 54.7ms | 800 | 386 MiB |

Not subscribed: ntex, dusty, actix.

### baseline-h2c · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 6.21M | 1.0% | 31.8ms | 50.0ms | 654 | 148 MiB |
| akio-evloop | **6.26M** | 0.4% | 31.5ms | 51.5ms | 644 | 169 MiB |
| aegon | 4.26M | 0.3% | 91.4ms | 194.7ms | 761 | 4506 MiB |
| viltrum | 5.12M | 0.3% | 75.4ms | 116.6ms | 806 | 107 MiB |
| fib | 3.21M | 0.7% | 118.9ms | 299.9ms | 801 | 1434 MiB |

Not subscribed: ntex, dusty, actix.

### json-h2c · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.15M | 0.6% | 22.6ms | 89.7ms | 775 | 179 MiB |
| akio-evloop | 1.15M | 0.1% | 27.9ms | 41.2ms | 770 | 166 MiB |
| aegon | **1.39M** | 0.8% | 23.0ms | 39.3ms | 774 | 1434 MiB |
| viltrum | 1.21M | 0.2% | 26.2ms | 35.4ms | 824 | 83 MiB |
| fib | 779k | 0.2% | 42.6ms | 82.3ms | 805 | 1126 MiB |

Not subscribed: ntex, dusty, actix.

### json-h2c · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.14M | 0.5% | 70.3ms | 476.1ms | 767 | 244 MiB |
| akio-evloop | 1.13M | 0.2% | 113.2ms | 145.1ms | 766 | 223 MiB |
| aegon | **1.30M** | 0.6% | 96.6ms | 157.8ms | 812 | 5632 MiB |
| viltrum | 1.18M | 0.2% | 109.0ms | 158.3ms | 773 | 228 MiB |
| fib | 702k | 0.4% | 180.3ms | 309.7ms | 757 | 3891 MiB |

Not subscribed: ntex, dusty, actix.

### baseline-h3 · 64c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.99M | 0.3% | 1.75ms | 2.44ms | 256 | 135 MiB |
| akio-evloop | 1.99M | 0.2% | 1.76ms | 2.43ms | 258 | 143 MiB |
| aegon | 2.02M | 0.2% | 2.01ms | 3.06ms | 388 | 87 MiB |
| fib | **2.10M** | 0.0% | 1.53ms | 3.09ms | 491 | 74 MiB |

Not subscribed: viltrum, ntex, dusty, actix.

### static-h3 · 64c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 400k | 0.3% | 5.79ms | 42.1ms | 548 | 458 MiB |
| akio-evloop | 399k | 0.1% | 5.81ms | 43.7ms | 536 | 392 MiB |
| aegon | **403k** | 0.3% | 9.62ms | 18.3ms | 740 | 86 MiB |
| fib | 400k | 0.6% | 5.88ms | 37.6ms | 683 | 108 MiB |

Not subscribed: viltrum, ntex, dusty, actix.

### unary-grpc · 256c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 3.17M | 0.2% | 4.07ms | 6.01ms | 668 | 146 MiB |
| akio-evloop | 3.17M | 0.1% | 4.07ms | 5.09ms | 604 | 164 MiB |
| aegon | **3.28M** | 0.1% | 3.95ms | 7.97ms | 612 | 297 MiB |
| fib | 1.83M | 0.6% | 12.4ms | 29.7ms | 798 | 224 MiB |

Not subscribed: viltrum, ntex, dusty, actix.

### unary-grpc · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 3.04M | 0.4% | 16.6ms | 21.2ms | 650 | 367 MiB |
| akio-evloop | 3.05M | 0.2% | 16.5ms | 21.2ms | 607 | 303 MiB |
| aegon | **3.12M** | 0.6% | 16.3ms | 37.4ms | 663 | 1229 MiB |
| fib | 1.58M | 1.1% | 59.1ms | 131.6ms | 799 | 702 MiB |

Not subscribed: viltrum, ntex, dusty, actix.

### unary-grpc-tls · 256c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 3.07M | 0.1% | 4.18ms | 6.66ms | 634 | 152 MiB |
| akio-evloop | 3.07M | 0.0% | 4.18ms | 5.62ms | 600 | 163 MiB |
| aegon | **3.10M** | 0.2% | 4.17ms | 8.73ms | 616 | 293 MiB |
| fib | 1.78M | 0.4% | 12.8ms | 30.9ms | 768 | 196 MiB |

Not subscribed: viltrum, ntex, dusty, actix.

### unary-grpc-tls · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **2.91M** | 0.3% | 17.0ms | 28.4ms | 630 | 324 MiB |
| akio-evloop | 2.91M | 0.3% | 17.1ms | 24.9ms | 628 | 340 MiB |
| aegon | 2.89M | 0.4% | 17.2ms | 43.0ms | 689 | 1012 MiB |
| fib | 1.48M | 1.1% | 61.7ms | 180.3ms | 765 | 750 MiB |

Not subscribed: viltrum, ntex, dusty, actix.

### echo-ws · 512c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.10M | 1.6% | 471µs | 949µs | 771 | 87 MiB |
| akio-evloop | 1.25M | 0.5% | 384µs | 797µs | 815 | 87 MiB |
| aegon | **1.50M** | 0.7% | 337µs | 456µs | 766 | 49 MiB |
| viltrum | 1.33M | 0.0% | 356µs | 793µs | 775 | 9 MiB |
| dusty | 1.36M | 0.1% | 381µs | 466µs | 780 | 28 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.17M | 0.5% | 2.98ms | 10.6ms | 823 | 145 MiB |
| akio-evloop | 1.23M | 0.2% | 3.22ms | 6.43ms | 770 | 137 MiB |
| aegon | **1.47M** | 0.2% | 2.78ms | 3.00ms | 798 | 198 MiB |
| viltrum | 1.31M | 0.3% | 3.00ms | 5.99ms | 774 | 39 MiB |
| dusty | 1.27M | 0.0% | 1.16ms | 23.7ms | 816 | 193 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws · 16384c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 995k | 0.5% | 12.9ms | 42.3ms | 763 | 265 MiB |
| akio-evloop | 1.01M | 0.7% | 16.5ms | 18.4ms | 761 | 254 MiB |
| aegon | **1.12M** | 0.3% | 14.6ms | 16.3ms | 817 | 706 MiB |
| viltrum | 1.10M | 0.1% | 14.8ms | 16.0ms | 765 | 142 MiB |
| dusty | 1.09M | 0.3% | 1.33ms | 128.9ms | 843 | 759 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws-pipeline · 512c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 16.07M | 0.7% | 520µs | 1.03ms | 749 | 87 MiB |
| akio-evloop | 18.06M | 0.4% | 411µs | 894µs | 813 | 89 MiB |
| aegon | **21.62M** | 0.1% | 376µs | 497µs | 767 | 48 MiB |
| viltrum | 19.50M | 0.2% | 403µs | 879µs | 815 | 8 MiB |
| dusty | 19.05M | 0.4% | 424µs | 576µs | 818 | 28 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws-pipeline · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 16.88M | 0.3% | 3.38ms | 11.7ms | 837 | 146 MiB |
| akio-evloop | 17.58M | 0.0% | 3.62ms | 7.19ms | 780 | 137 MiB |
| aegon | **20.64M** | 0.1% | 3.16ms | 3.53ms | 806 | 198 MiB |
| viltrum | 18.93M | 0.1% | 3.38ms | 6.51ms | 816 | 39 MiB |
| dusty | 17.29M | 0.3% | 1.35ms | 24.3ms | 830 | 193 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws-pipeline · 16384c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 14.34M | 0.1% | 13.3ms | 64.7ms | 769 | 270 MiB |
| akio-evloop | 14.70M | 0.9% | 17.9ms | 18.9ms | 761 | 255 MiB |
| aegon | **16.18M** | 0.8% | 16.0ms | 17.4ms | 821 | 705 MiB |
| viltrum | 16.02M | 0.2% | 16.2ms | 17.4ms | 826 | 142 MiB |
| dusty | 15.17M | 0.3% | 1.51ms | 129.3ms | 798 | 759 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws-limited · 512c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 817k | 0.4% | 418µs | 1.00ms | 764 | 109 MiB |
| akio-evloop | 856k | 0.2% | 376µs | 640µs | 759 | 116 MiB |
| aegon | 857k | 0.2% | 337µs | 854µs | 693 | 85 MiB |
| viltrum | 856k | 0.0% | 330µs | 830µs | 731 | 12 MiB |
| dusty | **863k** | 0.1% | 325µs | 621µs | 760 | 36 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws-limited · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 814k | 0.3% | 3.08ms | 12.1ms | 801 | 149 MiB |
| akio-evloop | 837k | 0.3% | 3.91ms | 5.59ms | 749 | 155 MiB |
| aegon | 831k | 0.2% | 3.66ms | 7.59ms | 732 | 288 MiB |
| viltrum | **846k** | 0.6% | 3.82ms | 6.23ms | 729 | 43 MiB |
| dusty | 822k | 0.2% | 3.93ms | 5.09ms | 742 | 221 MiB |

Not subscribed: ntex, actix, fib.

## akio work stealing vs event loops

| test | steal req/s | evloop req/s | steal / evloop | per-round ratio (range) | steal CPU% / µs/req | evloop CPU% / µs/req | steal Mem | evloop Mem | steal p99 | evloop p99 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline 4096c | 1.02M | 1.08M | 0.952 | 0.954 (0.951–0.955) | 800% | 781% | 130 | 132 | 12.4ms | 7.36ms |
| pipelined 4096c | 6.69M | 6.92M | 0.967 | 0.967 (0.963–0.978) | 885% | 879% | 144 | 139 | 29.6ms | 9.75ms |
| limited-conn 4096c | 814k | 859k | 0.947 | 0.948 (0.946–0.953) | 807% | 800% | 139 | 160 | 28.8ms | 9.97ms |
| async 32000c | 708k | 603k | 1.173 | 1.176 (1.169–1.176) | 809% | 763% | 427 | 373 | 127.1ms | 56.7ms |
| latency-10k 1024c | 10.0k | 10.0k | cpu/req 1.225 | 1.225 (1.215–1.239) | 11.69 µs | 9.54 µs | 91 | 97 | 56µs | 50µs |
| latency-1m 1024c | 997k | 997k | cpu/req 0.996 | 0.997 (0.985–0.999) | 7.76 µs | 7.79 µs | 101 | 100 | 12.0ms | 3.55ms |
| json-comp 4096c | 222k | 225k | 0.988 | 0.987 (0.983–0.989) | 849% | 850% | 153 | 175 | 71.8ms | 48.3ms |
| json-comp 16384c | 216k | 220k | 0.984 | 0.981 (0.980–1.000) | 862% | 800% | 297 | 279 | 380.2ms | 462.8ms |
| json-tls 4096c | 444k | 444k | 1.001 | 1.000 (0.992–1.007) | 691% | 677% | 198 | 227 | – | – |
| 8gbit 512c | 49k | 50k | cpu/req 1.129 | 1.129 (1.098–1.180) | 20.25 µs | 17.94 µs | 118 | 119 | 65µs | 61µs |
| static-tls 1024c | 333k | 331k | 1.005 | 1.003 (1.000–1.006) | 637% | 508% | 224 | 243 | – | – |
| baseline-h2 256c | 6.65M | 6.69M | 0.994 | 0.994 (0.994–0.995) | 679% | 633% | 99 | 101 | 4.97ms | 3.77ms |
| baseline-h2 1024c | 6.43M | 6.44M | 0.998 | 0.997 (0.995–0.998) | 656% | 620% | 121 | 118 | 15.7ms | 15.2ms |
| static-h2 256c | 789k | 796k | 0.992 | 0.992 (0.951–0.999) | 778% | 802% | 448 | 422 | 19.5ms | 18.6ms |
| static-h2 1024c | 774k | 776k | 0.997 | 0.997 (0.987–1.015) | 770% | 766% | 432 | 471 | 118.1ms | 77.1ms |
| baseline-h2c 256c | 7.06M | 7.05M | 1.001 | 1.001 (0.994–1.006) | 718% | 697% | 84 | 90 | 3.58ms | 2.54ms |
| baseline-h2c 1024c | 6.85M | 6.89M | 0.995 | 0.996 (0.995–0.998) | 665% | 655% | 98 | 104 | 19.4ms | 11.7ms |
| baseline-h2c 4096c | 6.21M | 6.26M | 0.992 | 0.992 (0.985–0.997) | 654% | 644% | 148 | 169 | 50.0ms | 51.5ms |
| json-h2c 1024c | 1.15M | 1.15M | 1.003 | 1.002 (0.994–1.007) | 775% | 770% | 179 | 166 | 89.7ms | 41.2ms |
| json-h2c 4096c | 1.14M | 1.13M | 1.009 | 1.009 (1.000–1.015) | 767% | 766% | 244 | 223 | 476.1ms | 145.1ms |
| baseline-h3 64c | 1.99M | 1.99M | 1.001 | 1.001 (0.998–1.007) | 256% | 258% | 135 | 143 | 2.44ms | 2.43ms |
| static-h3 64c | 400k | 399k | 1.001 | 1.001 (0.997–1.006) | 548% | 536% | 458 | 392 | 42.1ms | 43.7ms |
| unary-grpc 256c | 3.17M | 3.17M | 0.999 | 0.999 (0.995–0.999) | 668% | 604% | 146 | 164 | 6.01ms | 5.09ms |
| unary-grpc 1024c | 3.04M | 3.05M | 0.999 | 1.003 (0.997–1.005) | 650% | 607% | 367 | 303 | 21.2ms | 21.2ms |
| unary-grpc-tls 256c | 3.07M | 3.07M | 0.998 | 0.998 (0.997–1.000) | 634% | 600% | 152 | 163 | 6.66ms | 5.62ms |
| unary-grpc-tls 1024c | 2.91M | 2.91M | 1.001 | 1.003 (0.997–1.006) | 630% | 628% | 324 | 340 | 28.4ms | 24.9ms |
| echo-ws 512c | 1.10M | 1.25M | 0.880 | 0.883 (0.878–0.904) | 771% | 815% | 87 | 87 | 949µs | 797µs |
| echo-ws 4096c | 1.17M | 1.23M | 0.955 | 0.955 (0.954–0.967) | 823% | 770% | 145 | 137 | 10.6ms | 6.43ms |
| echo-ws 16384c | 995k | 1.01M | 0.982 | 0.982 (0.971–0.994) | 763% | 761% | 265 | 254 | 42.3ms | 18.4ms |
| echo-ws-pipeline 512c | 16.07M | 18.06M | 0.890 | 0.889 (0.884–0.890) | 749% | 813% | 87 | 89 | 1.03ms | 894µs |
| echo-ws-pipeline 4096c | 16.88M | 17.58M | 0.960 | 0.960 (0.956–0.961) | 837% | 780% | 146 | 137 | 11.7ms | 7.19ms |
| echo-ws-pipeline 16384c | 14.34M | 14.70M | 0.976 | 0.974 (0.969–0.988) | 769% | 761% | 270 | 255 | 64.7ms | 18.9ms |
| echo-ws-limited 512c | 817k | 856k | 0.955 | 0.953 (0.948–0.956) | 764% | 759% | 109 | 116 | 1.00ms | 640µs |
| echo-ws-limited 4096c | 814k | 837k | 0.973 | 0.973 (0.972–0.973) | 801% | 749% | 149 | 155 | 12.1ms | 5.59ms |
