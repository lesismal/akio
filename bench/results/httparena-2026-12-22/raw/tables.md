## composite

| framework | h1 (median of rounds; r1/r2/r3) | h2 (median of rounds; r1/r2/r3) | h3 (median of rounds; r1/r2/r3) | grpc (median of rounds; r1/r2/r3) | ws (median of rounds; r1/r2/r3) | sum |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **3664** (#5) <sub>3646/3684/3664</sub> | **3720** (#3) <sub>3720/3720/3722</sub> | **1974** (#1) <sub>1973/1974/1975</sub> | **1996** (#2) <sub>1999/1996/1992</sub> | **2727** (#6) <sub>2727/2723/2742</sub> | 14081 |
| akio-evloop | **3790** (#3) <sub>3790/3793/3765</sub> | **3748** (#2) <sub>3753/3714/3748</sub> | **1972** (#2) <sub>1967/1972/1974</sub> | **2000** (#1) <sub>2000/1999/2000</sub> | **2815** (#4) <sub>2815/2806/2818</sub> | 14325 |
| akio-uring | **3892** (#1) <sub>3883/3897/3892</sub> | **3747** (#1) <sub>3746/3747/3750</sub> | **1969** (#3) <sub>1969/1968/1971</sub> | **1991** (#3) <sub>1998/1991/1991</sub> | **2968** (#2) <sub>2956/2968/2971</sub> | 14567 |
| aegon | **3861** (#2) <sub>3861/3852/3863</sub> | **3709** (#4) <sub>3709/3699/3732</sub> | **1950** (#4) <sub>1964/1950/1950</sub> | **1813** (#5) <sub>1813/1812/1821</sub> | **2985** (#1) <sub>2985/2980/2992</sub> | 14318 |
| viltrum | **3716** (#4) <sub>3714/3716/3738</sub> | **3119** (#5) <sub>3115/3119/3129</sub> | **1947** (#5) <sub>1942/1947/1951</sub> | **1892** (#4) <sub>1892/1875/1892</sub> | **2921** (#3) <sub>2936/2920/2921</sub> | 13595 |
| ntex | **3529** (#6) <sub>3529/3527/3532</sub> | — | — | — | — | 3529 |
| dusty | **3216** (#7) <sub>3208/3222/3216</sub> | — | — | — | **2760** (#5) <sub>2764/2749/2760</sub> | 5976 |
| actix | **3081** (#8) <sub>3087/3081/3069</sub> | **388** (#7) <sub>378/388/389</sub> | — | — | — | 3469 |
| fib | **2778** (#9) <sub>2769/2778/2782</sub> | **2027** (#6) <sub>2019/2027/2031</sub> | **1847** (#6) <sub>1847/1840/1849</sub> | **927** (#6) <sub>927/927/930</sub> | — | 7580 |

## points per scored profile (median-of-rounds results through HttpArena's scorer, 0–1000)

| profile | akio-steal | akio-evloop | akio-uring | aegon | viltrum | ntex | dusty | actix | fib |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| async-db | — | — | — | — | 1000 | 932 | 934 | 928 | 925 |
| baseline | 842 | 877 | 988 | 1000 | 976 | 908 | 844 | 713 | 717 |
| baseline-h2 | 985 | 998 | 993 | 845 | 1000 | — | — | 199 | 513 |
| baseline-h2c | 999 | 1000 | 1000 | 889 | 990 | — | — | — | 504 |
| baseline-h3 | 976 | 975 | 975 | 954 | 1000 | — | — | — | 907 |
| echo-ws | 862 | 894 | 975 | 1000 | 966 | — | 900 | — | — |
| echo-ws-limited | 981 | 999 | 992 | 993 | 1000 | — | 990 | — | — |
| echo-ws-pipeline | 893 | 924 | 1000 | 993 | 966 | — | 869 | — | — |
| json-comp | 949 | 951 | 1000 | 743 | 763 | 709 | 434 | 403 | 319 |
| json-h2c | 756 | 753 | 761 | 1000 | 597 | — | — | — | 264 |
| json-tls | 997 | 1000 | 990 | 992 | 942 | 776 | 735 | 886 | 759 |
| latency-10k | 876 | 948 | 928 | 1000 | 903 | 897 | 838 | 872 | 657 |
| limited-conn | 978 | 997 | 988 | 996 | 1000 | 986 | 958 | 863 | 871 |
| static-h2 | 988 | 996 | 1000 | 984 | 540 | — | — | 189 | 750 |
| static-h3 | 999 | 1000 | 996 | 1000 | 946 | — | — | — | 940 |
| unary-grpc | 998 | 1000 | 998 | 924 | 948 | — | — | — | 463 |
| unary-grpc-tls | 997 | 1000 | 994 | 893 | 940 | — | — | — | 467 |

## per test

Median of 3 rounds (each round's figure is benchmark.sh's best of 3 runs). `±` half the min–max spread of the rounds. CPU = HttpArena's average docker-stats CPU% during the best run (800% = all 8 server CPUs); Mem = its peak. Fixed-rate rows give CPU µs per request (exact, cgroup) and the achieved rate ratio.


### baseline · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.04M | 0.4% | 3.90ms | 4.76ms | 787 | 52 MiB |
| akio-evloop | 1.08M | 0.3% | 3.65ms | 7.27ms | 773 | 49 MiB |
| akio-uring | 1.22M | 0.1% | 3.35ms | 3.56ms | 765 | 60 MiB |
| aegon | **1.24M** | 0.4% | 3.33ms | 3.56ms | 762 | 125 MiB |
| viltrum | 1.21M | 0.2% | 3.25ms | 6.53ms | 768 | 46 MiB |
| ntex | 1.12M | 0.3% | 3.65ms | 4.20ms | 773 | 191 MiB |
| dusty | 1.04M | 0.0% | 1.39ms | 24.6ms | 794 | 195 MiB |
| actix | 881k | 0.3% | 4.54ms | 5.23ms | 805 | 174 MiB |
| fib | 887k | 0.1% | 4.25ms | 13.6ms | 803 | 69 MiB |

### limited-conn · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 804k | 0.2% | 4.60ms | 6.87ms | 758 | 60 MiB |
| akio-evloop | 820k | 0.1% | 4.51ms | 7.15ms | 745 | 54 MiB |
| akio-uring | 812k | 0.2% | 4.21ms | 7.42ms | 705 | 65 MiB |
| aegon | 819k | 0.6% | 4.45ms | 7.27ms | 650 | 112 MiB |
| viltrum | **822k** | 0.2% | 3.65ms | 9.34ms | 724 | 48 MiB |
| ntex | 811k | 0.7% | 4.52ms | 7.17ms | 744 | 195 MiB |
| dusty | 788k | 0.1% | 4.54ms | 13.1ms | 755 | 228 MiB |
| actix | 709k | 0.4% | 3.45ms | 26.8ms | 761 | 184 MiB |
| fib | 716k | 0.2% | 5.16ms | 14.9ms | 740 | 65 MiB |

### json-comp · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 324k | 0.3% | 6.98ms | 77.7ms | 816 | 52 MiB |
| akio-evloop | 329k | 0.3% | 12.0ms | 32.9ms | 817 | 48 MiB |
| akio-uring | **347k** | 0.1% | 11.7ms | 14.8ms | 805 | 64 MiB |
| aegon | 254k | 0.5% | 15.6ms | 27.0ms | 803 | 112 MiB |
| viltrum | 262k | 0.1% | 15.1ms | 37.4ms | 799 | 46 MiB |
| ntex | 246k | 0.1% | 16.6ms | 29.7ms | 796 | 204 MiB |
| dusty | 147k | 0.0% | 1.08ms | 668.9ms | 780 | 67 MiB |
| actix | 137k | 0.1% | 29.3ms | 47.1ms | 789 | 239 MiB |
| fib | 108k | 0.3% | 32.6ms | 129.8ms | 785 | 140 MiB |

### json-comp · 16384c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 316k | 1.0% | 27.8ms | 580.3ms | 792 | 111 MiB |
| akio-evloop | 313k | 0.4% | 41.4ms | 372.9ms | 802 | 133 MiB |
| akio-uring | **328k** | 0.3% | 50.1ms | 63.2ms | 798 | 191 MiB |
| aegon | 247k | 0.1% | 65.7ms | 102.5ms | 806 | 212 MiB |
| viltrum | 253k | 0.2% | 63.9ms | 104.8ms | 801 | 153 MiB |
| ntex | 232k | 0.2% | 69.6ms | 103.9ms | 789 | 440 MiB |
| dusty | 147k | 0.1% | 1.07ms | 2760.0ms | 770 | 76 MiB |
| actix | 135k | 0.5% | 120.0ms | 180.8ms | 791 | 600 MiB |
| fib | 107k | 0.6% | 143.8ms | 351.7ms | 773 | 393 MiB |

### json-tls · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 430k | 1.7% | – | – | 640 | 92 MiB |
| akio-evloop | **431k** | 1.8% | – | – | 522 | 89 MiB |
| akio-uring | 427k | 0.4% | – | – | 507 | 105 MiB |
| aegon | 428k | 0.1% | – | – | 499 | 363 MiB |
| viltrum | 406k | 0.1% | – | – | 566 | 144 MiB |
| ntex | 334k | 0.3% | – | – | 653 | 220 MiB |
| dusty | 317k | 0.9% | – | – | 776 | 400 MiB |
| actix | 382k | 2.6% | – | – | 753 | 239 MiB |
| fib | 327k | 0.2% | – | – | 756 | 114 MiB |

### static-tls · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 318k | 0.3% | – | – | 619 | 43 MiB |
| akio-evloop | **324k** | 0.2% | – | – | 494 | 59 MiB |
| akio-uring | 321k | 0.1% | – | – | 501 | 79 MiB |
| aegon | 323k | 0.2% | – | – | 392 | 159 MiB |
| viltrum | 309k | 0.1% | – | – | 724 | 95 MiB |
| ntex | 301k | 0.5% | – | – | 613 | 131 MiB |
| dusty | 207k | 0.2% | – | – | 793 | 118 MiB |
| actix | 155k | 0.6% | – | – | 791 | 1126 MiB |
| fib | 314k | 0.2% | – | – | 598 | 43 MiB |

### async-db · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| viltrum | **91k** | 1.9% | 588µs | 143.6ms | 252 | 37 MiB |
| ntex | 85k | 0.1% | 8.28ms | 40.3ms | 352 | 179 MiB |
| dusty | 85k | 0.1% | 11.7ms | 27.2ms | 429 | 121 MiB |
| actix | 85k | 0.1% | 9.51ms | 34.6ms | 384 | 133 MiB |
| fib | 84k | 0.1% | 11.4ms | 25.9ms | 690 | 108 MiB |

Not subscribed: akio-steal, akio-evloop, akio-uring, aegon.

### latency-10k · 1024c

| framework | achieved req/s | rate ratio | CPU µs/req | p50 | p99 | mean | Mem peak |
|---|---:|---:|---:|---:|---:|---:|---:|
| akio-steal | 10.0k | 0.997 | 10.64 | 35µs | 61µs | 46µs | 14 MiB |
| akio-evloop | 10.0k | 0.997 | 9.42 | 34µs | 50µs | 41µs | 14 MiB |
| akio-uring | 10.0k | 0.998 | 9.94 | 34µs | 50µs | 39µs | 19 MiB |
| aegon | 10.0k | 0.998 | 8.50 | 33µs | 49µs | 40µs | 83 MiB |
| viltrum | 10.0k | 0.997 | 10.10 | 34µs | 52µs | 46µs | 16 MiB |
| ntex | 10.0k | 0.997 | 10.31 | 35µs | 51µs | 45µs | 69 MiB |
| dusty | 10.0k | 0.998 | 12.31 | 34µs | 52µs | 42µs | 51 MiB |
| actix | 10.0k | 0.997 | 11.05 | 35µs | 53µs | 43µs | 67 MiB |
| fib | 10.0k | 0.997 | 23.44 | 38µs | 57µs | 47µs | 17 MiB |

### async · 16384c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 666k | 0.1% | 25.3ms | 37.2ms | 677 | 166 MiB |
| akio-evloop | 700k | 0.2% | 24.4ms | 26.0ms | 635 | 128 MiB |
| akio-uring | 695k | 0.1% | 23.6ms | 25.4ms | 551 | 138 MiB |
| aegon | **875k** | 0.2% | 18.7ms | 19.7ms | 804 | 188 MiB |
| viltrum | 772k | 0.1% | 21.6ms | 28.3ms | 626 | 110 MiB |
| ntex | 701k | 0.4% | 24.1ms | 26.6ms | 784 | 400 MiB |
| dusty | 676k | 0.8% | 11.9ms | 86.5ms | 828 | 740 MiB |
| actix | 639k | 0.1% | 25.6ms | 26.3ms | 731 | 538 MiB |
| fib | 573k | 0.3% | 28.6ms | 45.9ms | 768 | 271 MiB |

### baseline-h2 · 256c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 6.59M | 1.1% | 1.91ms | 5.68ms | 700 | 17 MiB |
| akio-evloop | 6.67M | 0.3% | 1.90ms | 3.83ms | 663 | 15 MiB |
| akio-uring | 6.64M | 0.2% | 1.91ms | 3.30ms | 639 | 21 MiB |
| aegon | 5.66M | 0.1% | 2.24ms | 2.68ms | 130 | 125 MiB |
| viltrum | **6.67M** | 0.2% | 1.90ms | 2.98ms | 225 | 24 MiB |
| actix | 1.46M | 0.7% | 17.2ms | 22.8ms | 767 | 189 MiB |
| fib | 3.74M | 0.1% | 5.93ms | 18.3ms | 768 | 112 MiB |

Not subscribed: ntex, dusty.

### baseline-h2 · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 6.34M | 0.6% | 7.80ms | 22.2ms | 672 | 40 MiB |
| akio-evloop | 6.43M | 0.2% | 7.73ms | 16.6ms | 645 | 37 MiB |
| akio-uring | 6.39M | 0.4% | 7.76ms | 19.4ms | 626 | 49 MiB |
| aegon | 5.44M | 0.0% | 9.14ms | 25.0ms | 148 | 223 MiB |
| viltrum | **6.46M** | 0.3% | 7.65ms | 9.52ms | 264 | 61 MiB |
| actix | 1.16M | 0.2% | 84.6ms | 131.0ms | 768 | 634 MiB |
| fib | 3.00M | 1.3% | 28.8ms | 130.3ms | 766 | 336 MiB |

Not subscribed: ntex, dusty.

### static-h2 · 256c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 764k | 1.2% | 9.88ms | 16.1ms | 773 | 186 MiB |
| akio-evloop | 762k | 2.3% | 9.29ms | 19.8ms | 777 | 210 MiB |
| akio-uring | 766k | 1.3% | 9.95ms | 13.5ms | 774 | 222 MiB |
| aegon | **793k** | 0.2% | 5.11ms | 7.31ms | 412 | 238 MiB |
| viltrum | 418k | 0.1% | 18.6ms | 30.6ms | 787 | 171 MiB |
| actix | 145k | 4.2% | 8.87ms | 866.1ms | 788 | 1741 MiB |
| fib | 619k | 0.2% | 10.9ms | 33.9ms | 774 | 297 MiB |

Not subscribed: ntex, dusty.

### static-h2 · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 743k | 0.6% | 40.7ms | 59.1ms | 770 | 523 MiB |
| akio-evloop | 759k | 0.1% | 39.5ms | 79.3ms | 767 | 500 MiB |
| akio-uring | **760k** | 0.3% | 40.7ms | 49.0ms | 767 | 426 MiB |
| aegon | 709k | 0.6% | 22.4ms | 49.2ms | 428 | 608 MiB |
| viltrum | 405k | 0.2% | 55.1ms | 118.1ms | 773 | 237 MiB |
| actix | 144k | 2.8% | 166.3ms | 1780.0ms | 780 | 2662 MiB |
| fib | 525k | 0.3% | 54.7ms | 145.3ms | 765 | 743 MiB |

Not subscribed: ntex, dusty.

### baseline-h2c · 256c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | **7.06M** | 0.1% | 1.81ms | 2.27ms | 736 | 11 MiB |
| akio-evloop | 7.02M | 0.3% | 1.81ms | 2.98ms | 701 | 11 MiB |
| akio-uring | 7.00M | 0.2% | 1.82ms | 3.20ms | 687 | 18 MiB |
| aegon | 6.47M | 0.4% | 1.96ms | 2.57ms | 128 | 108 MiB |
| viltrum | 7.03M | 0.1% | 1.81ms | 2.26ms | 214 | 17 MiB |
| fib | 3.87M | 0.6% | 5.69ms | 18.6ms | 774 | 104 MiB |

Not subscribed: ntex, dusty, actix.

### baseline-h2c · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 6.80M | 0.1% | 7.40ms | 18.6ms | 689 | 22 MiB |
| akio-evloop | **6.84M** | 0.2% | 7.36ms | 15.7ms | 678 | 21 MiB |
| akio-uring | 6.83M | 0.1% | 7.36ms | 10.1ms | 662 | 34 MiB |
| aegon | 6.03M | 1.9% | 8.20ms | 12.4ms | 124 | 184 MiB |
| viltrum | 6.80M | 0.8% | 7.41ms | 13.3ms | 211 | 36 MiB |
| fib | 3.24M | 1.8% | 27.9ms | 85.1ms | 765 | 332 MiB |

Not subscribed: ntex, dusty, actix.

### baseline-h2c · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 6.20M | 0.2% | 31.8ms | 51.9ms | 638 | 64 MiB |
| akio-evloop | 6.20M | 0.2% | 31.8ms | 50.2ms | 614 | 61 MiB |
| akio-uring | **6.23M** | 0.2% | 31.7ms | 53.1ms | 609 | 93 MiB |
| aegon | 5.34M | 1.0% | 35.3ms | 49.3ms | 121 | 500 MiB |
| viltrum | 6.04M | 0.5% | 32.4ms | 44.6ms | 201 | 105 MiB |
| fib | 3.00M | 0.4% | 116.8ms | 365.1ms | 754 | 950 MiB |

Not subscribed: ntex, dusty, actix.

### json-h2c · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.91M | 0.3% | 16.6ms | 20.4ms | 775 | 38 MiB |
| akio-evloop | 1.91M | 0.3% | 16.8ms | 27.7ms | 773 | 38 MiB |
| akio-uring | 1.93M | 0.2% | 16.6ms | 20.3ms | 775 | 63 MiB |
| aegon | **2.54M** | 0.7% | 12.5ms | 15.9ms | 776 | 195 MiB |
| viltrum | 1.51M | 0.2% | 21.5ms | 30.7ms | 786 | 242 MiB |
| fib | 685k | 1.0% | 43.6ms | 134.1ms | 764 | 603 MiB |

Not subscribed: ntex, dusty, actix.

### json-h2c · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.86M | 0.2% | 68.5ms | 85.8ms | 774 | 88 MiB |
| akio-evloop | 1.86M | 0.6% | 68.4ms | 94.9ms | 774 | 88 MiB |
| akio-uring | 1.87M | 0.3% | 68.3ms | 84.3ms | 772 | 116 MiB |
| aegon | **2.45M** | 0.8% | 51.0ms | 61.2ms | 767 | 528 MiB |
| viltrum | 1.47M | 0.7% | 87.0ms | 117.9ms | 777 | 885 MiB |
| fib | 632k | 1.0% | 181.7ms | 447.8ms | 757 | 2150 MiB |

Not subscribed: ntex, dusty, actix.

### baseline-h3 · 64c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 2.05M | 0.2% | 1.64ms | 2.90ms | 300 | 30 MiB |
| akio-evloop | 2.05M | 0.6% | 1.66ms | 2.64ms | 299 | 30 MiB |
| akio-uring | 2.05M | 0.3% | 1.66ms | 2.74ms | 301 | 34 MiB |
| aegon | 2.01M | 0.4% | 2.03ms | 3.07ms | 373 | 120 MiB |
| viltrum | **2.10M** | 0.3% | 2.11ms | 2.75ms | 207 | 24 MiB |
| fib | 1.91M | 0.5% | 1.74ms | 2.69ms | 502 | 62 MiB |

Not subscribed: ntex, dusty, actix.

### static-h3 · 64c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 407k | 0.3% | 5.70ms | 42.9ms | 599 | 228 MiB |
| akio-evloop | 407k | 0.2% | 5.69ms | 42.0ms | 600 | 229 MiB |
| akio-uring | 405k | 0.3% | 5.73ms | 42.4ms | 601 | 229 MiB |
| aegon | **407k** | 0.4% | 9.69ms | 17.4ms | 745 | 129 MiB |
| viltrum | 385k | 0.2% | 10.2ms | 17.6ms | 781 | 335 MiB |
| fib | 382k | 0.2% | 6.46ms | 37.3ms | 779 | 134 MiB |

Not subscribed: ntex, dusty, actix.

### unary-grpc · 256c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 3.24M | 0.3% | 3.97ms | 7.87ms | 648 | 70 MiB |
| akio-evloop | **3.25M** | 0.1% | 3.97ms | 5.58ms | 610 | 67 MiB |
| akio-uring | 3.24M | 0.1% | 3.98ms | 5.90ms | 603 | 77 MiB |
| aegon | 2.98M | 0.2% | 4.30ms | 5.32ms | 280 | 120 MiB |
| viltrum | 3.05M | 1.2% | 4.21ms | 5.65ms | 183 | 50 MiB |
| fib | 1.57M | 0.4% | 13.5ms | 45.9ms | 770 | 173 MiB |

Not subscribed: ntex, dusty, actix.

### unary-grpc · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 3.11M | 0.3% | 16.2ms | 20.9ms | 646 | 239 MiB |
| akio-evloop | 3.12M | 0.2% | 16.1ms | 20.7ms | 617 | 208 MiB |
| akio-uring | **3.12M** | 0.2% | 16.2ms | 26.3ms | 620 | 215 MiB |
| aegon | 2.90M | 0.6% | 17.3ms | 21.8ms | 277 | 215 MiB |
| viltrum | 2.99M | 0.3% | 17.0ms | 21.3ms | 199 | 160 MiB |
| fib | 1.38M | 0.9% | 61.1ms | 211.9ms | 763 | 620 MiB |

Not subscribed: ntex, dusty, actix.

### unary-grpc-tls · 256c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 3.14M | 0.1% | 4.09ms | 7.51ms | 632 | 76 MiB |
| akio-evloop | **3.15M** | 0.1% | 4.08ms | 6.88ms | 593 | 73 MiB |
| akio-uring | 3.14M | 0.1% | 4.09ms | 7.41ms | 586 | 82 MiB |
| aegon | 2.80M | 0.4% | 4.58ms | 5.20ms | 272 | 122 MiB |
| viltrum | 2.95M | 0.3% | 4.34ms | 4.93ms | 197 | 53 MiB |
| fib | 1.55M | 0.4% | 13.8ms | 46.5ms | 773 | 175 MiB |

Not subscribed: ntex, dusty, actix.

### unary-grpc-tls · 1024c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 2.97M | 0.2% | 16.7ms | 27.3ms | 636 | 263 MiB |
| akio-evloop | **2.99M** | 0.3% | 16.6ms | 23.5ms | 602 | 234 MiB |
| akio-uring | 2.96M | 0.1% | 16.8ms | 31.7ms | 600 | 260 MiB |
| aegon | 2.68M | 0.3% | 18.6ms | 36.5ms | 287 | 257 MiB |
| viltrum | 2.82M | 0.3% | 17.5ms | 19.5ms | 253 | 176 MiB |
| fib | 1.32M | 1.0% | 64.3ms | 209.4ms | 762 | 599 MiB |

Not subscribed: ntex, dusty, actix.

### echo-ws · 512c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.19M | 0.2% | 425µs | 569µs | 778 | 12 MiB |
| akio-evloop | 1.24M | 0.1% | 387µs | 800µs | 779 | 11 MiB |
| akio-uring | 1.38M | 0.1% | 370µs | 430µs | 767 | 17 MiB |
| aegon | **1.41M** | 0.0% | 361µs | 455µs | 762 | 87 MiB |
| viltrum | 1.33M | 0.2% | 348µs | 828µs | 771 | 12 MiB |
| dusty | 1.28M | 0.8% | 393µs | 542µs | 779 | 28 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 1.18M | 0.1% | 3.48ms | 3.78ms | 758 | 48 MiB |
| akio-evloop | 1.22M | 0.3% | 3.24ms | 6.47ms | 769 | 45 MiB |
| akio-uring | 1.34M | 0.0% | 3.04ms | 3.18ms | 748 | 62 MiB |
| aegon | **1.38M** | 0.1% | 2.98ms | 3.17ms | 760 | 152 MiB |
| viltrum | 1.30M | 0.1% | 3.03ms | 6.07ms | 749 | 43 MiB |
| dusty | 1.20M | 0.2% | 1.22ms | 23.9ms | 777 | 193 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws · 16384c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 977k | 0.1% | 16.7ms | 20.8ms | 757 | 170 MiB |
| akio-evloop | 1.01M | 0.5% | 16.2ms | 17.4ms | 774 | 165 MiB |
| akio-uring | 1.06M | 0.7% | 15.4ms | 17.1ms | 753 | 177 MiB |
| aegon | 1.09M | 0.3% | 14.9ms | 16.4ms | 730 | 371 MiB |
| viltrum | **1.12M** | 0.4% | 14.6ms | 15.3ms | 744 | 146 MiB |
| dusty | 1.02M | 0.5% | 1.42ms | 129.2ms | 786 | 755 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws-pipeline · 512c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 17.89M | 0.1% | 455µs | 614µs | 784 | 11 MiB |
| akio-evloop | 18.56M | 0.2% | 407µs | 852µs | 778 | 11 MiB |
| akio-uring | **20.30M** | 1.7% | 403µs | 466µs | 765 | 17 MiB |
| aegon | 20.18M | 0.1% | 408µs | 495µs | 770 | 87 MiB |
| viltrum | 19.19M | 0.0% | 396µs | 864µs | 779 | 12 MiB |
| dusty | 17.66M | 0.3% | 462µs | 611µs | 785 | 28 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws-pipeline · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 17.31M | 0.3% | 3.73ms | 4.29ms | 764 | 49 MiB |
| akio-evloop | 17.91M | 0.1% | 3.54ms | 7.10ms | 771 | 46 MiB |
| akio-uring | **19.47M** | 0.2% | 3.35ms | 3.59ms | 765 | 55 MiB |
| aegon | 19.28M | 0.1% | 3.39ms | 3.76ms | 760 | 152 MiB |
| viltrum | 18.58M | 0.5% | 3.41ms | 6.79ms | 767 | 42 MiB |
| dusty | 16.21M | 0.4% | 1.43ms | 24.8ms | 793 | 193 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws-pipeline · 16384c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 14.51M | 0.1% | 17.7ms | 21.9ms | 758 | 170 MiB |
| akio-evloop | 15.01M | 0.1% | 17.5ms | 18.3ms | 775 | 164 MiB |
| akio-uring | 15.91M | 1.9% | 16.4ms | 18.0ms | 742 | 177 MiB |
| aegon | 15.83M | 0.4% | 16.5ms | 17.6ms | 743 | 373 MiB |
| viltrum | **16.05M** | 1.0% | 16.5ms | 20.2ms | 731 | 144 MiB |
| dusty | 14.50M | 0.2% | 1.59ms | 129.5ms | 796 | 754 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws-limited · 512c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 788k | 0.9% | 547µs | 770µs | 754 | 23 MiB |
| akio-evloop | 803k | 0.1% | 512µs | 714µs | 750 | 20 MiB |
| akio-uring | 799k | 0.2% | 506µs | 865µs | 720 | 26 MiB |
| aegon | 798k | 0.7% | 508µs | 954µs | 682 | 94 MiB |
| viltrum | 803k | 0.9% | 515µs | 741µs | 733 | 17 MiB |
| dusty | **803k** | 0.3% | 516µs | 726µs | 767 | 38 MiB |

Not subscribed: ntex, actix, fib.

### echo-ws-limited · 4096c

| framework | req/s | ± | p50 | p99 | CPU % | Mem peak |
|---|---:|---:|---:|---:|---:|---:|
| akio-steal | 767k | 0.3% | 4.38ms | 6.32ms | 749 | 64 MiB |
| akio-evloop | 780k | 0.2% | 4.38ms | 5.36ms | 724 | 58 MiB |
| akio-uring | 774k | 0.1% | 3.94ms | 7.50ms | 704 | 69 MiB |
| aegon | 776k | 0.2% | 4.35ms | 6.50ms | 651 | 169 MiB |
| viltrum | **782k** | 1.4% | 4.15ms | 6.64ms | 712 | 50 MiB |
| dusty | 767k | 0.2% | 4.36ms | 5.40ms | 732 | 223 MiB |

Not subscribed: ntex, actix, fib.

## akio: work stealing vs event loops (epoll) vs event loops (io_uring)

| test | steal req/s | evloop req/s | uring req/s | steal / evloop | uring / evloop | per-round uring/evloop (range) | steal CPU% / µs/req | evloop CPU% / µs/req | uring CPU% / µs/req | steal Mem | evloop Mem | uring Mem | steal p99 | evloop p99 | uring p99 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline 4096c | 1.04M | 1.08M | 1.22M | 0.961 | 1.127 | 1.127 (1.124–1.128) | 787% | 773% | 765% | 52 | 49 | 60 | 4.76ms | 7.27ms | 3.56ms |
| limited-conn 4096c | 804k | 820k | 812k | 0.981 | 0.991 | 0.991 (0.988–0.995) | 758% | 745% | 705% | 60 | 54 | 65 | 6.87ms | 7.15ms | 7.42ms |
| json-comp 4096c | 324k | 329k | 347k | 0.986 | 1.056 | 1.057 (1.054–1.062) | 816% | 817% | 805% | 52 | 48 | 64 | 77.7ms | 32.9ms | 14.8ms |
| json-comp 16384c | 316k | 313k | 328k | 1.010 | 1.047 | 1.042 (1.042–1.052) | 792% | 802% | 798% | 111 | 133 | 191 | 580.3ms | 372.9ms | 63.2ms |
| json-tls 4096c | 430k | 431k | 427k | 0.997 | 0.990 | 0.997 (0.977–1.013) | 640% | 522% | 507% | 92 | 89 | 105 | – | – | – |
| static-tls 1024c | 318k | 324k | 321k | 0.984 | 0.992 | 0.991 (0.989–0.992) | 619% | 494% | 501% | 43 | 59 | 79 | – | – | – |
| latency-10k 1024c | 10.0k | 10.0k | 10.0k | cpu/req 1.130 | cpu/req 1.055 | 1.057 (1.029–1.061) | 10.64 µs | 9.42 µs | 9.94 µs | 14 | 14 | 19 | 61µs | 50µs | 50µs |
| async 16384c | 666k | 700k | 695k | 0.951 | 0.992 | 0.992 (0.990–0.995) | 677% | 635% | 551% | 166 | 128 | 138 | 37.2ms | 26.0ms | 25.4ms |
| baseline-h2 256c | 6.59M | 6.67M | 6.64M | 0.988 | 0.996 | 0.996 (0.996–0.999) | 700% | 663% | 639% | 17 | 15 | 21 | 5.68ms | 3.83ms | 3.30ms |
| baseline-h2 1024c | 6.34M | 6.43M | 6.39M | 0.986 | 0.994 | 0.998 (0.990–0.998) | 672% | 645% | 626% | 40 | 37 | 49 | 22.2ms | 16.6ms | 19.4ms |
| static-h2 256c | 764k | 762k | 766k | 1.003 | 1.006 | 1.006 (0.980–1.052) | 773% | 777% | 774% | 186 | 210 | 222 | 16.1ms | 19.8ms | 13.5ms |
| static-h2 1024c | 743k | 759k | 760k | 0.979 | 1.001 | 0.999 (0.995–1.002) | 770% | 767% | 767% | 523 | 500 | 426 | 59.1ms | 79.3ms | 49.0ms |
| baseline-h2c 256c | 7.06M | 7.02M | 7.00M | 1.005 | 0.997 | 0.996 (0.994–0.997) | 736% | 701% | 687% | 11 | 11 | 18 | 2.27ms | 2.98ms | 3.20ms |
| baseline-h2c 1024c | 6.80M | 6.84M | 6.83M | 0.994 | 0.999 | 0.998 (0.997–1.002) | 689% | 678% | 662% | 22 | 21 | 34 | 18.6ms | 15.7ms | 10.1ms |
| baseline-h2c 4096c | 6.20M | 6.20M | 6.23M | 1.000 | 1.006 | 1.006 (1.003–1.009) | 638% | 614% | 609% | 64 | 61 | 93 | 51.9ms | 50.2ms | 53.1ms |
| json-h2c 1024c | 1.91M | 1.91M | 1.93M | 1.002 | 1.015 | 1.015 (1.013–1.019) | 775% | 773% | 775% | 38 | 38 | 63 | 20.4ms | 27.7ms | 20.3ms |
| json-h2c 4096c | 1.86M | 1.86M | 1.87M | 1.005 | 1.006 | 1.006 (1.003–1.009) | 774% | 774% | 772% | 88 | 88 | 116 | 85.8ms | 94.9ms | 84.3ms |
| baseline-h3 64c | 2.05M | 2.05M | 2.05M | 1.001 | 1.000 | 1.000 (0.992–1.010) | 300% | 299% | 301% | 30 | 30 | 34 | 2.90ms | 2.64ms | 2.74ms |
| static-h3 64c | 407k | 407k | 405k | 0.999 | 0.996 | 0.996 (0.992–1.004) | 599% | 600% | 601% | 228 | 229 | 229 | 42.9ms | 42.0ms | 42.4ms |
| unary-grpc 256c | 3.24M | 3.25M | 3.24M | 0.998 | 0.996 | 0.998 (0.995–0.998) | 648% | 610% | 603% | 70 | 67 | 77 | 7.87ms | 5.58ms | 5.90ms |
| unary-grpc 1024c | 3.11M | 3.12M | 3.12M | 0.998 | 1.000 | 1.000 (0.997–1.001) | 646% | 617% | 620% | 239 | 208 | 215 | 20.9ms | 20.7ms | 26.3ms |
| unary-grpc-tls 256c | 3.14M | 3.15M | 3.14M | 0.999 | 0.997 | 0.997 (0.996–0.999) | 632% | 593% | 586% | 76 | 73 | 82 | 7.51ms | 6.88ms | 7.41ms |
| unary-grpc-tls 1024c | 2.97M | 2.99M | 2.96M | 0.995 | 0.991 | 0.991 (0.991–0.999) | 636% | 602% | 600% | 263 | 234 | 260 | 27.3ms | 23.5ms | 31.7ms |
| echo-ws 512c | 1.19M | 1.24M | 1.38M | 0.961 | 1.110 | 1.112 (1.109–1.112) | 778% | 779% | 767% | 12 | 11 | 17 | 569µs | 800µs | 430µs |
| echo-ws 4096c | 1.18M | 1.22M | 1.34M | 0.966 | 1.105 | 1.105 (1.104–1.109) | 758% | 769% | 748% | 48 | 45 | 62 | 3.78ms | 6.47ms | 3.18ms |
| echo-ws 16384c | 977k | 1.01M | 1.06M | 0.967 | 1.051 | 1.051 (1.048–1.052) | 757% | 774% | 753% | 170 | 165 | 177 | 20.8ms | 17.4ms | 17.1ms |
| echo-ws-pipeline 512c | 17.89M | 18.56M | 20.30M | 0.964 | 1.094 | 1.094 (1.066–1.099) | 784% | 778% | 765% | 11 | 11 | 17 | 614µs | 852µs | 466µs |
| echo-ws-pipeline 4096c | 17.31M | 17.91M | 19.47M | 0.967 | 1.087 | 1.090 (1.086–1.090) | 764% | 771% | 765% | 49 | 46 | 55 | 4.29ms | 7.10ms | 3.59ms |
| echo-ws-pipeline 16384c | 14.51M | 15.01M | 15.91M | 0.967 | 1.060 | 1.060 (1.052–1.094) | 758% | 775% | 742% | 170 | 164 | 177 | 21.9ms | 18.3ms | 18.0ms |
| echo-ws-limited 512c | 788k | 803k | 799k | 0.981 | 0.995 | 0.997 (0.994–0.997) | 754% | 750% | 720% | 23 | 20 | 26 | 770µs | 714µs | 865µs |
| echo-ws-limited 4096c | 767k | 780k | 774k | 0.983 | 0.992 | 0.993 (0.992–0.994) | 749% | 724% | 704% | 64 | 58 | 69 | 6.32ms | 5.36ms | 7.50ms |
