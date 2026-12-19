| case | tree | n | a median | b median | c median |
|---|---|---:|---:|---:|---:|
| socks-sockmap | base | 5 | 219.980 | 0.420 | 11.700 |
| socks-sockmap | cur | 5 | 219.550 | 0.430 | 11.700 |
| socks-userspace | base | 5 | 61.700 | 0.400 | 3.100 |
| socks-userspace | cur | 5 | 61.460 | 0.400 | 3.100 |
| steer-echo-cpu | base | 5 | 731183.000 | - | - |
| steer-echo-cpu | cur | 5 | 732481.000 | - | - |
| steer-echo-hash | base | 5 | 657199.000 | - | - |
| steer-echo-hash | cur | 5 | 692826.000 | - | - |
| steer-udp-hash | base | 5 | 954928.000 | - | - |
| steer-udp-hash | cur | 5 | 886798.000 | - | - |
| xdp-generic | base | 5 | 4.736 | 3.934 | 0.000 |
| xdp-generic | cur | 5 | 4.718 | 3.915 | 0.000 |
| xdp-native | base | 5 | 6.003 | 1.756 | 0.000 |
| xdp-native | cur | 5 | 5.966 | 1.759 | 0.000 |
| xdp-none | base | 5 | 3.993 | 0.000 | 1.497 |
| xdp-none | cur | 5 | 3.993 | 0.000 | 1.495 |

| case | paired a median (min-max) | paired b median (min-max) | paired c median (min-max) |
|---|---|---|---|
| socks-sockmap | 1.002 (0.983-1.003) | 1.000 (1.000-1.119) | 1.009 (1.000-1.103) |
| socks-userspace | 1.001 (0.996-1.003) | 1.000 (0.976-1.026) | 1.000 (0.968-1.033) |
| steer-echo-cpu | 1.004 (0.972-1.017) | - | - |
| steer-echo-hash | 1.069 (0.952-1.157) | - | - |
| steer-udp-hash | 0.941 (0.791-0.976) | - | - |
| xdp-generic | 0.996 (0.991-1.001) | 0.996 (0.989-1.000) | - |
| xdp-native | 0.994 (0.979-1.021) | 0.999 (0.994-1.006) | - |
| xdp-none | 0.999 (0.986-1.015) | - | 0.999 (0.994-1.005) |
