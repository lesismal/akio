
### akio-wasm calls (ns)

| case | after | before |
|---|---:|---:|
| headers | 4,667 (±2%) | 5,186 (±2%) |
| pw-route | 17,193 (±4%) | 20,353 (±3%) |
| pw-pass | 10,420 (±2%) | 12,989 (±4%) |
| entry | 75 (±1%) | 75 (±2%) |
| loop | 5,549 (±4%) | 6,070 (±7%) |
| host | 22,371 (±2%) | 23,234 (±0%) |
| host-per-call | 17 (±1%) | 17 (±2%) |
| pool | 11,188 (±1%) | 11,883 (±1%) |
| pool-busy | 5,688 (±2%) | 6,220 (±2%) |

### akio-wasm load (ns)

| case | after | before |
|---|---:|---:|
| load-mod-headers | 42,132,285 (±0%) | 38,794,781 (±0%) |
| load-inst-headers | 3,054,311 (±1%) | 3,239,916 (±1%) |
| load-mod-routing | 25,484,903 (±0%) | 23,319,098 (±0%) |
| load-inst-routing | 1,413,355 (±2%) | 1,623,220 (±2%) |
| load-mod-sync | 1,885,029 (±0%) | 1,774,137 (±0%) |
| load-inst-sync | 15,125 (±2%) | 15,268 (±1%) |

### Ratios (after / before)

| suite | case | before median | after median | after / before | per-round range |
|---|---|---:|---:|---:|---|
| akio-wasm calls (ns) | headers | 5,186.0 | 4,667.0 | 0.900× | 0.874–0.938 |
| akio-wasm calls (ns) | pw-route | 20,353.0 | 17,193.0 | 0.845× | 0.824–0.865 |
| akio-wasm calls (ns) | pw-pass | 12,989.0 | 10,420.0 | 0.802× | 0.765–0.856 |
| akio-wasm calls (ns) | entry | 75.0 | 75.0 | 1.000× | 1.000–1.014 |
| akio-wasm calls (ns) | loop | 6,070.0 | 5,549.0 | 0.914× | 0.829–0.960 |
| akio-wasm calls (ns) | host | 23,234.0 | 22,371.0 | 0.963× | 0.951–0.984 |
| akio-wasm calls (ns) | host-per-call | 17.2 | 16.8 | 0.977× | 0.971–1.024 |
| akio-wasm calls (ns) | pool | 11,883.0 | 11,188.0 | 0.942× | 0.934–0.958 |
| akio-wasm calls (ns) | pool-busy | 6,220.0 | 5,688.0 | 0.914× | 0.883–0.937 |
| akio-wasm load (ns) | load-mod-headers | 38,794,781.0 | 42,132,285.0 | 1.086× | 1.081–1.088 |
| akio-wasm load (ns) | load-inst-headers | 3,239,916.0 | 3,054,311.0 | 0.943× | 0.939–0.955 |
| akio-wasm load (ns) | load-mod-routing | 23,319,098.0 | 25,484,903.0 | 1.093× | 1.084–1.097 |
| akio-wasm load (ns) | load-inst-routing | 1,623,220.0 | 1,413,355.0 | 0.871× | 0.841–0.907 |
| akio-wasm load (ns) | load-mod-sync | 1,774,137.0 | 1,885,029.0 | 1.063× | 1.060–1.069 |
| akio-wasm load (ns) | load-inst-sync | 15,268.0 | 15,125.0 | 0.991× | 0.977–1.021 |
