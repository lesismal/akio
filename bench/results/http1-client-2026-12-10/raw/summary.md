
### HTTP/1 client

| case | hyper | akio | reqwest |
|---|---:|---:|---:|
| GET /plaintext x 64 | 257,000 (±1%) | 306,078 (±1%) | 186,426 (±1%) |
| GET /plaintext x 8 | 254,182 (±0%) | 282,674 (±1%) | 180,329 (±1%) |

### HTTP/1 client CPU

| case | hyper | akio | reqwest |
|---|---:|---:|---:|
| GET /plaintext x 64 | 7,708 (±1%) | 6,524 (±1%) | 10,640 (±1%) |
| GET /plaintext x 8 | 7,851 (±0%) | 7,073 (±1%) | 11,008 (±1%) |
