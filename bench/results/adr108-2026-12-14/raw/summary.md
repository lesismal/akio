
### HTTP/1 client (ADR-108)

| case | hdr+idle | hdr+idle+cancel | none |
|---|---:|---:|---:|
| epoll 13B c=64 | 295,206 (±2%) | 288,730 (±2%) | 295,347 (±3%) |
| uring 13B c=64 | 312,483 (±6%) | 304,790 (±8%) | 316,318 (±2%) |
| epoll 65536B c=32 | 130,333 (±0%) |  | 130,647 (±0%) |

### HTTP/1 client (ADR-108) CPU

| case | hdr+idle | hdr+idle+cancel | none |
|---|---:|---:|---:|
| epoll 13B c=64 | 12,642 (±0%) | 12,796 (±0%) | 12,639 (±0%) |
| uring 13B c=64 | 11,509 (±2%) | 11,601 (±2%) | 11,472 (±0%) |
| epoll 65536B c=32 | 30,174 (±0%) |  | 30,240 (±1%) |

### HTTP/1 pipelined (ADR-108)

| case | on-gone | plain | write-timeout |
|---|---:|---:|---:|
| epoll 16x16 | 3,240,070 (±2%) | 3,767,261 (±1%) | 3,758,418 (±1%) |
| uring 16x16 | 3,480,785 (±2%) | 4,026,166 (±2%) | 4,007,107 (±3%) |

### HTTP/1 pipelined (ADR-108) CPU

| case | on-gone | plain | write-timeout |
|---|---:|---:|---:|
| epoll 16x16 | 1,208 (±2%) | 1,120 (±1%) | 1,121 (±1%) |
| uring 16x16 | 1,199 (±1%) | 1,116 (±2%) | 1,120 (±3%) |

### HTTP/1 streamed upload (ADR-108)

| case | buffered | streamed | streamed-on-gone |
|---|---:|---:|---:|
| epoll 64B | 233,040 (±1%) | 231,949 (±1%) | 229,913 (±1%) |
| epoll 65536B | 153,936 (±2%) | 161,496 (±4%) | 170,951 (±1%) |

### HTTP/1 streamed upload (ADR-108) CPU

| case | buffered | streamed | streamed-on-gone |
|---|---:|---:|---:|
| epoll 64B | 20,098 (±1%) | 20,087 (±2%) | 20,207 (±1%) |
| epoll 65536B | 46,079 (±0%) | 45,114 (±1%) | 44,911 (±1%) |

### HTTP/2 h2c (ADR-108)

| case | on-gone | plain |
|---|---:|---:|
| epoll c=64 | 329,641 (±1%) | 329,900 (±1%) |

### HTTP/2 h2c (ADR-108) CPU

| case | on-gone | plain |
|---|---:|---:|
| epoll c=64 | 11,269 (±10%) | 11,279 (±11%) |

### HTTP/3 (ADR-108)

| case | on-gone | plain |
|---|---:|---:|
| c=64 | 794,183 (±1%) | 834,048 (±0%) |
