# Performance tuning

Measure before tuning. The numbers quoted here come from
[docs/BENCHMARKS.md](https://github.com/lesismal/akio/blob/main/docs/BENCHMARKS.md): one
Docker VM on a laptop-class Mac, loopback, 4 server threads. Treat them as direction, not as a
ranking. In that report `akio`'s TCP echo was in the same class as tokio and ahead of fib (ahead
of tokio at 512 connections, about 15% behind at 64 connections and at 16 KiB messages), UDP
echo was level with fib, and moving 5 ms of blocking work to the logical pool gave about 58× the
throughput of blocking inline. `tools/bench/run.sh` reproduces the runs; `tools/echo-bench` is the
load generator.

## 1. Keep the I/O threads free

Nothing else matters if callbacks block. Watch `akio_slow_callbacks_total` and
`akio_loop_callback_seconds_total`; lower `slow_callback_threshold` (to 1–10 ms) in staging to
find offenders; move blocking work to `spawn_blocking`, `Context::detach`, or your own threads.
See [Blocking work](concepts/blocking.md).

## 2. Threads

- TCP listeners of one backend and scheduling share one group of I/O threads,
  `EngineBuilder::io_threads(n)` (one per core by default, ADR-130). `Listener::threads(n)` and
  `Listener::dedicated()` give a listener a group of its own: isolation, at the price of more
  threads than cores when several are busy, and of each thread's stack and allocator heap
  (section 9). Set a thread count on the engine, not on every listener.
- Client-heavy services (proxies, gateways) should have `client_threads(n)` so upstream
  connections do not compete with accepted ones.
- The logical pool should match what the blocking work waits on (database connections, disk
  queue depth), not the core count.
- Load is balanced per connection. Few, very busy connections (a handful of HTTP/2 clients
  multiplexing everything) cannot use more threads than they have connections.
- On a machine with several NUMA nodes, `EngineBuilder::numa` (or `AKIO_NUMA=spread`, ADR-088)
  keeps each I/O thread on one node, or on the network interface's node
  (`NumaConfig::interface("eth0")`), with its CPUs (`per_cpu`: one CPU each) and the logical
  pool confined to them; `incoming_cpu` adds `SO_INCOMING_CPU` for interfaces whose interrupts
  are spread over those CPUs. With io_uring each thread's ring is created on its node, and with
  `sqpoll` the kernel polling thread is pinned to one of its CPUs (`ThreadPlacement::sq_thread_cpu`;
  prefer node-wide sets over `per_cpu` there, or the polling thread shares the loop's CPU). It is
  off by default; `Engine::numa_status()` shows the placement. On one node it neither helps nor
  hurts.

## 3. Backend choice

- **epoll** is the default for work stealing and the baseline (event loops default to io_uring on
  Linux, ADR-220; `.backend(Backend::Epoll)` or `AKIO_DEFAULT_BACKEND=epoll` keeps epoll). Reads are level-triggered from one scratch buffer
  per thread; writes go straight to the socket from whichever thread calls `send`.
- **io_uring** (Linux 5.19+) uses multishot accept/recv and a provided-buffer ring, so idle
  connections hold no read buffer, and returning a buffer is a memory write. What a loop's
  callbacks answer leaves as ring sends (`IORING_OP_SEND`, ADR-106) submitted with the loop's one
  `io_uring_enter` per batch, so a request costs no send system call of its own
  (`AKIO_URING_SENDS=write` goes back to `writev` for comparisons). It was 10–25% ahead
  of epoll when the server was the bottleneck (one server thread, 512 connections) and within a
  few percent, either way, when the client was. Try it for many-connection, server-bound
  workloads, measure, and keep the one that wins; per-listener choice lets you mix.
  `sqpoll` trades a busy kernel thread for fewer syscalls; it only pays off at sustained high
  load.
- Other io_uring features were measured on Linux 7.0 and left out, since none gained a clear 3%
  without losing elsewhere (see the benchmark report, "io_uring features evaluation"):
  registered files and a registered ring fd (in steady state the backend submits no entry per
  request beyond the responses' sends), `MSG_RING` wake-ups instead of the eventfd (−1.3% to
  +4.8% on `spawn_blocking` round trips, noise elsewhere), and `SEND_ZC`, which on loopback or veth always falls back to copying and was 12–27% slower from
  16 KiB up. Zero-copy sends are worth re-measuring only with a real NIC
  (`tools/bench/uring-eval.sh`).
- UDP always uses the readiness backend with `recvmmsg`/`sendmmsg`.

## 4. Buffers and writes

- `Config::read_buffer` (64 KiB) is per I/O thread, not per connection. Larger helps bulk
  transfers; it is also the most one `on_data` call sees. io_uring instead keeps a ring of 1024
  provided buffers of `min(read_buffer, 16 KiB)` per thread (16 MiB by default).
- Everything sent inside a callback leaves in one `writev`. From other threads, batch with
  `cork()` ... `flush()`, or build one buffer and `send_owned` it.
- Use `send_owned(Vec<u8>)` for buffers you already own (no copy when queueing) and
  `send_shared(SharedBuf)` / `PreparedMessage` / `Server::broadcast` to encode a broadcast once.
- `write_high_watermark` bounds memory per slow reader; raising it helps throughput to fast
  readers with large responses at the cost of memory.
- Static files above `max_cached_bytes` go out with `sendfile(2)` on plain TCP; keep the
  in-memory cache for small, hot files.

## 5. UDP: GSO, GRO, batching

- On Linux, receives use `recvmmsg`; the replies produced for a receive batch leave with
  `sendmmsg`, and equal-size runs to one peer as a single GSO send. In the UDP batching work this
  cut server CPU per datagram by 30–46% for bursts and raised 64-byte echo by about 19%.
- `Conn::send_segments` sends many datagrams in one call (akio-quic uses it).
- `Config::udp_gro` (on by default where the kernel supports it) lets bulk receivers of GSO
  traffic (QUIC downloads) take a whole GSO batch in one receive: QUIC bulk on loopback went from
  6.4 to 9.8 Gbit/s with it, and 64-byte UDP echo did not change measurably. It needs
  `read_buffer` >= 64 KiB; `AKIO_UDP_GRO=0` turns it off.
- `udp_max_peers` caps per-peer state under floods.

## 6. eBPF steering

`Accel::Ebpf` decides which I/O thread gets each new connection or UDP peer:

- `Steering::Cpu` keeps a flow on the thread matching the CPU that received its packets. Combine
  it with NIC RSS/RPS and `EbpfConfig::pin_threads` (thread `i` runs on the CPUs `c % n == i`)
  for cache locality.
- `Steering::Hash` (consistent hashing by source IP, or IP and port) keeps a client on the same
  thread across reconnects, useful for per-client caches.

Classic BPF works unprivileged; check `Engine::accel_status()` to see what was attached.

For proxies, `ProxyConfig::sockmap` splices tunnels in the kernel. In the
[benchmark](https://github.com/lesismal/akio/blob/main/docs/BENCHMARKS.md#ebpf-acceleration-toolsbenchebpfsh)
it doubled a SOCKS upload's throughput, at more CPU per byte over loopback.
`ebpf::xdp::RateLimiter` drops floods from a few sources before the network stack sees them.

## 7. TLS

TLS throughput was within noise of tokio-rustls in the report (TLS 1.3, 1 KiB records). Enable
session resumption (`ticketer`) to make reconnects cheap; offer `h2` in ALPN so HTTP clients
multiplex instead of opening more connections. Kernel TLS in software is off by default: on
x86_64 with VAES it was slower than akio-tls's own record layer, `sendfile` of large files
included ([measurements](https://github.com/lesismal/akio/blob/main/docs/BENCHMARKS.md#kernel-tls-ktls-evaluation)).
On a NIC with TLS offload (ConnectX-6 Dx and later), build with the `ktls` feature and set
`.ktls(Ktls::Hardware)`: the NIC then does the record crypto and `sendfile` stays zero-copy, and
hosts without such a NIC are unaffected ([TLS](protocols/tls.md#kernel-tls)).

## 8. Operating system

Usual Linux settings for many connections apply: raise the file descriptor limit (`ulimit -n`),
`net.core.somaxconn` to at least `Config::backlog`, and the local port range for clients making
many outbound connections. `max_connections` and `idle_timeout` keep the process within those
limits.

## 9. Resident memory

What an idle akio server keeps is mostly per thread, so the thread count multiplies it (ADR-210;
HttpArena's entry, 5 listeners on 8 CPUs, measured on gpu51):

- **The allocator's huge pages.** mimalloc 3 marks its heap for transparent huge pages
  (`allow_thp`, on by default). On a kernel with THP in `madvise` mode, every thread's first
  allocations then fault in whole 2 MiB pages: the entry's 42 threads held 76 MiB of huge pages
  for about 6 MiB of heap. `MIMALLOC_ALLOW_THP=0` (or `mi_option_set(mi_option_allow_thp, 0)`)
  took it from 87 to 17 MiB at 1024 connections and from 130 to 50 MiB at 4096, at the same
  throughput. Check `AnonHugePages` in `/proc/<pid>/smaps_rollup` against the heap you expect.
- **Threads.** Each group of its own (section 2) adds its threads' stacks and allocator heaps;
  sharing the TCP listeners' group took the entry from 42 threads to 18.
- **Read buffers.** `Config::read_buffer` (64 KiB) is per thread. Under work stealing a worker
  allocates it at its first read, so workers that never read keep none; event loops allocate it
  when the thread starts.
- **Socket buffers** belong to the kernel but count in a container's memory: about 15 MiB for
  4096 keep-alive connections on loopback. `tcp_rmem` / `tcp_wmem` bound them.
- What the allocator keeps after a burst stays after the load ends; akio does not ask the
  allocator to give memory back.

