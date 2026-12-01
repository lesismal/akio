# 性能调优

先测量，再调优。这里引用的数据来自
[docs/BENCHMARKS.zh-CN.md](https://github.com/lesismal/akio/blob/main/docs/BENCHMARKS.zh-CN.md)：
一台笔记本级 Mac 上的 Docker 虚拟机、回环网络、4 个服务端线程。把它们当作方向参考，而不是
排名。在那份报告中，akio 的 TCP echo 与 tokio 同一量级、领先 fib（512 连接时领先 tokio，
64 连接和 16 KiB 消息时落后约 15%），UDP echo 与 fib 持平，把 5 ms 的阻塞工作移到逻辑线程池
后吞吐量约为在 I/O 线程上阻塞时的 58 倍。`tools/bench/run.sh` 可以复现这些测试；
`tools/echo-bench` 是压测工具。

## 1. 保持 I/O 线程空闲

如果回调会阻塞，其他一切都无从谈起。关注 `akio_slow_callbacks_total` 和
`akio_loop_callback_seconds_total`；在预发布环境把 `slow_callback_threshold` 调低到
1–10 ms 来找出问题代码；把阻塞工作移到 `spawn_blocking`、`Context::detach` 或你自己的线程。
见[阻塞任务](concepts/blocking.md)。

## 2. 线程

- 同一后端、同一调度方式的 TCP listener 共用一组 I/O 线程，即 `EngineBuilder::io_threads(n)`
  （默认每核一个，ADR-130）。`Listener::threads(n)` 和 `Listener::dedicated()` 让 listener 独占一组
  线程：换来隔离，代价是几个 listener 同时繁忙时线程数超过核数，以及每个线程的栈和分配器堆
  （见第 9 节）。线程数设在 engine 上，不要给每个 listener 各设一遍。
- 以客户端连接为主的服务（代理、网关）应设置 `client_threads(n)`，让上游连接不与接入的连接
  争抢线程。
- 逻辑线程池应匹配阻塞任务所等待的资源（数据库连接数、磁盘队列深度），而不是核数。
- 负载按连接均衡。少数非常繁忙的连接（几个复用一切的 HTTP/2 客户端）能用到的线程数不会超过
  连接数。
- 在有多个 NUMA 节点的机器上，`EngineBuilder::numa`（或 `AKIO_NUMA=spread`，ADR-088）让每个 I/O 线程留在一个节点
  上，或网卡所在的节点上（`NumaConfig::interface("eth0")`），使用该节点的 CPU（`per_cpu`：每线程一个 CPU），逻辑池也
  限制在这些 CPU 上；`incoming_cpu` 为中断分布在这些 CPU 上的网卡加上 `SO_INCOMING_CPU`。默认关闭；
  `Engine::numa_status()` 显示放置结果。使用 io_uring 时每个线程的 ring 在其节点上创建，启用 `sqpoll` 时内核轮询线程
  绑定到它的一个 CPU 上（`ThreadPlacement::sq_thread_cpu`；此时宜用整节点集合而非 `per_cpu`，否则轮询线程与循环
  共用一个 CPU）。在单节点上它既无帮助也无损害。

## 3. 后端选择

- **epoll** 是 work stealing 的默认后端和基准（Linux 上事件循环默认使用 io_uring，ADR-220；
  `.backend(Backend::Epoll)` 或 `AKIO_DEFAULT_BACKEND=epoll` 保留 epoll）。读是水平触发的，每线程一个临时缓冲区；写由调用 `send` 的线程
  直接写 socket。
- **io_uring**（Linux 5.19+）使用 multishot accept/recv 和 provided-buffer ring，空闲连接不占
  读缓冲，归还缓冲区只是一次内存写。loop 回调的应答以环上发送（`IORING_OP_SEND`，ADR-106）发出，
  随 loop 每批的那一次 `io_uring_enter` 提交，所以请求本身不再花发送系统调用
  （`AKIO_URING_SENDS=write` 退回 `writev`，供对比）。在服务端是瓶颈时（单服务端线程、512 连接）它领先 epoll
  10–25%，客户端是瓶颈时两者相差几个百分点、互有胜负。对连接数多、服务端受限的负载可以试试，
  测量后保留更快的那个；按 listener 选择后端允许你混用。`sqpoll` 用一个忙碌的内核线程换取更少
  的系统调用，只在持续高负载下才划算。
- 其他 io_uring 特性已在 Linux 7.0 上测量过并未采用，因为没有一个能在不拖累其他场景的前提下
  明确提升 3%（见基准报告“io_uring 特性评估”）：注册文件与注册 ring fd（稳态下后端每个请求不提交
  除响应的发送外的任何条目）、用 `MSG_RING` 代替 eventfd 唤醒（`spawn_blocking`
  往返 −1.3% 到 +4.8%，其他场景只是噪声），以及 `SEND_ZC`：在回环或 veth 上
  总是退回到拷贝，从 16 KiB 起慢 12–27%。零拷贝发送只值得在真实网卡上重新测量
  （`tools/bench/uring-eval.sh`）。
- UDP 总是使用就绪通知后端加 `recvmmsg`/`sendmmsg`。

## 4. 缓冲区与写

- `Config::read_buffer`（64 KiB）是每个 I/O 线程一个，不是每个连接一个。更大的值有助于大块
  传输；它也是一次 `on_data` 能收到的最大字节数。io_uring 则在每个线程保留一个由 1024 个
  `min(read_buffer, 16 KiB)` 大小缓冲区组成的 ring（默认 16 MiB）。
- 在回调里发送的数据会合并成一次 `writev`。在其他线程上，用 `cork()` ... `flush()` 批量发送，
  或者拼好一个缓冲区再 `send_owned`。
- 已经拥有所有权的缓冲区用 `send_owned(Vec<u8>)`（排队时不复制）；广播用
  `send_shared(SharedBuf)` / `PreparedMessage` / `Server::broadcast`，只编码一次。
- `write_high_watermark` 限制每个慢读者占用的内存；调高它能提升对快读者发送大响应时的吞吐，
  代价是内存。
- 超过 `max_cached_bytes` 的静态文件在明文 TCP 上用 `sendfile(2)` 发送；内存缓存留给小而热的
  文件。

## 5. UDP：GSO、GRO 与批量

- Linux 上接收使用 `recvmmsg`；为一批接收产生的回复用 `sendmmsg` 发出，发往同一对端、长度相同
  的连续数据报合并成一次 GSO 发送。在 UDP 批量化的工作中，这让突发流量下每个数据报的服务端
  CPU 降低了 30–46%，64 字节 echo 提升约 19%。
- `Conn::send_segments` 一次调用发送多个数据报（akio-quic 使用它）。
- `Config::udp_gro`（在内核支持时默认开启）让接收 GSO 流量的大流量接收方（QUIC 下载）一次接收
  整批 GSO 数据：回环上的 QUIC 大流量因此从 6.4 提升到 9.8 Gbit/s，64 字节 UDP echo 没有可测的
  变化。它需要 `read_buffer` >= 64 KiB；`AKIO_UDP_GRO=0` 可关闭。
- `udp_max_peers` 在洪泛下限制每对端状态的数量。

## 6. eBPF 分流

`Accel::Ebpf` 决定每个新连接或新 UDP 对端交给哪个 I/O 线程：

- `Steering::Cpu` 让一个流留在与收到其数据包的 CPU 对应的线程上。配合网卡 RSS/RPS 和
  `EbpfConfig::pin_threads`（线程 `i` 运行在 `c % n == i` 的 CPU 上）可以获得缓存局部性。
- `Steering::Hash`（按源 IP，或源 IP 加端口做一致性哈希）让客户端在重连后仍落在同一线程，适合
  按客户端缓存的场景。

经典 BPF 不需要特权；用 `Engine::accel_status()` 查看实际挂载了什么。

代理可用 `ProxyConfig::sockmap` 在内核中拼接隧道。在
[基准测试](https://github.com/lesismal/akio/blob/main/docs/BENCHMARKS.zh-CN.md#ebpf-加速toolsbenchebpfsh)中，
它让 SOCKS 上传吞吐量翻倍，但走回环时每字节 CPU 更多。`ebpf::xdp::RateLimiter` 在协议栈看到包之前
丢弃来自少数源的洪泛。

## 7. TLS

在报告中，TLS 吞吐量与 tokio-rustls 的差距在噪声范围内（TLS 1.3，1 KiB 记录）。启用会话恢复
（`ticketer`）让重连更便宜；在 ALPN 中提供 `h2`，让 HTTP 客户端复用连接而不是开更多连接。
软件内核 TLS 默认关闭：在带 VAES 的 x86_64 上它比 akio-tls 自己的记录层慢，大文件的 `sendfile` 也不例外
（[测量结果](https://github.com/lesismal/akio/blob/main/docs/BENCHMARKS.zh-CN.md#内核-tlsktls评估)）。
在支持 TLS 卸载的网卡（ConnectX-6 Dx 及更新型号）上，启用 `ktls` feature 并设置
`.ktls(Ktls::Hardware)`：记录加解密由网卡完成，`sendfile` 保持零拷贝，没有这类网卡的主机不受影响
（[TLS](protocols/tls.md#内核-tls)）。

## 8. 操作系统

大量连接的常规 Linux 设置同样适用：调高文件描述符上限（`ulimit -n`），`net.core.somaxconn`
至少等于 `Config::backlog`，对发起大量出站连接的客户端调大本地端口范围。`max_connections` 和
`idle_timeout` 让进程保持在这些限制之内。

## 9. 常驻内存

空载的 akio 服务端占的内存大多按线程计，所以线程数会把它放大（ADR-210；HttpArena 条目，
8 个 CPU 上 5 个 listener，在 gpu51 上测）：

- **分配器的大页。** mimalloc 3 默认把堆标记为可用透明大页（`allow_thp`）。内核的 THP 是
  `madvise` 模式时，每个线程最初的几次分配都会整块换入 2 MiB 的页：条目的 42 个线程为大约
  6 MiB 的堆占了 76 MiB 大页。设 `MIMALLOC_ALLOW_THP=0`（或 `mi_option_set(mi_option_allow_thp, 0)`）
  后，1024 个连接时从 87 MiB 降到 17 MiB，4096 个连接时从 130 MiB 降到 50 MiB，吞吐不变。
  可以拿 `/proc/<pid>/smaps_rollup` 里的 `AnonHugePages` 和预期的堆大小对比。
- **线程。** 每个独占的线程组（第 2 节）都会多出这些线程的栈和分配器堆；TCP listener 改为共用
  一组后，条目从 42 个线程降到 18 个。
- **读缓冲。** `Config::read_buffer`（64 KiB）按线程分配。工作窃取模式下 worker 第一次读时才分配，
  从不读的 worker 不占；事件循环在线程启动时就分配。
- **socket 缓冲**属于内核，但计入容器的内存：回环上 4096 个 keep-alive 连接约 15 MiB。
  `tcp_rmem` / `tcp_wmem` 决定上限。
- 一阵负载过后分配器留下的内存，负载结束后仍然留着；akio 不会主动让分配器归还内存。

