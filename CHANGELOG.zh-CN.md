# 变更日志

[English](CHANGELOG.md)

akio 的所有重要变更都记录在这里。格式遵循
[Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，akio 从 1.0.0 起遵循
[语义化版本](https://semver.org/lang/zh-CN/)，具体定义见
[docs/api-stability.zh-CN.md](docs/api-stability.zh-CN.md)。弃用遵循
[docs/deprecation.zh-CN.md](docs/deprecation.zh-CN.md)。workspace 中所有 crate 共用一个版本号。

## [Unreleased]

## [1.1.1] - 2026-12-30

### 修复

- **akio-epoll、akio-uring**：修复 `LoopShared::take_into` 在 `has_cmds` 为 `false`
  提前返回时未清理 `wake_pending` 的 lost-wakeup 竞态，并与 `post`/`post_if_running`
  以 `SeqCst` 配对，避免跨线程唤醒被永久卡住导致请求超时。

## [1.1.0] - 2026-12-29

### 新增

- **akio-sys、akio-core、akio-epoll、akio-uring、akio**：新增
  `Listener::send_buffer`、`Listener::recv_buffer` 与 `Listener::tcp_user_timeout`
  （底层由 `akio_sys::listen_with_options` 与 `akio_sys::set_tcp_user_timeout` 支持），
  使启用 `SO_REUSEPORT` 的每循环监听套接字可直接配置收发缓冲区与 `TCP_USER_TIMEOUT`，
  无需再退回单描述符 `Listener::tcp_from_std`。
- **akio-http**：新增 `HttpConfig::max_chunks` 以限制单个 HTTP/1 分块请求体的非零分块总数
  （超限返回 `413` / 投递 `BodyEvent::TooLarge`），新增 `H2Config::reset_burst` 与
  `H2Config::reset_rate` 以令牌桶方式对 HTTP/2 流重置进行限速（超限回复
  `GOAWAY ENHANCE_YOUR_CALM`），并公开 `Response::body_bytes` 与 `Response::set_body`
  用于读取或替换内存响应体（同步清理已绑定的 `SharedBuf` / `FileBody`）。

### 性能优化

- **akio-uring**：在启用 `COOP_TASKRUN`/`DEFER_TASKRUN` 时一并开启
  `IORING_SETUP_TASKRUN_FLAG`，并新增零超时非阻塞轮询 `submit_and_poll()`，使延迟接收
  task work 在分批定时器回调之间立即执行（`async-8k` `/delay/10` 吞吐 `+34.8%`，
  p50 `16.2ms -> 12.2ms`，p99 `17.8ms -> 13.8ms`）；对单 CQE 批自适应走 `uncork_flush()`
  直写以避免轻中载下的二次 `io_uring_enter` 与 2 次连接锁（`lat-10k` CPU `-8.0%`、
  `lat-250k` CPU `-4.3%`），将提供缓冲计数合并到单遍 CQE 遍历中，并在 `akio-uring` 与
  `akio-epoll` 中加入无锁 `has_cmds` 快路径及复用 `clock_tick()` 跳过无到期定时器的扫描。
- **akio-core**：将循环定时器时间轮粒度提升至 `250 µs` 并返回纳秒级精确 `next_wait()`、
  新增分批触发 `fire_budget()`；将 `Telemetry` 无连接上限快路径拆分为 64 个缓存行对齐分片。
- **akio-epoll**：为 work-stealing 的 `Shard`、`Driver`、`TableShard`、`Hub::waiters`
  及池级热点原子变量增加 128 字节对齐；限制并发空闲自旋线程数（`(n / 2).clamp(1, 4)`）
  并按 worker 数缩放默认自旋轮数（`(64 / n).clamp(2, 16)`）；复用 `steal_buf` 消除每次
  窃取的 `VecDeque` 堆分配；用 `AtomicUsize` 快路径替代每次 `hub_wait` 的 3 次全局锁；
  在 `akio-epoll` 与 `akio-uring` 中将连接 ID 分配改为线程局部 4096 批量预分配。
- **akio-http**：在 `DeadlineRegistry::register` 中以 `Relaxed` 读前置守卫 `fetch_min`，
  并将分片扩至 64 个 128 字节对齐分片且在注册时做 O(1) 尾部清理；用字节循环重写
  `Request::query_param`；在 `Detached::respond` 中复用 `ReqCell` 与 `Request` 缓冲。

### 修复

- **akio-quic**：对 `CRYPTO` 帧的偏移跨度执行 `MAX_CRYPTO_BUFFER` 上限检查
  （`CRYPTO_BUFFER_EXCEEDED`，RFC 9000 §7.5），并校验超过 `2^60` 的 `STREAMS_BLOCKED`
  （`STREAM_LIMIT_ERROR`，RFC 9000 §19.14）。
- **akio-h3**：在控制流上严格校验 `MAX_PUSH_ID`、`CANCEL_PUSH` 与 `GOAWAY` 帧的负载长度及
  单调性/合法范围（`H3_FRAME_ERROR` / `H3_ID_ERROR`，RFC 9114 §5.2、§7.1、§7.2.3、§7.2.7），
  修复在 `HEADERS` 之前收到空或提前的 `DATA` 帧未返回 `H3_FRAME_UNEXPECTED` 的问题
  （RFC 9114 §4.1），并对缺失/空必填伪头（含 `http`/`https` 请求缺少 `:authority`/`Host`）
  立即返回 `H3_MESSAGE_ERROR`（RFC 9114 §4.3.1），`h3spec` 达成 85/85 全通过。
- **akio-http**：将不带 `ACK` 的 HTTP/2 `PING` 帧计入 `H2Config::max_control_frames`
  预算（抵御 CVE-2019-9512 `ping-flood`），在 HTTP/1.1 分块解码器中限制单请求体极小分块数量
  （`< 64 B` 上限 1024 个，抵御 `tiny-chunk-flood`），并直接拒绝含 `@`、`/`、`,` 或空白字符
  的非法 `Host` 头（返回 `400`）。
- **akio-ws**：当对端 `Ping` 触发的自动 `Pong` 回复遇到 `Error::Overloaded` 时立即中止连接，
  防止不读取响应的 `ws-pong-flood` 对端持续占满发送队列。

## [1.0.0] - 2026-12-24

### 安全与抗压：HttpArena 43/43 抗压加固

- **akio-core、akio-http、akio-h3**：静态文件缓存（`Files`）在 HTTP/1.1、HTTP/2 与
  HTTP/3 路径改为基于引用计数共享缓冲（`SharedBuf`）零拷贝发送，消除每连接复制整份静态文件
  导致的慢读内存放大（修复 32,768 连接 `slow-read` OOM）。
- **akio-http（HTTP/2）**：在 `h2` 滞留发送路径增加进程级全局滞留预算（`128 MiB`）与
  零窗口单连接挂起上限（`64 KiB`），当对端将 `INITIAL_WINDOW_SIZE` 置零并持续开启新流
  （CVE-2019-9517 `window-stall`）时立即回复 `GOAWAY(ENHANCE_YOUR_CALM)` 并清空滞留流，
  零影响正常快路径。
- **akio-ws**：将 `permessage-deflate` 的 `Inflater`/`Deflater` 改为按需惰性分配，将
  inflate 初始预分配上限收敛至 `64 KiB`，新增单消息最大分片数上限（`4096`）以及进程级
  未完成分片/解压组装缓冲上限（`128 MiB`），修复 `ws-fragment-bomb` 与 `ws-deflate-bomb`
  OOM。已在 `akio-core`、`akio-http`、`akio-ws` 补充对应回归测试。

### 安全：高危审计问题修复（M14-T04）

- **akio-bittorrent、akio-brotli、akio-grpc、akio-media、akio-protobuf、akio-regex、
  akio-rtp、akio-socks、akio-tls、akio-turn、akio-wasm、akio-webdav、akio-webrtc、akio-core**：
  对不可信元数据、捕获矩阵、压缩容器、采样、帧、连接和流状态设置上限；拒绝缺失或伪造的
  协议授权状态；WebDAV versioning 展开有界，文件下载强制 attachment 并带 `nosniff`。
  新增默认上限包括 `akio_bittorrent` piece 数、web-seed piece、`akio_media` MP4 总采样、
  `akio_wasm` 总表元素和 brotli 容器 chunk。补充了改动上限和授权检查的回归测试，
  `cargo test --workspace` 通过。
- **akio-dpdk、akio-media、akio-webdav**：执行 DPDK TCP `write_timeout`，ICMPv6 Packet Too
  Big 在校验在途 TCP 状态后才更新 PMTU；RTSP 拒绝或过期的授权会拆除已建立的会话并限制
  媒体保活；WebDAV versioning 操作要求逐资源 ACL，`expand-property` 有界，下载强制
  attachment 并带 `nosniff`，`LocalFs` 拒绝大小写/Unicode 别名。

### 安全：低危审计问题修复（M14-T05）

- **akio-bittorrent、akio-http、akio-media、akio-tls、akio-dtls、akio-webdav、akio-webrtc、
  akio-x509、akio-core、akio-kcp、akio-quic、akio-rtp、akio-socks、akio-sys、akio-turn、
  akio-ws、akio-wasm 及其他 workspace crate**：完成全部 122 条低危问题：隐藏 Debug
  输出中的密钥材料；限制 tracker、LSD、指标、遥测、TLS/DTLS、HTTP/2/3、WebRTC、
  RTSP/SRT/WHIP 和 WebDAV 状态；执行 WebDAV 逐资源授权、锁和响应上限；加固解析器、
  帧、时间戳和 RSA 算术；拒绝畸形 protobuf import 路径；把 CI 和文档资源固定到已验证
  版本。补充了相应回归测试，`cargo test --workspace` 通过。

### 安全：中危审计问题修复（M14-T06）

- **workspace**：完成全部 158 条中危问题：限制 BitTorrent tracker、peer/DHT 路由，
  HTTP/2/3 流与响应状态，WebRTC/ICE/QUIC/SCTP 状态，TLS、DTLS 与 TURN/SOCKS 握手，
  WebDAV ACL 顺序、锁、SEARCH 与版本存储，protobuf 递归，Wasm fuel，zstd/brotli/解析器
  分配，以及 regex/ARPc 工作量。加固数值路径、默认地址策略和 CI action 固定。安全默认值
  更严格：RTSP Basic 认证与 WebDAV PROXY 协议信任需要显式开启，非全局 BitTorrent
  tracker/peer 需要显式过滤器。补充了回归测试，`cargo test --workspace` 通过。

### 安全：变体扩展高危漏洞与遗留项修复（M14-T07）

- **akio-tls、akio-webrtc、akio-dtls、akio-media、akio-webdav、akio-quic、akio-wasm、
  akio-protobuf-build、akio-rs、akio-lz4、akio-snappy、akio-sys**：修复 2026-12-20 变体
  扩展新增的全部 7 条高危漏洞，以及 `X-5e87ec0411` 和 4 条已收口候选（`C-1-v124`、
  `C-2-v124`、`C-1-v138`、`C-5-v007`）：TURN-over-DTLS 现强制执行 CRL 并在不支持的 OCSP
  策略下 fail-closed；已连接 DTLS 1.2 会话静默丢弃未认证的超大/畸形 epoch-0 记录；
  AMF0/AMF3 解码限制总解码值数量（`65,536`）；MP4 `SampleIndex` 改用 64-sample 块前缀和
  实现 O(1) 区间偏移；WebDAV 版本 GET 与大范围响应统一附加 `nosniff`、`attachment` 和
  `sandbox` 响应头；QUIC 限制非在途发送表上限（`64`）并在稀疏包号间隙自动切至 `BTreeMap`
  同时限制回收池；Wasm `table.grow` 改为 `checked_add` 且先扣 fuel 再 `try_reserve`；
  `akio-protobuf-build` 拒绝 import/输入路径控制字符并对生成注释行做转义；DNS 查询按主机
  上限 `64` 条地址并以 O(n) 去重；`akio-lz4` 与 `akio-snappy` 将非受信头初始预分配限制在
  64 KiB；`akio-sys` 补充 `IcmpReport::dest` 信任边界文档。均补充回归测试。

### 安全：变体扩展中危漏洞修复（M14-T08）

- **workspace**：分拣并修复 2026-12-20 变体扩展新增的全部 128 条中危漏洞（107 条新修复并
  补回归测试，21 条已在 `main` 覆盖）：加固 WebDAV ACL/锁续期、`checkout-set`、
  `principal-property-search`、死属性/版本历史/标签/基线/活动上限及 O(1) XML 属性与命名
  空间解析；限制 BitTorrent DHT 路由候选/ID 绑定、半开握手、块层 hash 请求上传配额、uTP
  快重传上限与 web-seed 同源重定向；限制 HTTP/3 连接待发字节、HTTP/2 客户端推送流保留与
  O(n) 帧解析、HTTP/1 1xx 中间响应、带客户端证书的跨域重定向、流水线升级、`FileServer::hide`
  规范化及 `/debug/akio/conns` 并发；加固 WebRTC SDP FEC/RED 协商、plain/TCP/mDNS 目标地址
  过滤、暂定 DTLS 锁存清理、DTLS 1.2/1.3 epoch-0 记录、TURN IPv4 嵌入 IPv6 前缀与 Send
  indication 长度、SCTP 接收流与重配置状态及 RTP AV1/FEC 上限；限制 HLS LL-HLS 分片、FLV
  待处理队列、H.265 `hvcC` NALU、SRT 载荷长度、RTSP Basic 显式开启与 Content-Length/头校验、
  SDP 行注入、WHIP 锁粒度、brotli 元数据与共享字典缓存、protobuf 反射索引与解码预算、X.509
  `certificatePolicies`、TLS 待写缓冲、Wasm 总元素上限与 WASI fuel/订阅数、deflate/LZ4 懒分配、
  SOCKS/DNS 解析超时上限与回调 panic 隔离、`akio-uring` 拨号回调隔离，并固定 Docker/CI 镜像
  （`rust:1`、`coturn`、`cargo-fuzz`）及 `persist-credentials: false`。

### 安全：变体扩展低危漏洞修复（M14-T09）

- **workspace**：分拣并修复 2026-12-20 变体扩展新增的全部 41 条低危漏洞（32 条新修复并补
  回归测试，8 条已在 `main` 覆盖，1 项基础设施固定）：限制 BitTorrent web-seed URL 列表
  （`MAX_WEB_SEEDS`）、DTLS key-share 组、SOCKS UDP ASSOCIATE 中继套接字与空闲刷新时机、
  HTTP/1 Content-Length 预分配、H2 客户端拨号/WebSocket 等待保留与 PUSH_PROMISE `:path`
  校验、`/debug/akio` Bearer token 限速、ICE candidate 主机名校验、WebRTC NACK 重发门控与
  单遍 extmap 去重、WebSocket 代理 1xx 处理、WebDAV Basic 认证限速、集合列举与
  version-tree REPORT 上限、ACL 隐藏的 checkout/binding/expand-property 过滤、活动删除
  引用检查及工作区冲突的原子绑定；限制 H.264 AVCC/Annex-B NAL 分割器、AV1 起始码扫描、
  AAC ADTS 帧、X.509 DER `Name` 尺寸、deflate Huffman 表构建、Wasm 批量指令 fuel 分块、
  zstd Huffman 流校验与 tracker passkey 钩子；Autobahn 与 h2spec CI 镜像按摘要固定；
  `rust-toolchain.toml` 固定到确切版本 `1.98.0`，Pages workflow 的 `dtolnay/rust-toolchain`
  action 固定到提交 SHA。配套修复：按 M14-T08 的中间响应上限更新过期的 `client_limits`
  断言，为新的活动校验调整 WebDAV `round_trip` 测试顺序，移除 `akio-rtp` 中两处不再需要
  的 `into_iter()`，并为 `akio-sys/net.rs` 与 `conn-hook-bench` 示例补齐缺失的
  `// SAFETY:` 注释（`clippy::undocumented_unsafe_blocks` deny）。全程补充回归测试，受影响
  crate 的 `cargo test` 与 clippy 通过。

### 安全：递归变体搜索中危与低危问题修复（M14-T12、M14-T13）

- **akio-webdav、akio-protobuf、akio-uring、akio-snappy、akio-sctp、akio-ws、akio-h3、
  akio-bittorrent、akio-brotli**：完成 2026-12-22 递归变体搜索确认的全部 27 条问题
  （7 条中危、20 条低危）：WebDAV `PROPPATCH` 在存储锁内执行单资源属性上限并限制每请求
  操作数（`MAX_PROPPATCH_OPS`）；版本 comment 设上限并计入保留字节预算；protobuf JSON 与
  文本格式解析限制每次解析物化的值数量（`MAX_PARSE_VALUES`，与二进制解码器一致）；
  io_uring 在 accept 过滤器前把 IPv4-mapped peer 规范化为纯 IPv4（与其他后端一致）；
  Snappy 慢路径按已产出数据成比例地预零填充；SCTP 逐个处理 Outgoing SSN Reset 请求；
  SOCKS GSS 握手以单次 drain 消费打包的 wrapped 消息；WebSocket 与 HTTP/3 客户端从
  无 body 的 upgrade/extended-CONNECT 请求中剥离调用方提供的 body 框架头；brotli 元数据
  字段值计入容器上限；H3 客户端限制握手期间排队的请求数（`MAX_QUEUED`，新增
  `H3Error::TooManyQueued`）并给排队的上传设截止时间；BitTorrent 仅在来源主机相同时才
  替换断言 id 与现有 peer 相同的连接。CI 工具版本固定，interop、OTel 与 sanitizers 套件
  的全部可变容器镜像按摘要固定。全程补充回归测试，受影响 crate 的测试与 clippy 通过。

### 打包：引擎以 `akio-rs` 发布

- **akio-rs**：引擎的 crates.io 包名是 `akio-rs`；库名仍为 `akio`，所以 `use akio::...` 不变。
  所有 workspace crate 以 `1.0.0` 一起发布，彼此依赖使用精确的 `=1.0.0` 版本。

### 性能：KCP 带 FEC 的大块传输不再丢包，领先 kcp-go（M15-T56）

- **akio-kcp**：在 `gpu51` 的 `quiet.sh` 下同轮测量（3 轮轮换，`main` `dd1bf4fcfc` 对
  `394378cfd` 对 kcp-go v5.7.4；大块 512 MB、16 KiB 消息，回显 5 秒、64 B × 64 在途）：
  **aes+FEC 10/3 1,164 → 2,372 Mbit/s**（main 的 2.038×、kcp-go 的 1.455×），CPU **9.06 →
  5.86 ms/MB**，`RcvbufErrors` **16,008 → 0**，重传 **212,130 → 0**；**none+FEC 10/3 2,137 →
  4,119 Mbit/s**（main 的 1.927×、kcp-go 的 1.852×），CPU **5.04 → 3.63 ms/MB**，
  `RcvbufErrors` **11,212 → 0**，重传 **152,485 → 0**。plain 大块 0.997×、plain 回显 0.989×
  （均持平）；其余大块与所有回显格都提高（FEC 回显 +8–13%；候选在全部十格超过 kcp-go）。
  改动：RS 编码/重建使用 64 KiB GF(2^8) 乘法表；四个可复用 FEC 解码器槽保留分片缓冲并用存在
  位图；原地裁掉 crypt 头、带 CRC 校验的 `none` 数据报直接借用；每线程 1 KiB OS nonce 批
  （按 pid 防 fork 复用）；只对 FEC、处理器回调以外、至少 8 个数据报的 flush 做 cork 批量并
  保留接收批次 cork。公共 API、依赖和线格式均未改；kcp-go v5 互通的六种加密/FEC 组合双向和
  每 7 个丢 1 个的中继全部通过。报告：`bench/results/kcp-fec-2026-12-19/report.md`。

### 性能：eBPF 加速调优（M15-T19）

- **akio-ebpf**：在 `gpu51` `quiet.sh` 下（`2026-12-19 13:12:31-13:16:42 +08:00`；base
  `dd1bf4fcf` 对 cur `ee9035b81`，5 轮交替，80 行，0 失败；
  `bench/results/ebpf-2026-12-19/report.md`）调优手写 eBPF 程序。`Steering::Hash` 直接从
  `sk_reuseport_md.data` 读端口字、IPv4 源地址只读 4 字节；非共享层通过直接 map value 指针
  读取 slot 表，不再调用 `bpf_map_lookup_elem`；CPU steering 在线程数为 2 的幂时用 AND，
  relay verdict 去掉死分支，XDP cap/cost 用单条立即数。`bpf_stats_enabled=1`（两轮累加
  `run_time_ns/run_cnt`）：`akio_steer_hash` **123.02 → 102.87 ns/次（−16.4%）**；
  `akio_steer_cpu` 62.20→62.15、`akio_relay` 114.33→112.55（−1.6%）、`akio_xdp_limit`
  130.04→130.41。端到端对照持平：TCP echo CPU steering 1.004（0.972–1.017）、SOCKS sockmap
  1.002、XDP native/generic 0.994/0.996；hash steering 的 TCP/UDP 端到端随每次运行的临时端口
  哈希放置变化（0.952–1.157 / 0.791–0.976），不作为效果指标。公开 API 不变。DEV-PLAN 行 是/是。

### 性能：事件循环内存优化后续（M15-T55，ADR-233）

- **akio-epoll、akio-uring、akio-http**：将 `LoopConn` / `Slot` 在 `akio-epoll` 上从 136 缩至
  **64 字节**（精确 1 条缓存行）、在 `akio-uring` 上从 160 缩至 **80 字节**（4 字节 `QHint`、
  压缩 `flags: u16` / `lid: u16`、移除 `LoopConn` 内 `acceptor`、将冷定时器/空闲规则/`held_in`
  迁至标志位保护的侧 `IdMap`、`akio-uring` `refresh` 改用栈上 `[Option<Sqe>; 2]`）；将
  `akio-uring` Linux 6.12+ 增量预留缓冲下限（`IOU_PBUF_RING_INC`）从 64 降至 **16**
  （`LIVE_MIN_INC`，每循环 256 KiB 留在 L2 内）；将 `akio-http` crate 内部 `Params` 从 136 缩至
  **56 字节**、`Ranges` 从 80 缩至 **40 字节** —— 零公共 API 破坏性变更。`gpu51` 同轮 A/B
  （`c2e27e561` 对 `3b8106007`，120/120 行，118 行干净，2 行 `CONTENDED` 排除，0 行
  `CONTENDED_lost`，0 错误）：`io_uring` `RssAnon` 在 `async-8k` 上 **−7.88 MiB（−31.3%）**、
  `baseline`/`pipelined`/`params` 上 **−6.00 至 −6.02 MiB（−56.9% 至 −59.3%）**、`idle-16k` 上
  **−1.72 MiB（−7.8%）**；`epoll` `RssAnon` 在 `idle-16k` 上 **−2.24 MiB（−11.3%）**、`async-8k`
  上 **−1.75 MiB（−10.1%）**；流水线 ×16 吞吐 `io_uring` **+2.2%**（`9.84M → 10.06M req/s`）、
  `epoll` **+2.0%**（`9.19M → 9.37M req/s`），`epoll` 64 KiB 大包 **+1.4%**，无任何退化。报告在
  `bench/results/event-loop-memory-2026-12-17/report.md`。

### 基准与优化：LZ4 与 Snappy 编解码（Kafka、Pulsar）（M15-T48）

- **akio-lz4、akio-snappy、tools/codec-bench**：在安静主机（`gpu51`）上一个 `quiet.sh` 窗口
  （`2026-12-18 00:25:15-00:40:05 +08:00` / `2026-12-17 16:23:53-16:40:21 UTC`）测量，base
  `c2e27e561`（`main` 未改动原 crate）对 cur `b55f1e509`（提交 `84a102099`、`2c38994a0` 与
  `91b92e16b`），并在 `tools/codec-bench` 中对比 C `liblz4`（`lz4-sys` 1.11 / 1.10.0）、安全模式
  `lz4_flex` 0.11.7（`safe-encode` + `safe-decode` + `frame`）与 `snap` 1.1.2，测试
  `kafka-16k.json`、`kafka-64k.json`、`kafka-1m.json` 与 `silesia.tar`（`211,957,760` B）；
  CPU 2-9，7 轮轮换，896/896 行，0 失败/零速率/错误，0 重试，57 行 CONTENDED 已排除（`839` 行干净，
  每格干净 n 5-7），0 行 CONTENDED_lost，干净行 `other` 0.0-50.0 ms/s、非负 `strata` 0.0-4.6 ms/s。
  安全 Rust 优化（保持 `#![forbid(unsafe_code)]`、零依赖、公开 API 与压缩字节数与 base 完全一致）：
  `akio-lz4`（`WILD=32` 预清零边界 `Out` 窗口、局部游标/切片并钳制至 `buf.len().min(limit)` 的
  16/18 B 拷贝、`<=64 KiB` 栈上 `[u16; 4096]` + `LZ4_SCRATCH`、`>64 KiB` `LZ4_U32_TABLE` + `8 KiB`
  栈缓冲及有界 `write_short_seq`）压缩提升 `+2.9-11.5%`（`635.7-1,733.1` MB/s）、参考流解压提升
  `+39.9-59.0%`（`1,468.2-4,431.3` MB/s），16/64 KiB 帧编码快于 `lz4_flex::frame`
  `1.695-1.764×`、解码快 `2.405-3.401×`，相对 C `liblz4` 压缩体积在 `-0.12%` 到 `+2.51%` 之间、
  编码达 `0.747-0.893×`、解码 `0.332-0.775×`；`akio-snappy`（受限几何扩容 `Out` 消除 xerial
  `reserve_exact` 二次扩容、`COPY_TABLE`、16 B 拷贝、自适应 `table_log_for` 8..=14 与
  `SNAPPY_SCRATCH`）压缩体积与 `snap` 逐字节一致，编码提升 `+16.7-27.1%`（`640.2-1,356.5` MB/s，
  达 `snap` `0.724-0.879×`）、参考流解压提升 `+48.0-85.9%`（`1,144.0-3,946.5` MB/s，达 `snap`
  `0.790-0.874×`）。优化：已核查，不再有下一轮。报告：[report](bench/results/lz4-snappy-2026-12-17/report.md)。

### 基准：HTTP/1 响应直接编码进发送队列（M15-T54）

- **akio-http、akio-core**：在 `gpu51` `quiet.sh` 下（本地 `2026-12-17 18:54:09–19:04:29` / UTC
  `10:54:09–11:04:29`）实测 `HttpConfig::encode_into_send_queue`（ADR-223），同次对比 `off`/`on`
  与 `base`（`c2e27e561`，`main`）对候选 Prototype 2A（`0ec9d7d50`：`send_encoded` 单点单态化、
  精确 `plain_hint`、`encode_plain` 200 快路径 + `DateCache::end_line`、`#[inline]`
  `ResponseSlot`），共 7 轮 × 28 行 = `196` 行（`5` 行 `CONTENDED` 排除，`191` 行干净，`0` 行
  `CONTENDED_lost`，`0` 错误）。`c2e27e561` 上 `on` 对 `off` 在进程内减少约 `14.5 ns/请求`
  （`inproc-plain` `188.2 → 173.7 ns/请求`，`1.084×` / CPU `-7.8%`），提升回环 `h2load --h1`
  流水线吞吐（`io_uring` `1.027×` / CPU `-2.5%`、工作窃取 `1.018×` / 同轮 `1.024×` / CPU
  `-2.7%`、`epoll` `/plaintext` `1.014×`、`epoll` `/hdr` `1.015×`），keep-alive 持平
  （`1.001×`）。候选 Prototype 2A 在回环 `h2load` 上仅变化 `0.995–1.016×`，并导致
  `inproc-hdr-off` 退化（`0.963×`，`272.6 → 283.1 ns/请求`），故未合入，生产代码保持
  `c2e27e561`（保留 `encode-sendq-bench` 示例）。DEV-PLAN 行 是/是。报告：
  `bench/results/h1-encode-sendq-2026-12-17/report.md`。

### 基准：HTTP/1 客户端与服务端的 `Expect: 100-continue`（M15-T49）

- **akio-http**：ADR-209（akit A332，`915182c53` + `6c62a3566`）在 `gpu51` `quiet.sh` 下做
  `base`（`54b9c44ff`）、`feat`（`6c62a3566`）与 `cur`（`67e07105d`，`c50b6bf92` + harness）
  同轮 A/B，共 7 轮 × 20 行 = 140 行（3 行 `CONTENDED` 排除，137 行干净，0 行
  `CONTENDED_lost`，0 错误，每格 `n = 6–7`）：服务端经由独立响应位置槽按序发送 `100 Continue`
  无显著开销（`server-expect-buf` `feat/base` `1.000`，CPU `25.69 / 25.69 µs/请求`；`cur/base`
  `1.020`，CPU `25.24 µs/请求`）；三条非 `Expect` 快路径无持续退化（`client-get` `0.990` / 同轮
  `0.998`，`client-post` `0.993` / 同轮 `0.994`，`client-post-stream` `0.983` / 同轮 `0.982`，均跨越
  `1.000`，`cur` CPU 较 `base` 为 `-0.75%` / `-0.64%` / `-0.04%`）；在 ADR-209 新 API（`feat` 对
  `cur`）上，流式（`154,934 req/s`）与 detach 流式（`154,696 req/s`）与缓冲 `100 Continue`
  （`154,998 req/s`）相差在 `0.2%` 以内，提前 `417` 拒绝（`42,517 req/s`，每次拒绝新建连接）
  跳过全部 `64 KiB` 请求体（`14/14` 行 `server-body-bytes=0`）。无生产代码改动；DEV-PLAN 行 是/是。
  报告在 `bench/results/expect-continue-2026-12-17/report.md`。

### 基准：`akio-socks` 隧道传递半关闭；上游连上时发出早到数据（M15-T47）

- **akio-socks、akio-http**：在安静主机（`gpu51`）上一个 `quiet.sh` 窗口（2026-12-17
  16:41:28-16:50:47 本地 / 08:41:28-08:50:47 UTC）测量，base `575ab8fe0`（`ddeac74cd^`）、feat
  `ddeac74cd`（ADR-191 第三阶段，akit A312）、cur = 分支树（main `ec09a8f2e` + harness；runner
  `795e69c6f`），三棵树零 harness 源码差异（`socks-halfclose-bench` 默认分配器 +
  `socks-halfclose-mem` 计数分配器），24 场景 × 各自树集合 × 5 轮，2 代理线程，CPU 2-9，330/330 行，
  0 失败/零速率/重试/错误，37 行 CONTENDED 排除（293 行干净，每格干净 n 2-5），0 行 CONTENDED_lost。
  SOCKS5 与 HTTP `CONNECT` 共 12 个大块传输和 64 B echo 格（工作窃取、事件循环、io_uring）上
  `feat/base` 为 0.996-1.010、CPU 在约 ±1% 内（无可测代价；`cur/base` 0.987-1.020）。每条空闲隧道
  （2,000 隧道）的 `Slot` 增 +48 B（`early: Mutex<Early>` + `half_close: bool`）：SOCKS5 +47-48 B
  RSS（堆 +45.7-48.1 B，+1.2-1.3%）、HTTP `CONNECT` +28-33 B RSS（堆 +21.8-24.3 B，因移除了
  `Tunnel::pending: Vec<u8>` 抵消 24 B），0 额外分配；`cur` 上 6 格 RSS 均低于 `base`，常驻堆 6 格均
  低于 `feat`（其中 4 格低于 `base`，SOCKS5 ws +25.3 B 与 el +35.7 B 仍略高于 `base`）。早到数据 +
  半关闭（仅 feat/cur，2,000 隧道）：SOCKS5 23.1k-26.3k 隧道/s（`cur/feat` 1.010-1.017），HTTP
  `CONNECT` feat 30.5k-35.2k 对 cur 25.0k-28.1k（后续 cur 漂移）。无生产代码改动；优化：已核查，
  不再有下一轮。报告：[report](bench/results/socks-halfclose-2026-12-17/report.md)。

### 基准：使用 OAEP 的 RSA 加密（M15-T46）

- **akio-crypto**：`rsa-oaep-bench`（ADR-203，akit A329）在安静主机上同轮对比 OpenSSL 3.0.13
  `libcrypto` 与 Go 1.27.4 `crypto/rsa`（`GOMAXPROCS(1)`），5 轮 × 31 行 = 155 行（19 行受干扰排除，
  136 行有效，0 行 lost，每格 n=3–5）：`akio` 在每一行都领先两个参考实现 —— 预加载 OAEP 加密
  2048 位 158,682–165,244/s（6.1–6.3 µs，OpenSSL 的 2.23–2.26 倍、Go 的 3.63–3.72 倍），4096 位
  56,761–58,461/s（17.1–17.6 µs，OpenSSL 的 2.70–2.74 倍、Go 的 9.14–9.38 倍）；预加载 OAEP 解密
  2048 位 5,465–5,470/s（182.8–183.0 µs，OpenSSL 的 1.08 倍、Go 的 3.86 倍），4096 位 899–900/s
  （1,111–1,112 µs，OpenSSL 的 1.06 倍、Go 的 3.80 倍）；MySQL 完整认证 SPKI PEM 解析 + OAEP-SHA1
  2048 位 116,783/s（8.6 µs，OpenSSL 的 23.86 倍、Go 的 2.90 倍）。对比 `akio` 自身 PKCS#1 v1.5 基线：
  加密/验签 0.79–0.90 倍，解密/签名 0.99–1.00 倍。无生产代码改动；DEV-PLAN 行 是/是（无需优化）。
  报告在 `bench/results/rsa-oaep-2026-12-17/report.md`。

### 基准：单独停止实例池中的一个作业（`JobHandle`，M15-T50）

- **akio-wasm**：在安静主机（`gpu51`）上一个 `quiet.sh` 窗口（2026-12-17 14:42:47-14:45:07 本地 /
  06:42:47-06:45:07 UTC）测量，base `2d7698620`（`bf36e27d7` 的父提交，ADR-218 之前）、feat
  `fabefd7a9`（ADR-218 批次 tip，已在 main）、cur = 分支树（main `efbb5f58c` + 本 harness；runner
  `0b90aa094`），6 个场景 × 各自树集合 × 7 轮，CPU 2-9，105/105 行，0 失败/零速率行，0 重试，3 行
  CONTENDED 保留在 `raw` 并排除（102 行干净，每格干净 n 6-7），0 行 CONTENDED_lost；每行前后
  `quiet.state` 都在、fit-llm 都 inactive，qwen4 active，干净行 other 0.0-20.6 ms/s，非负 strata
  0.0-4.5 ms/s。fit `headers` 池交接没有测出 ADR-218 的代价：`pool` feat/base 1.007（同轮 1.013，
  1.002-1.022；CPU 14.29/14.24 us/调用；cur/base 1.029，CPU 13.84），`pool-busy` 1.021（1.010，
  0.990-1.048；CPU 8.70/8.64；cur/base 1.051，CPU 8.43 —— cur 的提升来自后续 M15-T11 漂移）。
  裸 `accept` 隔离出 ADR-218 的每作业代价：feat/base 0.577（0.576，0.568-0.609；20,163,830 →
  11,635,266 accepts/s，约 +36 ns/accept，CPU 0.04 → 0.06/0.08），常驻堆 40.0 → 80.0 B/作业
  （`Queued` 内 +16 B + 24 B `Arc<AtomicBool>`），分配 1.00 → 2.00 次/作业；淹没在约 6-11 us 真实
  guest 调用内。新 API 行（仅 feat/cur）：`queue-hold` 10,796,587/10,762,055 accepts/s（cur/feat
  0.997；80.0 B/作业，2.00 次分配/作业，`JobHandle` 内联 32 B），`stop-run` 40,673/46,742 stops/s
  （cur/feat 1.149；CPU 31.66/27.86；停止延迟 p50 17.98/15.04、p99 21.38/18.34、max
  273.17/172.48 us；cur 提升来自 M15-T11 实例重建），`stop-queue` 871,305/874,192 撤回/s
  （cur/feat 1.003；p50 1.13/1.12、p99 1.45/1.45、max 5.59/6.02 us）。无生产代码改动；优化：已核查，
  不再有下一轮。报告：[report](bench/results/wasm-jobhandle-2026-12-17/report.md)。

### 基准：集线器在流的槽位空出时通知（M15-T45）

- **akio-media**：`hub-bench`（在 1024 条路径上 publish + remove 循环），base `59b5b1ef2^`（该 hook 写就时对照的树）对 feat
  `59b5b1ef2`（ADR-198，A312；main 的 hub.rs 与之一致），两棵树同一份基准文件，只有 base 的 `hook` 模式不同，4 轮，一个安静窗口；
  12 行中 1 行受干扰已排除：base 循环 4,870,658/s，feat 4,808,156/s，feat 设 hook 后 4,767,950/s —— 每轮循环 feat/base 0.9887
  （0.9440-0.9912，n=3），hook/未设 0.9943（0.9889-1.0350，n=4），每次移除调用一次 hook（调用数 = 循环数；per_s 是速率，elapsed 比 1 s 多一个循环，故比计数少 1）。未设 hook 的检查与
  bool 在噪声内；hook 约占一个循环的 0.6%。无生产代码改动；未测：其他移除触发、扇出/包、更重的 hook、锁竞争、akio-media 服务端
  路径。报告在 `bench/results/akio-hub-slot-2026-12-17/report.md`，DEV-PLAN 行 optimized 不适用（无便宜收益）。

### 基准：akio-media 支撑 akit 流媒体角色：RTMP 开始期限与前导、RTMP 客户端计数与状态钩子、SRT push 钩子、两种格式的 HLS、WHEP 播放等待（M15-T44）

- **akio-media**：在安静主机上一个恢复窗口测量，base `90815d1e`（批次之前的树）、feat
  `d92490d83`（批次 tip，已在 main）、cur = 分支树（main `7eb0e71a1` + 本 harness；runner
  `74d6a1c56`），12 个场景 × 各自树集合 × 7 轮，217/217 行，无失败/零速率行，无重试；前半段到
  102 行后被外部 `ha-ws-run`/`gcannon` 容器打断（46 行 CONTENDED，保留在 `raw` 并排除），恢复
  窗口跑完剩余 115 行，全部干净；171 行干净，每格 n 4-7（最小 4；未重跑），0 行 CONTENDED_lost；
  每行前后 `quiet.state` 都在、fit-llm 都 inactive，qwen4 在前 102 行 inactive、恢复段 115 行
  active，strata 0.0-4.0 ms/s，干净行 other 0.0-44.4 ms/s。左侧的扇出（feat/base 1.000；同轮
  1.000，1.000-1.001；CPU 4.90/4.95 us/包）、push（1.000；1.003，0.996-1.006；4.38/4.38）、HLS
  根（0.997；0.992，0.980-0.999）与 HLS 前缀+formats（feat/cur 1.005；1.004，0.993-1.021）没有
  可测代价；SRT push 受噪声支配（1.047；0.986，0.928-1.089；CPU 13.36/12.68）；RTSP 默认路径
  因新增的每请求 `on_request`/查询处理而低约 3.5-5.5%（0.965；0.945，0.923-1.001）、每请求 CPU
  高 3%（9.55 → 9.85 us）；RTMP 开始 1.000（1.001，0.997-1.003；161.66/158.98）、WHEP offer
  1.013（1.000，0.980-1.043；20.12/19.87）、WHEP 等待（feat/cur 1.003，1.002，0.978-1.063；
  wait-max 998.73 ms）、RTSP 钩子（feat/cur 0.993，1.005，0.936-1.030）、RTMPS（feat/cur 0.961，
  0.960，0.956-0.966；CPU 8.65/11.06 两端）与 MP4 探针（feat/cur 0.988，0.995，0.971-1.019；
  813,021 探针/s、1.20 us/探针、每次探针 52 次读与 1,182 读字节，7,040,852 字节、86,401 采样的
  文件对比 1,038.0 us 完整解析）。cur/base 漂移（后续工作，不是本批）：扇出 1.000、push 1.004、
  SRT 0.987、HLS 根 1.045、RTSP 1.014、开始 0.998、WHEP 1.012。无生产代码改动；优化：已核查，
  不再有下一轮。报告：[report](../bench/results/media-roles-2026-12-16/report.md)。

### 基准：TLS 下客户端响应上的服务器证书链（M15-T43）

- **akio-tls、akio-http**：明文 A/B（ADR-193，A277；0.998-1.005 倍）补上了 TLS 路径：base `932474df2`（写就时对照的树）对
  feat `d299b1823`，两棵树同一个 `client-bench.rs` 加 TLS 模式（`AKIO_CLIENT_TLS=1`），4 轮 × 8 个组合（h1/h2 × epoll/uring ×
  明文/TLS）：明文 1.004/0.957/0.999/0.993，TLS 0.999/1.010/0.996/0.936（64 行中 14 行受干扰已排除；n=2-4）；CPU ns/req
  0.991-1.015。每响应的 `Arc` clone 在 TLS 上看不出来；两个偏离 1 的格 —— 明文 h1 io_uring 0.9565（n=3）与 TLS h2 io_uring 0.9355（n=2）—— 已报告、未归因；没有可测收益，无生产代码
  改动。拒绝证书路径未测（这里每次握手都成功）；也未测 TLS 1.2、kTLS、恢复/0-RTT、后量子、客户端证书、其他套件/证书/服务端、大
  响应、HTTP/3/WebSocket/代理。报告在 `bench/results/akio-client-chain-tls-2026-12-16/report.md`，DEV-PLAN 行 optimized
  为“否（没有可测收益）”。

### 基准：绝对形式的 HTTP/1 请求目标；`:path` 形式检查（M15-T42）

- **akio-http、akio-h3**：在安静主机上一个窗口（10:38:24-10:44:57Z）测量，base `fdd95418c`
  （A200 之前的树）、feat `59800be97`（A200，已在 main）、cur = 分支树，6 个场景 × 3 棵树 × 7 轮，
  h2load 行服务端 CPU 0-3、负载 4-11，进程内 CPU 2-9，126/126 行（无失败/零速率行，无重试，无丢失），
  比值（先中位数之比，再同轮中位与范围）：HTTP/1.1 keep-alive feat/base 0.998（0.997，0.965-1.014）、
  pipelined 1.001（1.002，0.989-1.008）、h2c 0.995（0.996，0.988-1.003）、HTTP/3 1.023（1.012，
  0.968-1.092，范围重叠）、origin 对照 1.005（0.998，0.987-1.027）、绝对形式 0.974（0.974，
  0.971-0.984）；服务端每请求 CPU（h1/h2c）7.37/7.37、0.99/0.99、1.29/1.29 us，进程内每请求 CPU
  （两端）origin 12.77/12.84、绝对形式 12.82/13.01 us；origin 形式与 `:path` 检查没有一次字节判断
  （以及 16 字节 `Request`）的可测代价，绝对形式 req/s 低 2.6%、每请求 CPU 高 1.5% —— 即该行所说的
  一次拆分和一次分配，属少见路径；cur/base 漂移（后续工作，不是 A200）keep-alive 0.924、pipelined
  1.236、h2c 0.925、HTTP/3 1.182、origin 对照 1.013、绝对形式 0.994。每行前后 quiet.state 都在、
  fit-llm 都 inactive，qwen4 active，strata 0.0-5.0 ms/s（除两行 strata 进程集合变化），6 行
  CONTENDED（other 71.9-594.9 ms/s；外部的 qwen4 助手），无 CONTENDED_lost。报告窗口是第二个；试验
  窗口（125/126，一行因 h2load 临时端口与服务器端口相撞 `AddrInUse`，strata 求和有 bug）只保留在本地、
  不合并。无生产代码改动；优化已核查、不再有下一轮（origin 形式与 `:path` 检查没有可测代价 ——
  keep-alive 0.998/0.997、pipelined 1.001/1.002、h2c 0.995/0.996、HTTP/3 1.023/1.012；绝对形式的
  2.6% / 每请求 CPU +1.5% 就是已说明的拆分与分配）。报告在 `bench/results/http-targets-2026-12-16`，
  DEV-PLAN 行 yes/yes。

### 基准：每个连接的空闲超时；UDP listener 移除；HTTP/3 GOAWAY（M15-T41）

- **akio-core、akio-epoll、akio-uring、akio-quic、akio-h3**：同轮 A/B，base `5a9580286^`（这一批写就时对照的树）对
  feat `9a8c13f94`（每连接空闲超时、UDP listener 运行时新增/移除/排空、H3 GOAWAY），10 个组合 × 两棵树 × 4 轮交替：HTTP/1.1 明文
  keep-alive 0.9997/0.9933、流水线 0.9924/0.9845（epoll/uring）；TCP 回显 64 B × 256，空闲计时器已启用 0.9897/1.0197/1.0089
  （epoll/uring/work stealing；uring n=3）；64 B 每对端 UDP 回显 1.0072/1.0582；HTTP/3 请求 0.9778 —— 0.978-1.058，7 个在 ±1.6% 内
  （最大的是 h1pi io_uring 0.9845，比 1 低 1.55%；其余 3 个在各自波动范围内）；80 行中 1 行（`2 feat echo uring`）三次尝试没有速率，已从该比值中排除。没有可测代价；无生产代码改动；运行时移除/排空 UDP
  listener 与排空触发的 GOAWAY 未行使（列为未测）；报告在 `bench/results/akio-idle-udp-h3-2026-12-16`，DEV-PLAN 行 benchmarked 是、
  optimized 不适用（无便宜收益）。

### 基准：连接句柄、关闭期限、接受与关闭钩子（M15-T40）

- **akio-core、akio、akio-http**：在安静主机上一个窗口（03:22:02-03:48:55Z）测量，base `f1f7aa619`
  （A232 之前的树）、feat `7fc1db893`（A232，已在 main）、cur = 分支树，7 个计时轮 + 3 个内存轮，16 个
  客户端，CPU 2-9（每对先是中位数之比，然后是同轮中位）：无钩子 feat/base 的 TCP churn 1.005（同轮
  0.998，0.997-1.013）、HTTP/1.1 0.999（0.995，0.734-1.001）—— 8 字节的 `ConnInner` 增长不动接受
  速率；钩子（`on_accept` + `on_close`：每连接一个装箱包装）churn 中位数之比 1.014（feat）/ 1.049
  （cur）（同轮 1.003 / 1.023）、HTTP 1.000（feat；85,751/85,718 = 1.0004）/ 0.995（cur）（同轮
  1.000 / 0.990），干净的第 5 轮 1.003 / 1.000 与 0.956 / 0.947；期限（`on_accept` 中
  `close_after(60 s)`：每连接一个投递任务和一个时间轮定时器）churn 中位数之比 0.959 / 0.981（同轮
  0.963 / 0.968）、HTTP 0.966 / 0.943（同轮 0.962 / 0.940；干净轮 0.966 / 0.961 与 0.927 / 0.898）；
  10 万空闲连接（1 h 期限）的每连接内存：base plain 723 B，feat plain 739（+16），hooks 803（+64），deadline 874
  （+135），cur plain 933，hooks 997，deadline 1,069。7 个计时轮中的 6 个与全部 3 个内存轮按固定规则
  标为 CONTENDED（other 144.9-883.6 ms/s；外部的 qwen4 campaign 助手；fit-llm inactive），第 5 轮是
  干净轮。第一个窗口填满了主机 conntrack 表（1,003 条表满日志、17 行停顿），保留在
  `attempt1-conntrack-full`；干净重跑在每次运行前等 conntrack 有空位（12 次等待，没有表满日志）。
  accepted = closed、still-open 0、connect-errors 0。无生产代码改动；优化已核查、不再有下一轮（无钩子的
  变化在各轮波动范围内 —— 中位数之比 1.005 / 0.999、同轮 0.998 / 0.995；钩子在 TCP churn 上不显示代价
  —— 中位数之比 1.014 / 1.049、同轮 1.003 / 1.023 —— 在 HTTP 上无法与噪声区分 —— 中位数之比
  1.000 / 0.995、同轮 1.000 / 0.990、干净轮 0.956 / 0.947；期限按同轮中位 3.2-6.0%（按中位数之比
  1.9-5.7%）是定时器的价格）。报告在 `bench/results/conn-hooks-2026-12-16`，DEV-PLAN 行 yes/yes。

### 基准：连接自己的发送队列上限（M15-T39）

- **akio-core**：同轮 A/B，base `d9434ee3e^`（特性写就时对照的树）对 feat `d9434ee3e`（ADR-181，akit A234：每次发送在本来就
  持有的写锁下先读连接自己的上限（`WriteState` 里的 `Option`，+16 字节）），两边同一份基准源码，每轮 9 个组合（TCP 回显 64 B × 256；
  HTTP/1.1 明文 keep-alive 与流水线 16，各在 epoll 事件循环、io_uring、work stealing 上），服务端 CPU 0-3、负载 4-11，计划 5 轮中
  4 个完整配对轮：9 个中 8 个的每轮 feat/base 比值在 0.990-1.004，流水线 + io_uring 为 1.027（1.026-1.043，feat 更快）—— 已报告，
  不是优化。无生产代码改动；报告在 `bench/results/akio-queue-bound-2026-12-16`，DEV-PLAN 行 benchmarked 是、optimized 不适用
  （无便宜收益）。

### 基准：WebSocket 的读取暂停、排空通知与对端地址（M15-T38）

- **akio-ws、akio-http、akio-h3**：在安静主机上两个窗口用 `wsq-bench ws h1|h2|h3 2 32 64 epoll 2`
  （32 个连接、64 B 消息、一个在途、500 ms 预热 + 2 s、树顺序轮换、CPU 2-9、7 轮）测量：base
  `8743e7e81`（A236 之前）、feat `c32f75b0e`（A236；已在 main，所以旧树与分支都不叫 main）、cur =
  分支树。msg/s base -> feat（同轮）：h2 202,329 -> 202,351（1.000；0.988-1.004），h3 306,163 ->
  305,204（0.997；0.994-1.005），h1 同口径 `on_message` 对照（`wsq-bench-onmsg`）381,007 -> 380,225
  （0.998；1.000，0.992-1.005）；h1 的 wsq-bench 快路径在 base 上是 0（32 个 stalled）——A236 的
  `dial_blocking` `on_message_ref` 修复——feat 上 379,674；cur 在 h2 上高 4.0%（1.041，1.028-1.047）。
  中继（`ws-relay-bench`，cur，16 KiB，200 µs sink 节拍，500 ms + 2 s）：paced 3,993 送达/s、4,029
  接受/s、0 丢弃、72 次暂停 = 72 次排空、峰值 13.3 MiB（之前 12.5；每次暂停 110.9 个消息 = 1.73 MiB：
  128 KiB 水位加上约 1.6 MiB 在途）；drops 3,994/s 送达、151,518/s 接受、丢弃 295,046；queue 3,991/s
  送达、161,659/s 接受、315,273 次拒绝发送、峰值 140.5 MiB（之前 107.5）。优化：已核查，无需再做——
  数据路径上没有可测代价，调速在 sink 的节拍下送达每个消息、0 丢弃、内存有界。报告在
  `bench/results/websocket-pacing-2026-12-16`；DEV-PLAN 行 yes/yes。

### 基准：在调用方引擎上运行的 BitTorrent 客户端（M15-T37）

- **akio-bittorrent**：`bt-bench` 加 `BT_BENCH_ENGINE=1`（一个已启动的引擎，`udp_client_threads(2)`、`client_threads(2)`，
  作为 `ClientConfig::engine` 给 seeder 与每个 leecher）对自有引擎，再加 `55a687f10^`（特性写就时的树）的 `bt-bench` 作 base，
  7 轮轮换，CPU 2-9：TCP `256 5` base 2,489.2、own 2,473.7、caller 2,488.5 MiB/s（caller/own 1.014，0.962-1.033；base/own
  0.995，0.993-1.056）—— 没有可测代价；uTP `16 3` base 3.9、own 7.8、caller 5.2 MiB/s（own 2.6-15.3，caller 3.5-10.3；caller/own 0.825，
  0.340-3.0）—— 太慢且波动大，分辨不出。uTP 行跑在调用方引擎绑定的套接字上（首包 `UdpBinding::send_to`，其余走对端连接；由代码
  阅读与行跑通佐证）。无生产代码改动；报告在 `bench/results/bittorrent-engine-2026-12-16`，DEV-PLAN 行 benchmarked 是、
  optimized 不适用（无便宜收益）。

### 基准：tracker 存储——peer 总上限、就地修改设置、钩子、与 fib 一致的应答（M15-T36）

- **akio-bittorrent**：在安静主机上一个窗口用 `tracker-bench`（新示例，两棵树同一份源码，在进程内调用
  `handle_udp`/`handle_http`，默认配置、不设钩子，每轮每个（模式, 树）一个进程，树顺序轮换，CPU 2-9，7 轮，
  200,000 次 announce × 200 个 peer）测量。A285 已在 main（`d6240cd62`），tracker 代码自那以后未变，所以 base =
  它之前的树（`8f165a95`，`d6240cd62~1`），new = 分支树——都不叫 main。announce/s base -> new：udp 1,057,348 ->
  1,025,072（0.969；同轮 0.952-0.988；两边 320 B），udp-churn 2,799,882 -> 2,648,510（0.946；0.965；20 B），
  http-compact 708,890 -> 649,785（0.917；0.903-0.923；360 -> 380 B），http-noncompact 68,842 -> 69,398（1.008；
  0.987-1.041；1,508 -> 1,528 B），http-default 1,057,179 -> 681,303（0.644；58 -> 380 B——旧树把缺 `left` 当
  seeder 不给 peer，新树给 50 个：fib 的应答），http-churn 1,220,771 -> 1,020,378（0.836；0.828-0.849；56 -> 76 B）。
  新树变体：钩子 631,664 -> 586,752（0.929；400,400 次调用 = 每次 announce 一次 `allow_fn` + 一次 `authorize` +
  预热 400），总上限在 100 个 peer 处满 634,114 -> 629,127（0.992；`peers()` 基线 100,000——其每 swarm 上限——对
  100），每 ~200 µs 换设置 628,518 -> 628,729（1.000；`peers()` 200/200，swarm 保留）。优化：无需再做——A285 的
  每请求工作在可比路径上的代价是 announce/s 的 3-8%（http-default 是 fib 应答内容的变化，不是可比代价），没有可采纳
  的实测收益。报告在 `bench/results/tracker-store-2026-12-16`；DEV-PLAN 行 yes/yes。

### 基准：种子的 tracker、peer 来源、web seed、重新校验；按所选文件构建（M15-T35）

- **akio-bittorrent**：`bt-state-bench`（新示例）：8 个 tracker/web seed/已连接对端下状态读取 0.02-0.19 µs/次，
  `PeerInfo` 112 字节、`PeerSource` 1 字节；8 个 32 MiB 文件的构建 2,170 MiB/s，停止标志永不置位 2,166（比值 0.9982，
  0.988-1.0037），20 ms 时置位后 36.3 µs 返回 `Stopped`（一次 64 KiB 读）；`recheck()` 就地 64 MiB 28.6 ms，对移除后重加
  28.2 ms（比值 0.983）。这一行都不需要改动：按需读取、每条对端记录一个字节、每 64 KiB 读一次 relaxed load。无生产代码改动；
  报告在 `bench/results/bittorrent-state-2026-12-16`，DEV-PLAN 行 benchmarked 是、optimized 不适用（无便宜收益）。

### 基准：种子自己的存储目录或 opener（M15-T34）

- **akio-bittorrent**：在安静主机上一个窗口用 `bt-storage-bench`（新示例）测量，一个内存里的 seeder，文件
  在 /dev/shm 下，CPU 2-9，7 轮，每轮一个进程，dir（`AddOptions::dir`，其下建 `FileStorage`）对比 opener
  （`AddOptions::storage_opener`，调用方的闭包建同样的 `FileStorage`）每轮轮换：add 4.7 对 4.6 µs/种子
  （2,000 个小种子各自新目录；opener/dir 中位数比 0.979，同轮 0.958-1.043），下载 2,398.2 对 2,411.7 MB/s
  （256 MiB 写进 `FileStorage`；1.006，同轮 0.938-1.060），opener 每轮都被调用 2,001 次 = 2,000 次添加 +
  下载的那个种子。“无需优化：每个种子只选一次”成立——微秒级、每个种子一次工厂调用，且两条路径建的是同一个
  `FileStorage`。报告在 `bench/results/bittorrent-storage-2026-12-16`；DEV-PLAN 行 yes/yes。
### 基准：BitTorrent 种子数据读取器、文件优先级（M15-T33）

- **akio-bittorrent**：（a）`bt-bench` A/B，同一个基准文件在 `9772e107`（特性之前）与 `906253d36`（读取器/优先级提交，
  已在 main 上），`256 5 tcp plain`，无读取器/无优先级/无顺序/无过滤，7 轮轮换：2,541.0 对 2,545.3 MiB/s（每轮比值中位
  1.0048，0.9669-1.0376）；当前树（main dcd01fce + 基准）2,457.2，为 9772e107 的 0.9765（0.9531-0.9852）、906253d36 的
  0.9766 —— 不是这个特性，已报告。（b）在限速 16 MiB/s 的 seeder 下用 `Reader` 流式读一个 32 MiB 文件：首字节 2.1 ms
  （2.0-2.3），4 MiB 区间在 77.9、379.1、579.5、880.3、1,081.5、1,382.3、1,583.5、1,884.8 ms，总计 1,884.8；无读取器
  （整文件）1,883.8，比值 0.9995（0.9981-1.0013）。无生产代码改动；报告在 `bench/results/bittorrent-reader-2026-12-16`，
  DEV-PLAN 行 benchmarked 是、optimized 不适用（无便宜收益）。

### 基准：顺序下载（按顺序）对比最稀有优先（M15-T32）

- **akio-bittorrent**：在安静主机上一个窗口测量，`bt-bench` 单 seeder、同一个 512 MiB 种子拆成 8 个等大
  文件（`BT_BENCH_FILES=8`），CPU 2-9，7 轮，每个变体每轮一次运行、每轮轮换：最稀有优先对比按顺序
  （`BT_BENCH_SEQUENTIAL=1`，`AddOptions::sequential`）：MiB/s 2,248.7 对 2,327.2（+3.5%；同轮比
  0.991-1.040，中位数 1.033，单 seeder 下没有顺序代价），按文件序号完成的文件数 5/8 对 8/8，文件 0 的字节全部到手在
  传输的 100% 对 16% 处，`file_progress()` 在已完成的种子上每次 2.8 µs、两边 56 次传输里都返回每个文件的
  长度。“关闭时无需优化（每次选片一个 `bool`）”成立（最稀有优先这条关闭路径的 2,248.7 与 T29 的单文件
  2,145.7 不可直接比较）；群体中的代价由调用方选择，未测。报告在
  `bench/results/bittorrent-sequential-2026-12-16`；DEV-PLAN 行 yes/yes。

### 基准：基于调用方阻塞传输的 TLS 客户端（M15-T31）

- **akio-tls**：`tls-client-bench`（`akio` 中的新示例），`BlockingTls` 走阻塞的 `TcpStream`（调用方线程）对比 `Tls`
  （引擎的 I/O 线程），同一个进程内的回显服务器，TLS 1.3、ECDSA P-256、X25519、无票据/无 ALPN，CPU 2-9，7 轮：握手
  2,775.6 对 2,803.9 /s（每轮比值中位 0.989，0.979-1.014）；1 KiB 记录 392.2 对 396.4 MB/s（0.991，0.967-1.004）；16 KiB
  2,192.7 对 2,466.1 MB/s（0.885，0.873-0.950）；64 KiB 2,070.3 对 2,198.4 MB/s（0.962，0.937-1.060）。握手与 1 KiB 记录在
  调用方线程上相同；更大的记录更慢（可能的原因，未隔离：阻塞路径每次写一次写系统调用，而引擎会合并）。无生产代码改动；报告在
  `bench/results/tls-client-2026-12-16`，DEV-PLAN 行 benchmarked 是、optimized 不适用（无便宜收益）。

### 基准：MD4 对比 OpenSSL（M15-T30）

- **akio-crypto**：在安静主机上一个窗口测量，`Md4::digest` 对比 OpenSSL 3.0.13 通过其 legacy provider 的
  MD4（一次性 `EVP_Digest`；头文件来自主机上 `libssl-dev` 的 deb，解包在 /root 下），CPU 2-9，7 轮，每个
  测量一个新进程：16 KiB 的 MD4 646.6 对 1,753.1 MB/s（0.37 倍，OpenSSL 的 C 在批量数据上更快），一个
  32 字节密码散列（一次 NTLM NT 散列）118.0 对 210.4 ns/次（0.56 倍，更快；OpenSSL 的一次性调用每次分配
  上下文）。“无需优化：NTLM 每次登录只对一个密码求散列”成立；没有生产改动（基准是新示例 `md4-bench`）。
  报告在 `bench/results/md4-2026-12-16`；DEV-PLAN 行 yes/yes。
### 基准：BitTorrent 对端过滤、上限、磁盘队列与就地限额（M15-T29）

- **akio-bittorrent**：`bt-bench` 内存内（512 MiB，每行 8 次传输，7 轮，同一个二进制按开关打开特性）：base 2,145.7 MiB/s；
  接受全部的对端过滤 2,137.2（全部行比值中位 0.9963，0.9816-1.0210；未受干扰的配对 0.9984，n=4）；`max_conns=2`/`max_half_open=1`/
  `max_peers_per_torrent=2` 2,142.8（全部行 1.0081 —— 受干扰行带偏，符号翻转；未受干扰 0.9901，n=2）；传输中每 10 ms 替换限额
  与过滤器 2,130.4（全部行 0.9943，0.9702-1.0118；未受干扰 0.9873，n=2；每行 193-197 次调用）；三者全开 2,155.3（全部行 1.0014；
  未受干扰 1.0014，n=3）；未受干扰配对的每轮比值 0.9702-1.0210。过滤闭包每行被调 48-50 次（每次传输约 6 次），seed 读回 2/1/2
  的限额，就地线程每次传输做了 24-25 次修改。无生产代码改动；报告在 `bench/results/bittorrent-limits-2026-12-16`，DEV-PLAN
  行 yes / yes（无需优化）。

### 基准：RtcServer 上 peer 自己的配置（M15-T28）

- **akio-webrtc**：在安静主机上两个窗口测量，`RtcServer::accept_offer_with`（配置来自参数）对比服务器的闭包
  （`accept_offer` 加 `RtcServer::config`），相同的 VP8/Opus 配置与相同的完整 SDP offer，每轮新进程，路径
  每轮轮换顺序，CPU 2-9：accept 55.60 对 55.50 µs/peer（每个路径每轮接受并关闭 2,000 个 peer），服务端应答到
  两侧连上 0.86 对 0.87 ms，媒体 154.4 对 154.2 MB/s，服务端 I/O 线程 3,631.3 对 3,630.1 µs/MB——没有可测的
  差异。调用已经存在（“无需优化”）；基准是一个新示例 `peer-config-bench`，没有生产改动。报告在
  `bench/results/peer-config-2026-12-16`；DEV-PLAN 行 yes/yes。
### 基准：供嵌入 akio-turn 的服务器使用的钩子（M15-T27）

- **akio-turn**：中继基准现在测服务端各线程每个中继数据报的 CPU（`/proc/self/task/<tid>/schedstat`）和钩子
  （`on_relay`、`on_event`）：无钩子 9.010 µs/数据报，`on_relay` 为无钩子的 1.0014 倍、`on_event` 0.9986 倍、
  两者都有 1.0026 倍（每轮中位；第 2-7 轮在 ±0.2% 内），8 对、1 个 I/O 线程、87k 数据报/秒。去掉每个数据报的
  第二次分配查找后每数据报少 0.5-0.7% 的 µs（trial/base：无钩子 0.9947、两个钩子 0.9933；低于 +3% 门槛），
  未保留。仅基准（示例）；报告在 `bench/results/turn-hooks-2026-12-16`，DEV-PLAN 行 benchmarked 是、
  optimized 不适用（无便宜收益）。

### 基准：媒体服务器对比 mediamtx（M15-T25）

- **akio-media**：在安静主机上端到端对比 mediamtx v1.22.1，同样的 ffmpeg 6.1.1 发布端（12 Mbit/s H.264+AAC，
  `-c copy -re`）和读取端，5 轮：每已交付字节的服务器 CPU，akio/mediamtx：RTMP 单读取端 0.455、RTMP 8 读取端
  （hub）0.239、RTSP/TCP 单读取端 0.633（按 CPU-ms 是 0.647）、RTSP/TCP 4 读取端 0.629（0.643）、HLS 单读取端
  0.477（0.467）；RTMP 两边交付字节相同，RTSP 与 HLS 相差最多约 2.2%。无生产代码
  改动（基准服务器是新示例 `media-bench-server`）；报告在 `bench/results/media-2026-12-16`，DEV-PLAN 行 yes / yes。

### 基准：BitTorrent 客户端对比 libtorrent（M15-T26）

- **akio-bittorrent**：在安静主机上对比 libtorrent 2.0.10（Ubuntu 24.04 的 `python3-libtorrent`，
  解包在 /root 下；`lt-bench.py`），同一个回环群体、同一个种子（1 GiB、v1、256 KiB 分片，数据在 tmpfs、
  两个 seeder 目录硬链接），只用 TCP，无 uTP/加密/DHT/tracker，独立进程，7 轮 × 2 个安静窗口，四种
  seeder->leecher 配对：akio-akio 1,756.2 MiB/s（1,697-1,757）对 lt-lt 665.0（592-942），2.64 倍；
  akio 做种给 libtorrent leecher 871.5（同一个 leecher 的 1.31 倍），libtorrent 做种给 akio leecher
  1,457.2（同一个 seeder 的 2.19 倍）。无代码改动；报告在 `bench/results/bittorrent-2026-12-16`；此前
  2,180 MiB/s 的 `bt-bench` 数字是进程内内存存储，不可比；DEV-PLAN 行 yes/yes，待办项去掉 BitTorrent。

### 基准：SCTP 数据通道对比 usrsctp（M15-T23）

- **akio-sctp**：在安静主机上以内存内方式对比 usrsctp（`c8aebc9`，CMake Release，`-Dsctp_build_programs=ON`），
  同轮，7 轮，两边都用 DATA 块，按已交付载荷 MB/s：单通道 64 KiB 3,892 对 650（5.98×）、1 KiB 3,649 对 516
  （7.07×）、16 KiB 无序 3,885 对 620（6.22×）、4 通道 64 KiB 2,519 对 648（3.88×）。无代码改动；报告在
  `bench/results/sctp-2026-12-16`，DEV-PLAN 行 yes / yes。

### 性能：WebRTC 媒体路径减少逐包分配（akio-rtp、akio-webrtc）

- **akio-rtp、akio-webrtc**：减少每包堆分配与拷贝，无公共 API 变更：`RtpHeader::write` 只遍历一次
  协商的扩展表、每个值直接从栈上写出（不再每个扩展值一个 `Vec`，也不再排序）；`write_media` 一帧的
  扩展值只构造一次而不是每包一次；每帧与每个收到的包的 `CodecParams` 克隆去掉；`SendStream` 的重传
  历史保存发出去的 `RtpHeader`，不再克隆第二份扩展值；传输层序号发送日志（每包一次 `BTreeMap` 插入
  与弹出）只在开了估计器且没有 RFC 8888 反馈时才记。gpu51 上同轮 A/B（`webrtc-bench`，CPU 2-9，
  7 轮 × 5 秒，两个窗口，基准 `d79ebdb7`）：media 163.5 → 169.7 与 163.7 → 169.3 MB/s（+3.8% /
  +3.4%），audio 每帧 CPU 9.4 → 9.1 与 9.3 → 9.1 µs（-2.8% / -3.0%），video 9.8 → 9.5 µs
  （-3.7% / -3.0%）且受 pacing 的速率 +0.8%；数据通道 1.001 / 0.996（噪声内）。audio 受 pacing 的
  帧率两个窗口都是 0.976（该模式跟随墙钟；ADR-087 以每帧 CPU 为准）。DEV-PLAN 的 WebRTC 媒体行更新为
  yes / yes；报告在 `bench/results/webrtc-2026-12-16`。

### 新增：SRTP 与 libsrtp 的基准对比（akio-srtp）

- **akio-srtp**：在基准主机的一个安静窗口内把 SRTP 数据路径与 Cisco 的 libsrtp（main
  `052aa296`，OpenSSL 3.0.13 后端）对比（`bench/results/srtp-2026-12-15`）：protect/unprotect
  写入复用缓冲，两个库都有的 10 个 profile（AEAD AES-GCM 128/256、AES-CM 128/192/256 配
  HMAC-SHA1-80/32 标签、NULL-HMAC-SHA1-80/32），160 与 1200 B 载荷，每项 100,000 个包，单 CPU
  上 5 轮交替。akio-srtp 的耗时是 libsrtp protect 的 0.44–0.90、unprotect 的 0.50–0.92（几何
  平均 0.68 / 0.72），20 个用例全部更快：AEAD AES-GCM 0.44–0.60、AES-CM 0.61–0.86、NULL
  0.68–0.92。新增示例 `srtp_into_bench` 与 `tools/bench-ref/libsrtp-ref`；无 API 变更。DEV-PLAN
  的 SRTP 行更新为 yes / yes。

### 基准：DTLS 记录与握手对比 OpenSSL 与 pion（M15-T21）

- **akio-dtls**：在安静主机上以内存内方式对比 OpenSSL 4.1.0 与 pion/dtls v3.1.15（同轮，7 轮，任一时刻一个 OS 线程，
  不发 HelloVerifyRequest）：1 KiB 记录 AES-128-GCM 2.29M/s 对 OpenSSL 1.16M/s（1.99×）与 pion 0.30M/s（7.66×），
  ChaCha20 1.07M 对 0.79M（1.35×）与 0.25M（4.32×）；DTLS 1.3 记录 1 KiB 2.12M 对 0.97M（2.19×），64 B 3.71M 对
  1.30M（2.89×）；完整握手 DTLS 1.2 5,012/s 对 3,441（1.46×）与 2,659（1.89×），DTLS 1.3 4,744 对 2,044
  （2.32×）。无代码改动；报告在 `bench/results/dtls-2026-12-15`，DEV-PLAN 行 yes / yes。

### 性能：SOCKS5 TCP 与 UDP ASSOCIATE 用户态中继优化（akio-core、akio-socks）

- **akio-core、akio-socks**：消除 TCP 与 UDP ASSOCIATE 中继热路径上的冗余加锁与逐包分配，同时保持两个 crate
  全安全 Rust（`akio-socks` `#![forbid(unsafe_code)]`，无公共 API 变更）：新增 crate 内方法
  `ConnInner::send_and_queued` / `send_owned_and_queued` 在同一次 `WriteState` 锁内返回排队字节数（将
  `Relay::forward` / `Relay::forward_owned` 的写锁减半）；`SocksSession` 与 HTTP/1.1 `Tunnel` 直接缓存
  `Option<Arc<Relay>>`（客户端→上游每块由 3 次互斥锁 + 1 次 `Arc` 克隆/释放降至 1 次互斥锁），HTTP/2 与
  HTTP/3 `StreamSide` 缓存 `up_fast`，SOCKS5 握手/应答与单 IP 拨号避免堆分配；UDP ASSOCIATE 中
  `Assoc::touch` 改用 `Sweeper` 定时打标的 `AtomicBool`（消除逐包 `clock_gettime`），`Assoc::client` 改为
  无锁 `OnceLock`，`RelayPeer` 缓存角色、带代数校验的目标/过滤检查、预编码可复用 `tx_buf` 及零分配
  `DestRef` / `ResolvedCache` 查询（另含无分配 `frag::for_each_part` 与客户端线程本地发送缓冲）。`gpu51`
  5 轮交替同轮 A/B（`crates/akio-socks/examples/socks-bench.rs`，报告见 `bench/results/socks-2026-12-15`，
  0 丢包）：3 项 UDP ASSOCIATE 负载在全部 5/5 轮中代理 CPU 均下降（`1 KiB` IPv4 `p4` 9.33 → 9.05 µs/往返 /
  **0.970×**，428k → 441k 往返/秒；`64 B` 域名 `ATYP=3` 11.75 → 11.47 µs/往返 / **0.976×**，338k → 345k
  往返/秒；`64 B` IPv4 11.63 → 11.51 µs/往返 / **0.989×**），TCP 大块 `epoll` 达 14,179 → 14,331 MiB/s
  （+1.1%，120.2 Gbit/s，代理 CPU −1.1%），TCP 回显稳定在内核系统调用上限（1.20–1.22M 消息/秒，
  3.09–3.19 µs/条）。DEV-PLAN SOCKS 中继行已更新为 是 / 是。

### 性能：Protobuf 运行时与 gRPC protobuf 成帧优化（akio-protobuf、akio-protobuf-build、akio-grpc）

- **akio-protobuf、akio-protobuf-build、akio-grpc**：在安全 Rust（`#![forbid(unsafe_code)]`）中优化
  线协议编解码：`Reader::read_varint` 内联 1–8 字节无分支 SWAR varint 解码；1/2 字节 tag 快路径
  （`put_tag`、`read_tag`）；`#[inline(always)]` `put_int32` / `Int32::encode` 与负数 10 字节直写；
  `encode_packed` 单遍编码（`1..127` 用 1 字节占位、`128..16,383` 用 2 字节占位）与 `merge_repeated`
  的 SWAR `count_varints` 预分配；空目标上的 `StringCodec`/`BytesCodec` 直接分配解码；`merge_map`
  规范键-值顺序快路径；小消息（`<= 6` 字段）生成代码添加 `#[inline]` 与特化 `merge_from`；
  `Sink::send_message` / `ClientSink::send_message` 未压缩消息单缓冲成帧。`gpu51` 5 轮同轮 A/B
  （`bench/results/protobuf-2026-12-15`）：`point` 编码 11.58 → 6.89 ns（**0.595×**，−40.5%）/
  解码 17.85 → 9.66 ns（**0.541×**，−45.9%；现为 `prost 0.13` 的 0.818×），`feature` 编码
  18.38 → 12.37 ns（**0.673×**）/ 解码 45.38 → 34.13 ns（**0.752×**），`all_types` 编码
  309.33 → 265.93 ns（**0.860×**）/ 解码 1,470.22 → 1,225.31 ns（**0.833×**），`echo_64` 解码
  55.66 → 37.52 ns（**0.674×**），`echo_4096` 解码 157.08 → 127.65 ns（**0.813×**，`prost` 的
  0.134×），`packed_int32_256` 编码 873.82 → 542.36 ns（**0.621×**）/ 解码 838.45 → 623.83 ns
  （**0.744×**，现为 `prost` 的 0.811×），全部 7/7 解码形状均领先 `prost 0.13`（0.134–0.818×）；
  `grpc-bench` 上 `pb 64B` 服务端 CPU 由 4,341 降至 4,226 ns/次（−115 ns/次，**0.974×**）。
  DEV-PLAN Protobuf 运行时行已更新为 是 / 是。

### 性能：WebAssembly 解释器与宿主调用分发优化（akio-wasm）

- **akio-wasm**：将 `Store<S>` 拆分为 `StoreInner<S>` 与 `hosts`，以单指针 `CallCtx`（`hosts` 与借用的中断标志）
  和寄存器传递的 `HostCall` 贯穿 `invoke`/`call_host`/`Caller`，消除每次宿主调用与 guest 入口的 `Arc` 克隆
  （调用热路径零 `lock` 指令，消除共享 `Linker` 的 `InstancePool` 多核引用计数争用）；新增翻译后优化遍
  `optimize_code`，将落入 `Instr::Fuel` 沿纯指令前提并单遍压缩、把 Go 的 `Const32 + Br` 恢复 `br_table`
  跳转直接导向目标分支并删除死选择器 `Const32`；在 `Reader` 中为单字节 LEB128 增加快速路径。`gpu51` 5 轮
  同轮 A/B（`bench/results/wasm-2026-12-14`）：fit Go `headers` 5,186 → 4,667 ns（**0.900×**，−10.0%；
  现为 wazero 编译器的 1.33 倍、比其解释器快 8.9 倍），Proxy-Wasm `http_routing` 金丝雀 20,353 →
  17,193 ns（**0.845×**，−15.5%）、透传 12,989 → 10,420 ns（**0.802×**，−19.8%），饱和 `InstancePool`
  （`pool-busy`）6,220 → 5,688 ns（**0.914×**），`host-per-call` 17.2 → 16.8 ns，Go reactor 实例化
  `load-inst-routing` 1.62 → 1.41 ms（**0.871×**），以一次性 `Module::new` 增加 +6.3–9.3%
  （+0.11–3.34 ms，约 103–108 MiB/s）换取全线调用加速。在 `crates/akio-wasm/examples/wasm-bench.rs`
  中扩展了 `http_routing`、`pool-busy` 与 `load`；DEV-PLAN 行已更新为 是 / 是。

### 性能：WebSocket 帧解析、掩码与 UTF-8 校验（akio-buf、akio-ws）

- **akio-buf、akio-ws**：在 `akio-buf::scan::ws` 新增面向 WebSocket 的 SIMD 内核（保持 `akio-ws`
  `#![forbid(unsafe_code)]`，附带可移植 SWAR 回退与 x86_64 运行时特性检测）：AVX2（`>= 256` B）/
  SSE2 掩码与直写 `Vec` 空闲容量的单趟去掩码、融合去掩码+ASCII 校验（掩码 ASCII 文本零额外扫描）、
  Keiser-Lemire AVX2/SSSE3 多字节 UTF-8 校验（附带 128 B ASCII 快跳）、消除分片文本二次校验的单趟增量
  `Utf8Buf`，以及 `akio-ws::protocol` 中的中等帧（126–65,535 B）与 Ping/Pong 控制帧快路径。`gpu51`
  5 轮交替同轮 A/B（`crates/akio-ws/examples/ws-frame-bench.rs`，报告见
  `bench/results/ws-frame-2026-12-14`）：掩码 ASCII 解码 1.30–2.70×（64 B 批量 1.50×），多字节 UTF-8
  未掩码 8.4–9.95× / 掩码 7.7–8.9×（最高 22.5 GiB/s），分片文本 3.31–9.18×，`encode_frame_masked` 在
  1–256 KiB 为 1.32–15.6×，Ping 控制帧 3.47×；端到端 4 KiB 多字节 UTF-8 回显吞吐 +68.5% / 服务端 CPU
  −40.0%，4 KiB ASCII 回显 +4.6% / CPU −4.9%。DEV-PLAN WebSocket 行已更新为 是 / 是。

### 性能：HTTP/1 流式消息体零分配写入（akio-core、akio-http）

- **akio-core、akio-http**：`BodyStream::write` 与分块 `RequestBody::write` 改为直接从借用切片与栈上
  分块头（`chunk_size_buf`）经 `write_vectored` 写出（`ConnInner::send_slices`、
  `ResponseStream::write_slice`/`write_slices`，排队或 TLS 时回退至 `akio_buf` 缓冲池），消除逐块
  `Vec` 分配与拷贝。安静主机 32 连接 × 8 MiB 代理中继 5 轮同轮 A/B：定长下载 11,887 → 12,553 MiB/s
  （+5.6%，代理 CPU −4.9%，峰值 RSS 16.6 → 8.3 MiB），分块上传 12,116 → 12,650 MiB/s（+4.1%，
  CPU −4.0%），分块下载 10,994 → 11,492 MiB/s（+4.2%，CPU −4.3%）。新增基准
  `crates/akio-http/examples/stream-relay-bench.rs`；报告见 `bench/results/stream-bodies-2026-12-14`，
  DEV-PLAN 行已更新为 是 / 是。

### 性能：逻辑池落后时成批取任务（akio-pool）

- **akio-pool**：发现积压超过 1,024 个任务的线程在同一把锁下取至多 8 个、依次执行（`DRAIN` /
  `DRAIN_BACKLOG`），而不是每个任务取两次锁；队列长度每批发布一次。有积压时完成任务 111.5 → 32.1 ns
  （0.289，A/B 自己的 main；独立基线是 115.3），8 个提交者的稳态 191 → 153 ns（0.786）；阈值以下交接不变（安静主机上的同轮 A/B）。新增微基准
  `crates/akio-pool/benches/handoff.rs`；报告在 `bench/results/pool-2026-12-10`，DEV-PLAN 行 yes / yes。

### 性能：Argon2id 与 BLAKE2b 向量化（akio-crypto）

- **akio-crypto**：Argon2 与 BLAKE2b 的压缩函数按四个字一行来写，编译器会将其向量化；在带 AVX2 的
  x86_64 上，Argon2 的压缩函数运行这段代码以 AVX2 编译的版本。`kdf::argon2id` 只在每个 lane 不少于
  1 MiB 时才把 lane 分给线程。fit 的设置（time 3、64 MiB、4 个 lane）下 Argon2id 43.3 → 32.5 ms，
  单 lane 100.5 → 59.2 ms，64 KiB 0.230 → 0.045 ms；BLAKE2b-512 快 1.33–1.40 倍（16 KiB 时
  1,043 → 1,463 MB/s）。

### 性能：日志过滤正则跳过不可能开始匹配的字节（akio-regex）

- **akio-regex**：多数字节不会改变的 DFA 状态（不锚定搜索的起始状态，以及在多数字节上自环的状态）在一个紧凑
  循环里跳过这些字节。在 86 字节日志行上的不锚定 `is_match` 耗时降为原来的 0.35–0.74（无匹配的
  `timeout|refused|unreachable` 85.6 → 42.5 ns，`\b\d+ms\b` 85.6 → 63.3 ns）；路由约束不变；小模式的编译
  慢 8–10%。

### 性能：正则分组由有界回溯求出（akio-regex）

- **akio-regex**：文本足够短时（指令数 × (长度 + 1) ≤ 256 Ki 位），`captures`、`find` 与 `replace_all`
  用有界回溯求分组（与 Go 的 `regexp` 和 `regex` crate 相同），否则仍用 Pike VM；结果不变。在 44 字节
  的路径上，`captures` 快 3.0–5.1 倍，`replace_all` 快 2.2–2.9 倍（现为 `regex` crate 用时的 1.05–1.87 倍
  与 1.58–1.64 倍）。`replace_all` 的所有匹配共用一组槽位。

### 修复：ML-KEM-768 在 NTT 中按秘密系数分支（x86_64）

- **akio-crypto**：`mlkem768` 用掩码写成的条件减法（`csub`）在 x86_64 上被 LLVM 在 NTT 的标量层编译成每个系数一次
  的条件分支，所以解封装（以及封装和密钥生成）的耗时依赖于秘密数据：由 ct-dudect 的新目标发现（|t| 达数千；
  按输入不同为 138,000 到 221,000 个周期），并用硬件计数器定位（每次解封装 3,700 次分支预测失败，98% 在 `ntt`）。
  掩码现在经过 `black_box`；耗时不再依赖数据（dudect |t| ≤ 2.4）。代价：解封装慢 1.08 倍（基准测试主机上
  52.2 µs → 56.3 µs），因为这个屏障也使 NTT 的宽层不再向量化。

### 新增：ct-dudect 的 ML-KEM-768 解封装目标

- **tools/ct-dudect**：`mlkem768-decaps`（密钥固定：封装给它的密文对随机字节，即隐式拒绝的两侧）和
  `mlkem768-decaps-key`（第三个密钥的固定密文：全零种子对随机种子）。它们的第一次运行发现了上面修复的
  时间泄漏。

### 修复：HTTP/2 流的排队字节包含正在进行的读取所写的帧

- **akio-http**：I/O 线程处于一次读取之中时，它写出的 DATA 帧（一个 `WINDOW_UPDATE` 放行了某个流的
  数据）会留在这次读取的输出里，直到读取结束；它们既不在流自己的计数里，也不在连接的发送队列里。
  HTTP/2 上的 `BodyStream::queued_bytes` 没有算上它们，按它限速的生产者可能写过自己的上限（
  `server_holds_a_streamed_body_and_paces_by_drains_http2` 的间歇性失败：排队 786,855 字节，上限
  576 KiB）；排空等待者（`BodyStream::on_drain`）也可能在这些帧进入连接的队列之前就运行。现在它们
  计入排队字节，排空等待者也会等它们。

### 修复：队列阈值等待者先于排空等待者运行

- **akio-core**：一次写入（或关闭）同时满足若干 `Conn::on_queued_below` 阈值和队列清空时，
  `on_drain` 的等待者先运行，等待排空的代码可能发现已越过的阈值等待者尚未运行（
  `on_queued_below_runs_every_waiter_and_leaves_on_drain` 的间歇性失败）。现在阈值等待者先运行。

### 变更：默认同源 WebSocket、签名 CSRF 令牌与有界限流器

ADR-247，任务 M13-T22。

- **akio-http**：`WsOptions::origin_allowed` 未设置时，带 `Origin` 的 WebSocket 握手只接受来自
  请求自身主机和端口的（防跨站 WebSocket 劫持）；不带 `Origin` 的握手照旧接受，设置了
  `origin_allowed` 时由它单独决定。页面来自其他来源的服务需设置 `origin_allowed`。
- **akio-http**：`middleware::csrf` 对令牌签名（一个 nonce 及其 HMAC-SHA256，密钥在构建中间件时
  生成），并保存在带 `Secure` 的 `__Host-csrf_token` cookie 中，子域名或明文 HTTP 页面植入的令牌
  不再能通过。新增的 `middleware::csrf_with_key` 可在重启和多实例间共享密钥。页面须通过 HTTPS
  （或 `localhost`）提供，浏览器才会保存该 cookie；旧的 `csrf_token` cookie 会在下一次安全请求时
  被替换。
- **akio-http**：`middleware::limiter` 将 IPv6 客户端按 /64 计，最多保存
  `LIMITER_MAX_CLIENTS`（65 536）个桶，先遗忘空闲客户端，再遗忘已满分片中最旧的八分之一。

### 安全：审查中危问题对应的协议与解析加固

任务 M13-T22。

- **akio-tls**：握手完成后未加密发送的 TLS 1.3 告警（伪造的 `close_notify` 会截断数据流）以
  `unexpected_message` 拒绝。会话恢复现在遵守配置的客户端认证：要求客户端证书时，没有客户端证书的
  会话票据不会恢复；票据中的证书按当前的根证书和 CRL 重新校验。**akio-dtls** 的会话恢复采用同样
  规则。
- **akio-x509**：名称约束按规范化的 DNS 名比较（小写、去掉一个末尾的点），通配符 `*.parent` 会被
  排除 `parent` 下一级主机的约束所排除。
- **akio-http**：拒绝请求走私手法：含非数字字符的 `Content-Length`、多个不一致的
  `Content-Length`（HTTP/2 也是）、带控制字符或超过 4 KiB 的分块扩展。客户端拒绝分帧有歧义的响应
  （`Transfer-Encoding` 与 `Content-Length` 并存、多个不一致的长度），并拒绝发送含空格或控制字符
  的 URL、不是 token 的方法或头部名（防请求拆分）。
- **akio-epoll**：读被暂停（`hold_reads`）且对端挂断的连接不再因反复的挂断事件让事件循环空转；
  连接以套接字的错误关闭，或在恢复读之前被挂起。
- **akio（UDP）**：`udp_max_peers` 也限制已绑定 UDP 套接字的对端数。
- **akio-quic**：欠对端的 RETIRE_CONNECTION_ID 帧改为集合，上限为连接 ID 限额的四倍；让本端退役
  ID 快于发送速度的对端以 `CONNECTION_ID_LIMIT_ERROR` 关闭。
- **akio-h3**：被 QPACK 插入阻塞的字段段之后的帧最多暂存一个字段段加 256 KiB（超过则
  `H3_EXCESSIVE_LOAD`，客户端为 `TooLarge` 错误），SETTINGS 重复检查为线性时间。
- **akio-regex**：对编译结果为空的内容的重复（`(?:){1000}{1000}{1000}`）以“过大”拒绝，而不是编译
  数小时；量词链计入嵌套上限（`a{1}{1}...` 不再栈溢出）。
- **akio-webdav**：深度 COPY 只复制请求者可读的成员（其余在多状态响应中为 403），不会泄露 ACL
  隐藏的内容。MOVE 不变。
- **akio-bittorrent**：只接受向该对端请求过、偏移和长度都一致的块。哈希校验失败的分片：唯一发送者
  直接封禁，多个发送者各记一次（三次封禁）；被封禁的地址会断开，且不再拨号或接受。
- **akio-uring**：未正常结束 `run`（展开退出）而被丢弃的事件循环，在释放内核可能仍会写入的缓冲区
  之前，取消并收割所有在途操作。

### 安全：WebDAV 内存中暂存的 `PUT` 请求体、QUIC 乱序数据、DPDK 队列均有上限或独占

任务 M13-T21，来自对整个工作区的安全审查。

- **akio-webdav**：在内存中收集的 `PUT` 请求体（工作资源的请求体、没有线程池的服务器上的请求体、
  没有 `FileWriter` 的文件系统的请求体）在未设置 `max_put_bytes` 时没有上限，且前两种在检查请求之前
  就开始收集：匿名请求即可耗尽内存。这类请求体现在以 `max_put_bytes` 为上限，未设置时为 64 MiB
  （超过返回 413；声明长度更大的请求体一个字节都不读）。流式写入 `FileWriter` 的请求体保持原来的
  默认值（除文件系统空间外不设上限）。
- **akio-quic**：乱序的 STREAM 和 CRYPTO 数据以接收数据包切片的形式暂存，重叠的片段按各自偏移
  分别保存，对端在流量控制之内即可让每个连接占住数 GB 的接收缓冲区。乱序数据现在复制为互不重叠的
  段（重叠部分丢弃，接续的数据追加到前一段）；一个流最多每 KiB 接收窗口一段（至少 64 段），超过即以
  `FLOW_CONTROL_ERROR` 关闭连接；每个 CRYPTO 级别最多 64 段（`CRYPTO_BUFFER_EXCEEDED`）。按序数据
  仍不复制直接取用，前方有暂存段时现在也是如此。尚未做基准测试（DEV-PLAN 第 4 节）。
- **akio-dpdk**：两个协议栈可能同时轮询同一端口的队列（端口分别以编号和设备名指定，或旧栈已关闭但
  其线程仍在运行时打开了新栈），破坏驱动的描述符环。现在每个队列在被轮询期间被独占；第二次占用以
  `AddrInUse` 失败，打开设备时先等待该设备上已关闭栈的线程退出。

### 变更：MSRV 1.86；brotli 与 zstd 解码循环的 BMI2 副本

ADR-246，任务 M13-T01。最低支持的 Rust 版本现为 **1.86**（原为 1.85），这使 `#[target_feature]` 可以用在
安全函数上。在支持 BMI2 的 x86_64 CPU 上，akio-brotli 的命令循环和 akio-zstd 的序列与 Huffman 循环运行为 BMI2
编译的副本（位读取器的可变移位变成 SHRX，掩码用 BZHI），由 `is_x86_feature_detected!` 在运行时选择；其他 CPU
运行可移植副本，与之前相同。两个 crate 从 `#![forbid(unsafe_code)]` 改为 `#![deny(unsafe_code)]`，只允许这三处
分派调用，依据新的规则 22（docs/rules.zh-CN.md）：尽量少用 `unsafe`，用到的地方要有充分的测试。尚未做基准测试。

### 新增：后量子混合密钥交换 X25519MLKEM768（akio-crypto、akio-tls、akio-quic）

ADR-245。TLS 1.3（TCP 与 QUIC 上）默认协商 X25519MLKEM768（ML-KEM-768 与 X25519，
draft-ietf-tls-ecdhe-mlkem，`0x11ec`），与当前的浏览器、Go、rustls 和 OpenSSL 一致。客户端发送
X25519MLKEM768 和 X25519 两个密钥份额（ClientHello 增加约 1.2 KB），不支持混合组的服务端直接用
X25519 回应，无需 HelloRetryRequest；客户端发了混合组份额时服务端选它。
`ServerConfigBuilder::post_quantum(false)` 与 `ClientConfigBuilder::post_quantum(false)` 可关闭。
TLS 1.2 从不使用它。akio-crypto 新增 `mlkem768`（FIPS 203：密钥生成、封装、带隐式拒绝的解封装，
无依赖秘密的分支、下标或除法）和 `hash::Sha3_256` / `Sha3_512`；它通过 NIST ACVP 与 Wycheproof 的 ML-KEM-768 向量，
并与 RustCrypto 的 `ml-kem` 逐字节一致，akio 与使用 X25519MLKEM768 组的 rustls 双向互通。akio-quic：
`QuicServer::refused_connections` 每次被拒的连接尝试只计一次，不再按每个 Initial 数据报计
（混合组的 ClientHello 占两个）。尚未做基准：完整握手现在还要做一次 ML-KEM 密钥生成或封装。

### 变更：更短的 WebSocket 回显路径（akio-ws）

ADR-244，针对 ADR-243 剖析过的 WebSocket 与 aegon 的差距。短的带掩码文本或二进制帧只凭前两个字节
解码，不走通用帧头解析；`send_text` 与 `send_binary` 把短消息内联追加到本次读的批次，两字节帧头
直接写入；批次守卫借用会话的发送端，不再每次读都克隆。帧与顺序不变，无 API 变化。gpu51 上同轮
A/B，3 轮：`echo-ws-pipeline` 在 io_uring 事件循环上 1.019–1.029×（512 连接 21.60M msg/s，与
aegon 的 21.58M 持平），epoll 事件循环 1.024–1.034×，工作窃取 1.014–1.033×；`echo-ws` 在 ±1% 内；
`baseline` 持平。"每批数据回调读一次时钟、而不是每个回调一次"也测过，未落地：持平
（0.992–1.010×），不值得把 `akio_loop_callback_seconds_total` 和慢回调报告改成按批统计。

### 变更：gRPC 响应不带 `date`；重复的 HPACK 字面值不再重新解码（akio-grpc、akio-http、akio-h3）

ADR-243，来自 HttpArena 上 gRPC 和 WebSocket 与 aegon 的差距。akio-grpc 的响应不再自动加 `date`
（`GrpcServer::date_header(true)` 可恢复）：gRPC 的线上格式中没有它，grpc-go、grpc-java 和 gRPC C-core
都不发。这个默认值经用户确认，按照 gRPC 官方实现（ADR-238 为 HTTP/3 保留了默认的 `date`）。akio-http 新增
`Response::set_date_header` / `date_header`（HTTP/1、HTTP/2、HTTP/3 都遵守）和
`Context::stream_head` / `Detached::stream_head`（以 `Response` 作为响应头的流式响应）；其他响应仍带
`date`。HTTP/2 解码器保留最近一个"不索引"字段的 Huffman 编码值，下一个相同的值只比较、不解码：nghttp2
（h2load、curl）从不索引 `:path`。gpu51 上同轮 A/B（事件循环 + io_uring）：`unary-grpc` 在 256 / 1024
连接下 1.025× / 1.030×，与 aegon 持平；`unary-grpc-tls` 1.027–1.028×，领先 aegon；`baseline-h2` 和
`baseline-h2c` 请求数持平，每请求服务端 CPU 少 10–20%；`json-h2c` 持平。WebSocket 的差距（io_uring 上为
aegon 的 0.95–0.97）在 ADR 中做了剖析，未改动：剩下的是 UTF-8 校验、去掩码和逐条发送。

### 变更：HTTP/1 请求就地解析，简单响应按各部分直接编码（akio-http）

来自 HttpArena：akio 的 HTTP/1.1 落后于 viltrum 和 aegon。差距全部在用户态，在 gpu51 的 Zen 4
上主要是 load 等待无法转发给它的 store：请求、解析器的头和响应逐字段构造后又整体拷贝
（ADR-242）。HTTP/1 解析器现在填写线程备用的 `Box<Request>`，由 context 持有，用完交还给下一个
请求；没有东西要作用于响应时，`Context::text`、`bytes` 和 `json` 直接按各部分编码进发送队列。
线上字节相同，API 不变。同次 A/B，3 轮：`pipelined` 在 epoll 事件循环上 1.108 倍，io_uring 上
1.161 倍（10.17M req/s，viltrum 的 1.13 倍），work stealing 1.108 倍；`baseline` 1.015–1.024 倍；
流水线每请求用户态周期从 1866 降到 1403。

### 新增：`LockSystem::release`，UNLOCK 只查一次锁（akio-webdav）

来自 akit 的 WebDAV 基准。`UNLOCK` 先取锁（检查是谁的锁），再调用 `unlock(token, path)`，而放在别处的锁系统
会再取一次锁来检查：akit 的 `shared_locks` 因此要向 Redis 往返三次，fit 只要两次。现在 `UNLOCK` 只取一次锁，
不覆盖该 URL 时就在这里答 409，最后调用 `release(&lock)`；它是带默认实现的方法，在锁的根上调用 `unlock`，
每次调用都是一次往返的锁系统可以覆盖它，只删除令牌。gpu51 上，akit 的锁放在回环上的 Redis，对已存在的文件做 LOCK 与
UNLOCK（64 个客户端，两轮）：每个循环的脚本执行从 4 次降到 3 次，与 fit 相同；每秒循环数从 12,083 到 15,204
（+26%；fit 15,192），p99 从 8.6 到 6.5 ms。

### 修复：暂停后第一帧的 FEC 保护（akio-rtp、akio-webrtc）

ADR-241，akit decisions-pending 第 68 行。暂停超过一秒的发送流，下一帧时被当作空闲流测量，启用 NACK 时
混合模式随即关闭 FEC：暂停后一秒内的帧都无保护发出。现在这样的间隔之后的第一帧按暂停前流运行时的样子评估
（`ProtectionPolicy::resumed_protection`，配合 `last_frame`），丢包取当前的值。`protection(now)` 对空闲流
仍给出 0。

### 修复：承载隧道的 HTTP/2 连接按 relay 处理（akio-http、akio-socks）

ADR-240，akit decisions-pending 第 67 行。HTTP/2 流上的 `CONNECT` 隧道没有让连接免于按自身输出停读，
读方等待写方的客户端（Go 的 net/http2 Transport）可能与代理死锁。现在一个流成为隧道时，把它的连接标为
relay。HTTP/2 上 `StreamWriter::queued_bytes` 还计入连接的发送队列，`on_drain` 等到这个队列降到
`write_high_watermark`，所以隧道（以及流上提供的文件）按实际写出限速，而不是按分帧。

### 变更：大的 PROPFIND multistatus 以流式输出（akio-webdav）

ADR-239，来自 akit 的 WebDAV 基准。经服务器答复的 `PROPFIND` 超过 256 个资源时不再整体构建：multistatus
在池上以约 64 KiB 一段发出（chunked，无 `Content-Length`），每段的属性在只为这一段获取的请求区域下读取；
为客户端排队超过 256 KiB 时写出离开池，由流的 drain 恢复。不超过 256 个资源时以及经 `WebDav::handle` 时
照旧整体构建，字节相同。在 gpu51 上经 akit 对 10,000 个文件做 `Depth: 1`：8 个客户端时峰值 RSS 从 313 MB
降到 79 MB，64 个时从 495 MB 降到 116 MB，吞吐持平；1,000 个文件时每秒请求数少 3.7%。

### 新增：HTTP/3 响应可以不自动加 `date` 的选项（akio-h3）

ADR-238，用户的决定。`H3Config::date_header`，默认 `true`：设为 `false` 时不给没有 `date` 的响应添加
（服务自己设置的 `date` 照常发送），与 hyper 的 `auto_date_header(false)`、fasthttp 的 `NoDefaultDate`
一致。默认行为不变，符合 RFC 9110。gpu51 上 HttpArena `baseline-h3` 不带 `date` 时为 1.049×（2,137,906
对 2,038,905 请求/秒；fib 2,090,294），`static-h3` 持平。ADR-235 之后与 fib 剩下的差距就是这一个字段，
fib 的 HTTP/3 原先不发它。

### 变更：连接状态按使用顺序排布（akio-core）

ADR-237，跟进 ADR-229。`ConnInner` 和 `WriteState` 改为 `repr(C)`，一次读和一次发送访问的字段排在前面，
`async` 的 10 ms 延迟中被逐出缓存的连接只需读回 5 行，而不是 9 行。大小不变。gpu51 同次 A/B：`async` 每请求
DRAM 填充 epoll 降 15%、io_uring 降 13%（6 轮），epoll 用户态周期降 3.4%；两种后端在 `async`、`baseline`、`pipelined`
下吞吐持平（epoll 的成本在内核）。

### 变更：静态文件缓存分片，满后加 doorkeeper（akio-http）

ADR-236，跟进 fit 的 I229。`Files` 的每次填充和淘汰都在整个缓存唯一的一把锁下进行，并在锁内线性查找其环
（64 MiB、8 KiB 文件时每次未命中要查几千个路径），而且每次未命中都会保存。现在每个分片（默认 32 个，
`max_cache_bytes` 较小时更少）有自己的 CLOCK 环和上限份额，由带种子的哈希选择；分片满后，路径只有在近期
第二次被读取时才保存（两位的 doorkeeper）。I/O 线程上的命中不再等待分片锁：填充持有时，请求转到磁盘池。
比分片份额更大的文件照常返回但不保存。gpu51 上 210 万个随机 8 KiB 文件、512 连接：每秒 2,076 到 248,357 个请求（119.7 倍，nginx 的 74.8%），每请求 CPU 从 520 µs 到 31.9 µs；热点文件不变（`bench/results/files-cache-shards-2026-12-04`）。

### 变更：默认不给对端编码器 QPACK 动态表（akio-h3）

ADR-235，用户的决定。`H3Config::qpack_max_table_capacity` 与 `H3ClientOptions::qpack_max_table_capacity`
默认为 0，与 quiche、fib 一致；仍可配置，常用值为 4096。本端自己的编码器不变。gpu51 上对比 main：HttpArena
`baseline-h3` +2.7%（fib 比 main 高 5.4%），`static-h3` +0.9%，`quic-bench h3` +19%。来自会用这张表的客户端的
请求在线上约多 37 字节，服务端每个请求的 CPU 多 4.7%。

### 变更：poll 把连接交回运行它上一轮的 worker（akio-epoll）

ADR-230。工作窃取里，一次 poll 收集到的连接以前都放进做 poll 的 worker 的队列，跑满时一个连接几乎每个
请求都换 worker。现在连接在运行它上一轮的 worker 醒着时回到那个 worker。gpu51（8 个 worker）上：
`baseline`、`pipelined`、`echo-ws` 吞吐 +0.5–2.6%，p99 低 20–46%，latency-1m 平均低 4–13%；64 个连接里
有 4 个重连接的 skew-bench 少 5.4%。

### 新增：供网关处理器使用的 akio-webdav（akio-webdav）

ADR-232（akit A333）。`WebDav::pool` 让文件系统工作在指定的池上运行，等待超时答 503 并带
`Retry-After`；`read_only`、`hide`、`listing`、`max_xml_bytes`、`max_propfind_responses` 和
`extensions(false)`（只提供 RFC 4918）；`principal` 指明每个请求的用户，锁令牌只在其用户的请求中有效
（设置 `authenticate` 时同样如此，这是修复）；`on_put` 和 `on_refused` 回调；`LockSystem` trait 及
`Lock`、`NewLock`、`LockError`，以及有上限、可列出的 `MemLocks`，经 `lock_system` 或 `mem_locks` 指定；
`state` 和 `with_state` 让同一目录树上的服务器共享锁、属性、ACL、版本和区域占用。状态文件的锁行增加持有者。

### 变更：io_uring 预留缓冲分段填充、按负载流转；更小的 `LoopConn`（akio-uring、akio-epoll、akio-timer）

ADR-233。Linux 6.12 及以后，io_uring 事件循环注册预留缓冲 ring 时带 `IOU_PBUF_RING_INC`，内核一次接
一次地填同一块缓冲，而不是每次读占一块；更早的内核照旧按整块取用。1024 块中只有 `live` 块在流转：从
64 开始，一批完成事件用掉一半或某次接收发现 ring 为空时翻倍，连续 4096 批用不到四分之一时减半。退出
流转的缓冲用 `madvise(MADV_DONTNEED)` 归还，不用定时器。`Option<TimerId>` 为 8 字节（原 12），事件循
环的 `LoopConn` 在 epoll 上为 128 字节（原 152），在 io_uring 上为 160（原 200）。gpu51 上的
HttpArena：io_uring 的匿名内存峰值在 32000 连接的 `async` 下低 21 MiB，在 `baseline` 和 `pipelined`
下低 23–26 MiB；`baseline` 和 `pipelined` 的吞吐不变，`async` 持平（6 轮 1.003 倍，少 26 MiB）。

### 变更：分离请求的 `Finish` 只在有内容时才装箱；每批循环定时器只读一次 `Date`（akio-http、akio-core）

ADR-229。`Detached` 不再内联携带响应的收尾状态（约 200 字节），只在设置了过滤器、额外字段、
span、异步任务或观察者时，才在 `detach()` 时装箱，所以普通的 `ctx.after(..)` 或 `detach()`
应答在等待期间小了这么多。`timer::fire` 给每批到期的循环定时器编号，新增的隐藏接口
`akio_core::timer::firing()` 返回当前批次编号；同一批发出的响应共用一次 `Date` 读数，和一次读
内的响应已有的做法一样。gpu51 上 HttpArena `async` 32000 连接：两种后端的匿名内存峰值都低约
3.7 MiB；吞吐在 io_uring 上为 1.030 倍（在轮次波动之内），在 epoll 上为 1.000 倍。ADR 也记录了
epoll 在这个场景的差距为何在内核：延迟 49 ms，超过延迟 ACK 的 40 ms 下限，内核多发约 45% 的
TCP 段。

### 修复：HTTP/1 流式请求体的超时从放开读取时算起（akio-http）

ADR-231。处理器暂停流式请求体读取（`BodyReads::hold`）期间设置的请求体截止时间，可能在放开之后、
I/O 线程下一次读之前到达，看到读取已不再暂停，于是关闭连接：客户端因无法发送的那段时间被判超时。
现在服务器记录放开的时刻，这样的到期会重新设置 `HttpConfig::body_timeout` 自放开以来剩下的时间，
放开之后客户端有完整的超时。`server_holds_a_streamed_body_and_paces_by_drains_http1` 的偶发失败
（macOS，`Err(Closed)`）就是这个原因；新测试
`a_body_timeout_due_as_held_reads_resume_counts_from_the_resume_http1` 在没有修复时每次都失败。

### 变更：工作窃取的 driver 数随 worker 数变化；`AKIO_WORK_STEALING_DRIVERS`（akio-epoll、akio）

ADR-227。driver 模式下默认 driver 数改为每四个 worker 一个，至少 1 个、最多 8 个（8 个 worker 时
2 个，和 ADR-226 一样；7 个 worker 及以下 1 个；16 个时 4 个）。`WorkStealingConfig::pollers` 为 0
时由 `AKIO_WORK_STEALING_DRIVERS` 设置，数量限制在 worker 数以内。worker 数的默认值本来就考虑了
CPU 亲和性和 cgroup 的 CPU 限额。gpu51 上 4 个 worker 时，一个 driver 对比两个：latency-10k 每请求
9.16 对 10.39 µs，skew-bench p99 1 对 1.08–1.23 倍。

### 修复：面对逐帧归还额度的对端，HTTP/2 的 DATA 帧不再越来越小（akio-http）

ADR-228。HTTP/2 服务端发送响应和客户端发送上传时，只要有任何窗口打开就立即发出一帧。面对每收一帧就
归还一次窗口的对端，被截短的帧保持被切开，各部分又被再次切开，直到每帧只剩几个字节：akit 的一个 h2c
上传测试从每 4 MiB 约 600 帧涨到 60 MiB 之后的 646,500 帧，64 MiB 的耗时从 1.4 s 变为最长 135 s。现在
打开的窗口小于对端初始流窗口的四分之一（最多 65,535 / 4）时，流会等待，除非排队的数据能全部放下。

### 变更：工作窃取在两个 driver 之上的 hub 里等待（akio-epoll、akio-sys）

ADR-226。driver 模式下工作窃取默认有两个 driver（只有一个 worker 时一个），空闲 worker 在 hub
里等待，而不是在某一个 driver 上；hub 是一个注册了各 driver 描述符的 epoll（kqueue）实例，
driver 有事件时唤醒一个等待者去 poll 它。只有一个 driver 时，worker 池可能停在约 560 个任务
一直排队的状态，latency-1m 维持在约 1 ms；在 gpu51 上（8 个 worker），latency-1m 平均延迟从
0.78–1.04 ms 降到 0.16–0.36 ms，p99 从 4.4–9.9 ms 降到 2.2–3.4 ms，代价是每请求 CPU 在每秒
100 万请求时多约 9%，每秒 1 万请求时多约 13%。应用设置的 `WorkStealingConfig::pollers` 保持
不变；`pollers: 1` 就是原来的行为。akio-sys 新增 `Poller::share`、`Poller::as_raw_fd`、
`Poller::add_edge_read` 和 `Waker::new_edge`。工作窃取的 trace 多输出两行（排队等待、两次 poll
之间的间隔、每次 poll 时的积压、steal、空闲时间）。

### 变更：`LocalFs` 检查路径时不再 canonicalize（akio-webdav）

`LocalFs` 原先通过 canonicalize（`realpath`：对整个本地路径的每一段做一次 `readlink`）确保每个请求路径留在根目录内，
每个请求要做好几次。现在它对根目录之下的每一段做一次 `lstat`，只有路径中含符号链接时才 canonicalize；拒绝的情形
不变。gpu51 同次运行：`MOVE` +10–29%，`COPY` +3–21%，`PROPFIND` +18%，`GET` 4 KiB +10%。与 Go 的
`golang.org/x/net/webdav` 的首次对比见 docs/BENCHMARKS.zh-CN.md（`tools/bench/webdav.sh`）。API 不变。

### 变更：HTTP/1 头部解析更快（akio-ws、akio-buf）

ADR-225。`akio_ws::http1` 的字节类扫描（请求目标、字段值、行尾）移入新的 `#[doc(hidden)]` 模块
`akio_buf::scan`：x86_64 上一段的前 32 字节用 SSE2，之后在 CPU 支持时用 AVX2；其他平台用 SWAR。字段名与
字段值在找到它们的同一遍中存下，头部文本先做 ASCII 检查再考虑 `from_utf8`。gpu51 同次运行：完整头部耗时为
httparse 的 0.86–0.97 倍（原 1.06–1.13 倍）；HttpArena pipelined +1.9–2.1%，baseline +0.7–0.8%。与 httparse
（开发依赖）的差分测试检查 200,000 个随机头部，以及一组边界情况的每一种截断。API 不变。

### 修复：空 `PUT` 得到应答（akio-webdav）；`Context::body_streams`（akio-http）

ADR-212 互操作。rclone 和访达上传空文件时发出的 `Content-Length: 0` 的 `PUT` 得不到应答，连接被关闭：没有请求体
的请求即使 `body_mode` 要求流式，akio-http 也整体分发，于是上传的请求体 sink 永远收不到 `End`。akio-http 新增
`Context::body_streams`，表明请求体是否还会通过 `on_body` 到达；akio-webdav 只在这时才流式处理 `PUT`。litmus 0.18
对 `MemFs` 与 `LocalFs` 现在 106 项全部通过；rclone、cadaver 和 macOS `mount_webdav` 都能正常使用示例服务器。

### 变更：PBKDF2、HMAC、MD5 与 SHA-512 更快（akio-crypto）

ADR-222 补充 2。HMAC 的外层哈希与 PBKDF2 的迭代直接在哈希状态上用固定填充的块计算（SHA-1、SHA-2），MD5 完全展开，
x86_64 上有 AVX2 和 BMI2 时 SHA-512 在向量上计算消息调度、与轮函数交错执行。gpu51 上与 RustCrypto 同轮对比：
PBKDF2-HMAC-SHA1 4096 轮 0.54 ms 对 0.57 ms（此前 0.82–0.87 ms），HMAC-SHA1 100 B 1.04 倍，MD5 1.01 倍，SHA-512
1.19–1.22 倍；AES 单块按 KCP 的 CFB 链式加密为 1.00 倍。`Hash` 增加两个 `#[doc(hidden)]` 的默认方法，可见的 API 不变。

### 变更：SHA-512 与 base64 编码更快（akio-crypto）

ADR-222 补充。SHA-512 / SHA-384 的压缩函数每 16 轮展开一次；`base64::Engine::encode` 直接写进最终长度的缓冲区，
每步处理 24 个输入字节。gpu51 上同轮对比：SHA-512 是 RustCrypto `sha2` 的 0.92 倍（此前 0.66 倍），base64 编码是
`base64` crate 的 0.98 倍（此前 0.74 倍）。安全代码，API 不变。

### 新增：HTTP/1 响应直接编码进发送队列，配置项，默认关闭（akio-http、akio-core）

ADR-223，ADR-215 的后续。`HttpConfig::encode_into_send_queue`（默认 `false`）。开启后，处理函数在返回前给出、
且事件循环正在攒批这次读的写出时，响应直接编码进连接发送队列的尾部缓冲区，不再先编码进单独的缓冲区再拷过去。
其他情况（TLS、kTLS、io_uring 有发送在途、之后或从其他线程发出的响应、文件 body）走原来的路径，两种情况发出的
字节相同。适合每次读有多个小响应的场景（流水线客户端、内联作答的处理函数）；编码响应期间持有连接的写锁。
HttpArena，3 轮，关闭对开启：`pipelined` 工作窃取 1.030 倍，epoll 事件循环 1.033 倍，io_uring 1.027 倍；
`baseline` 不变。HttpArena 的 entry 开启了它。

### 变更：AES-CTR 整个循环在 AES 指令上运行，有 AVX-512 时用 VAES（akio-crypto）

ADR-222。`Aes::apply_ctr`（SRTP 的 AES-CM、KCP、kcptun、SRT）在向量寄存器中生成计数器块，整个缓冲区只调用
一次 AES-NI / ARMv8 AES 代码；在有 VAES 和 AVX-512 的 x86_64 上，完整的 256 字节组在 512 位向量上每次处理
16 个分组。gpu51 上与 RustCrypto 的 `ctr` + `aes` 同轮对比：1400 字节 2.04 倍，16 KiB 2.61 倍（29.1 GB/s），
没有 VAES 时为 1.30 倍和 1.12 倍；此前是 0.92 倍和 0.76 倍。API 不变。

### 新增：零依赖的 JSON 写出模块（akio-http）

ADR-221，2026-12-01 HttpArena 测试 EventLoops 后续的第 4 项。`akio_http::json` 把 JSON 写进 `Vec<u8>`：
`ToJson` trait（字符串、数字、`bool`、`Option`、切片、`Vec` 等），用闭包写对象和数组、自动加逗号的
`json::object` / `json::array`，在编译期准备并检查字段名的 `json_key!`，为结构体生成 `ToJson` 实现的
`json_object!`，以及发送 `application/json` 响应的 `Context::json(status, &value)`。字符串每次检查 8 字节，
整数每次写四位；没有 `unsafe`。写出 HttpArena entry 的响应用 1.98 µs，`serde_json` 是 4.83 µs；`json-h2c`
1.67–1.70 倍，`json-comp` 1.19–1.21 倍，`json-tls` 速率相同、CPU 更少。fuzz 目标 `json_write` 检查写出的内容
能解码回输入。

### 变更：接受的 TCP 连接继承 `TCP_NODELAY`，并由 `accept4` 直接设为非阻塞（akio-sys、akio-epoll、akio-uring）

ADR-219，2026-12-01 HttpArena 测试 EventLoops 后续的第 2 项。监听的 TCP 套接字设置 `TCP_NODELAY`，Linux 上
它接受的连接会继承；连接以 `SOCK_NONBLOCK | SOCK_CLOEXEC` 接受（epoll 上用 `accept4`，io_uring 上用 multishot
accept 的 SQE）：所有后端和调度方式下，每个接受的连接少两次系统调用。监听套接字不接受该选项时，它的连接，以及
主动拨出的连接和 Unix 域套接字，仍按原来的方式设置。epoll 事件循环改为第一次读时才分配读缓冲区，和工作窃取的
worker 一样（ADR-210）。HttpArena `limited-conn`（每 10 个请求重连一次）：工作窃取 1.012 倍，事件循环在 0.5% 以内；
其余各项在两次构建之间的波动范围内。akio-sys 新增（Linux）：`accept_tcp`、`set_listener_nodelay`。

### 新增：单独停止实例池中的一个作业（akio-wasm）

ADR-218，akit A327。`InstancePool::submit` 和 `submit_to` 返回 `JobHandle`（原先返回 `()`）。它的 `interrupt()`
把等待中的作业从队列中取出、不运行，其完成回调得到新的 `JobError::Interrupted`；作业运行时，则让该作业的调用以
`Trap::Interrupted` 陷入并重建实例，与 `close` 对所有作业所做的一样。池中其他作业以及该实例的下一个作业都不受
影响。`PoolStats::withdrawn` 计数未运行就被取出的作业。

### 变更：io_uring 上排队的大块输出由循环立即写出（akio-core）

ADR-217，2026-12-01 HttpArena 测试 EventLoops 后续的第 3 项。在用环形发送的连接上（io_uring，
ADR-106），flush 时队列里有至少 64 KiB，就由循环立即 `send` 写出，不再描述一次环形发送、等循环下一次
`io_uring_enter`。整批处理完再提交时，大响应已经出了 CPU 缓存，内核只能从内存读回：HttpArena 的
`static-h2` 在 io_uring 上只有 epoll 的 0.77–0.80×。现在是 io_uring 上 `main` 的 1.22×（256 连接）和
1.27×（1024），epoll 的 0.98–0.99×；其他 profile 都在 ±1% 以内。更小的队列仍走环形发送。库的默认后端
不变；HttpArena 的事件循环条目改用 io_uring（`echo-ws` 是 epoll 条目的 1.12×，aegon 的 0.97）。

### 新增：完整的 RFC 3253、主体资源与组、SEARCH 查询模式（akio-webdav）

ADR-214：
- RFC 3253 核心之外的特性：
  - 版本历史，以及 `locate-by-history` 和 `expand-property`；
  - 工作区（`MKWORKSPACE`，以及从已有版本执行 `VERSION-CONTROL`）；
  - `UPDATE` 和 `LABEL`，以及 `Label` 头；
  - 工作资源，以及带合并集的 `MERGE`；
  - 基线（`BASELINE-CONTROL`、配置检入、基线集合、`compare-baseline`、`UPDATE` 到基线）；
  - 活动（`MKACTIVITY`、`activity-set`）；
  - 版本化集合；
  - `DAV:options` 请求体。

  这些资源位于 `<prefix>/.webdav/` 下。
- 主体资源位于 `<principals>/<name>`，由 `WebDav::directory(Directory)` 提供。组主体（`Principal::Group`）也匹配
  嵌套组的成员。支持 RFC 3744 的 `acl-principal-prop-set`、`principal-match`、`principal-property-search` 和
  `principal-search-property-set` 报告。
- `DAV:basicsearch` 的 SEARCH `query-schema-discovery`。SEARCH 现在只锁住它查询的范围。

变化：版本地址改为 `/.webdav/history/<h>/<n>`（`?version=N` 仍可读取）。删除受版本控制的资源后，其历史保留。

### 新增：WebDAV 的访问控制、版本控制、SEARCH、配额和持久化状态；流式上传（akio-webdav）

ADR-213 解除了 ADR-212 列出的限制：
- `PUT` 请求体通过新增的 `FileSystem::create_writer` 流式写入文件系统，结束时整体替换文件。`LocalFs` 先写临时
  文件再重命名。上传不再受 `HttpConfig::max_body_bytes` 限制，改由 `WebDav::max_put_bytes` 限制。
- 请求只锁住它涉及的那部分目录树（区域锁），不再锁整棵树。
- `WebDav::persist(dir)` 让锁、死属性、ACL、所有者和版本在重启后保留。
- 多个字节范围应答 `multipart/byteranges`。`FileSystem::quota` 提供 RFC 4331 的配额属性。
- 访问控制（RFC 3744）：`authenticate` / `basic_auth`、`Ace`、`Principal`、`Privilege`、`ACL` 方法、
  `default_acl` / `set_acl`、继承的 ACL、所有者，以及 ACL 相关属性。
- 版本控制（RFC 3253 核心）：`VERSION-CONTROL`、`CHECKOUT`、`CHECKIN`、`UNCHECKOUT`、`PUT` 时自动版本化、
  `REPORT DAV:version-tree`，版本地址为 `?version=N`。
- 支持 `DAV:basicsearch` 的 `SEARCH`（RFC 5323）：条件、排序和数量限制。

### 新增：WebDAV 服务端（akio-webdav）

ADR-212。基于 akio-http 的新 crate，实现 RFC 4918 的第 1 类和第 2 类。`WebDav` 是一个 `Service`，存储是
`FileSystem` trait，随附本地目录（`LocalFs`）和内存目录树（`MemFs`）两种实现。它支持：
- `OPTIONS`、`GET`/`HEAD`（条件请求、单个范围）、`PUT`、`DELETE`、`MKCOL`；
- `COPY` 和 `MOVE`（`Destination`、`Overwrite`、`Depth`）；
- `PROPFIND`（深度 0、1 或 infinity；`allprop`、`propname`、`prop`）和 `PROPPATCH`（死属性，全有或全无）；
- `LOCK` 和 `UNLOCK`：独占和共享写锁，带令牌、超时和刷新，并依据 `If` 头检查。

请求路径经过规范化，`..` 无法离开目录树；`LocalFs` 拒绝指向根目录外的符号链接。锁和死属性保存在内存中。
`examples/webdav-serve.rs` 可以把一个目录作为 WebDAV 服务。

### 修复：启用 HTTP/2 的服务器能接受以扩展方法开头的连接（akio-http）

ADR-212。启用 HTTP/2 时（默认如此），如果连接的第一个请求使用 RFC 9110 九个方法之外的方法（WebDAV 的
`PROPFIND`、`MKCOL`、`LOCK` 等），收到 24 个字节后就会得到 HTTP/2 的 `GOAWAY`。现在任何方法 token 后跟空格都
被当作 HTTP/1。

### 修复：UDP 连接上的 `hold_reads`

对 UDP 连接调用 `Conn::hold_reads(true)` 会被忽略：数据报照常交给 `on_data`。一个监听器的对端共用它的套接字，无法单独暂停；现在处于暂停的 UDP 连接收到的数据报会被丢弃，就像接收缓冲区满时那样（仍计入已接收）。

### 变更：工作窃取的 worker 在第一次读时才分配读缓冲（akio-epoll）

ADR-210，2026-11-30 HttpArena 报告第 7 项（常驻内存）。工作窃取的 worker 不再在启动时分配
`Config::read_buffer`（64 KiB），而是在第一次读时分配，从不读的 worker 不占这块内存。事件循环不变。
同一个 ADR 拆开了 HttpArena 条目的内存：空载 77 MiB 里有 76 MiB 是 mimalloc 3 在 42 个线程上的透明大页
（`allow_thp`）。设 `MIMALLOC_ALLOW_THP=0`、让 TCP listener 共用一组线程（ADR-130），再加上这项改动后，
条目在 1024 个连接时从 87 MiB 降到 14 MiB，4096 个连接时从 130 MiB 降到 47 MiB，吞吐不变。性能调优指南
新增一节常驻内存；线程一节改为说明 listener 默认共用一组线程。

### 修复：重新回来的 peer 不再被当作重复而拒绝（akio-bittorrent）

同一主机以同一方向、用已连接的 peer ID 建立的第二个连接（该 peer 删除种子后又立即添加，而本方还没看到其第一个连接
关闭，那个关闭可能稍后才在另一个 I/O 线程上到达）现在替换旧连接。之前它被拒绝，peer 要等完 30 秒的拨号退避：立即
再次请求的种子（akit 的 `bt_stream`）在 30 秒内拿不到元数据。双方同时拨号（方向相反）时，仍保留较小 peer ID 发起的那个。

### 变更：io_uring 事件循环在一批完成事件中途触发到期定时器（akio-uring）

ADR-216 补充。io_uring 事件循环原来在每批完成事件处理完之后才触发一次循环定时器，发送在下一轮开头才提交。现在和
epoll 循环一样，每处理 64 个完成事件也触发一次到期定时器，并立即提交它们发出的数据。HttpArena 对 `main` 3 轮，
io_uring 事件循环：`async` 1.023 倍；其余各项在 ±1% 以内，`json-comp` 1.01 倍。同一次运行还测到：减小每批事件数
（256 个）没有额外收益（epoll 下 `async` 1.003 倍）；测到的每一项 io_uring 都快于 epoll（`async` 1.23 倍，
`baseline` 1.13 倍）。

### 变更：事件循环在大的 poll 批次中途触发到期定时器（akio-epoll）

ADR-216，2026-12-01 HttpArena 报告 EventLoops 第二批第 1 项。epoll 事件循环原来每个 poll 批次只触发一次循环定时器
（`Context::after`），而负载下一批 1,000–2,000 个连接要约 14 ms，所以 10 ms 的定时器最多会晚一整批。现在在批次里每
处理 64 个事件也触发一次到期定时器，并立即发出它们写入的数据。有待触发的定时器时，每 64 个事件读一次时钟；没有时
不读。工作窃取和 io_uring 循环不变。HttpArena 对 `main` 3 轮：事件循环下 `async` 1.079 倍；其余各项在两种调度下都在
±1% 以内，只有 `json-comp` 下降，这是两个重新构建的镜像共有的。

### 变更：减少每个 HTTP/1.1 请求的用户态开销（akio-ws、akio-http、akio-core）

ADR-215，ADR-211 的后续。akio-ws 的请求解析器对完整头部只做一次 UTF-8 校验，再从中切出方法、目标和字段名（原来逐个
校验）；akio-http 也从同一段文本里取字段值，不再逐个校验。不是 UTF-8 的头部仍回 400。编码响应时，常用状态码直接拷整行
状态行，字段名先按长度匹配，`Date` 按定长拷贝。`Request::path` 和 `query` 用字节循环找 `?`。只有带 `Upgrade` 字段的
请求才做 `h2c` 升级检查。I/O 线程上的处理函数若在返回前作答，响应不经有序队列的锁直接发出：它的位置是内联位置
（`Conn::reserve_inline_response`，不出现在文档中），其他任何用法都会把它放回队列，所以流水线响应的顺序不变。公开
API 没有变化。HttpArena 对 `main` 3 轮：`pipelined` 工作窃取下 1.043 倍，事件循环下 1.051 倍；`baseline` 分别为
1.010 倍和 1.012 倍。

### 变更：HTTP/1.1 流水线响应共用缓冲区，只读一次时钟（akio-core、akio-http）

ADR-211，2026-11-30 HttpArena 运行后续事项第 4 条。在事件循环的回调里，排在已入队数据后面的小 owned
缓冲区（不超过 1 KiB）拷进队尾并立即还回池里，和 ring 发送原来的做法一样：一次读到的 16 个流水线请求，
16 个响应排成一块，用一次 `send`（ADR-207）发出，原来是带 16 个 iovec 的 `writev`。单个响应照旧原样入队，
不拷贝。HTTP/1.1 的 `Date` 字段每次读只读一次时钟，而不是每个响应读一次。HttpArena 工作窃取，3 轮：
`pipelined` 是 `main` 的 1.054 倍（1.049–1.058）；`baseline` 0.995 倍（0.987–1.004，噪声内）。

### 修复：TUN 设备的 IPv6 地址添加后即可使用（akio-sys、akio-tun）

ADR-096 更新。在 Linux 上，IPv6 地址现在通过 route netlink 以 `IFA_F_NODAD` 添加（`akio_sys::if_add_addr`、`TunConfig::address`、`TunControl::add_address`）。对已启用的接口，调用在内核有了该地址的本机路由后返回（最多一秒）。`TunDevice::create` 现在先启用设备再添加地址。

过去用 `SIOCSIFADDR` ioctl 添加的地址在内核的地址处理任务运行之前处于暂定状态，也没有本机路由：期间发往它的数据包不会在本机交付，绑定它也会失败，设备创建后立即写出的回复可能丢失。

### 变更：epoll 上的 WebSocket 回显每次读少一次复制、系统调用更便宜（akio-core、akio-ws）

ADR-207，HttpArena 2026-11-30 第 5 条。两处改动都在两种调度共用的路径上：
- 发送队列只有一个字节块时用 `send` 代替 `writev`（epoll 和 kqueue 上的所有协议）。
- 普通 WebSocket 会话的批量数据（ADR-114）在 `on_data` 结束时、队列为空的情况下直接写出，不再复制进队列等事件循环刷新
  （`ConnInner::send_admitted_last`，文档隐藏）。应用自己的 `cork` 和 io_uring 的 ring 发送仍和以前一样进队列。

gpu51 上的 HttpArena，工作窃取，3 轮：echo-ws +4–6%，echo-ws-pipeline +3–4%，echo-ws-limited +0–2%；每条消息的周期数少 4–5%。
工作窃取下不会用到 io_uring 后端（它总是用事件循环），所以经由 ring 发送对工作窃取不适用；工作窃取和事件循环剩下的差距来自
worker 停放，不在 WebSocket 路径上。

### 新增：HTTP/1 客户端的 `Expect: 100-continue`；服务端按顺序发送 `100 Continue`

ADR-209，akit A332。新增 `ClientOptions::expect_continue_timeout`（默认 `None`）和
`ClientRequest::expect_continue_timeout`。请求体整体给出且带 `Expect: 100-continue` 字段的请求会先只发请求头，暂扣请求体，直到收到 `100 Continue` 或等待结束（届时照样发送，RFC 9110 §10.1.1）。若先收到最终响应，请求以该响应结束，请求体不发送，连接关闭（随后的 `307` 会把请求体只发一次到目标）。

服务端的 `100 Continue` 占用自己的响应位置，排在更早的流水线请求的响应之后。流式处理函数现在先根据请求头运行：它已作答、拒绝请求体或要关闭连接时不发送 `100`。

### 变更：工作窃取在低负载时少花 CPU（akio-epoll）

ADR-205。worker 没有工作、而本池其他 worker 都已 park 或阻塞在 driver 里时，现在直接到 driver 里等待，
不再先做非阻塞 poll 和自旋（这时没有别人能排入新的轮次）。HttpArena latency-10k：每个请求的服务端 CPU
11.6 → 10.0 µs（事件循环 9.5），每个请求 1 次 `epoll_wait`，原来 1.9 次；latency-1m、baseline、async
以及倾斜负载下的均衡检查不变。没有 API 变化。

### 修复：在 epoll / kqueue 事件循环上，从其他线程设置的读暂停在调用返回后即生效

从其他线程调用 `Conn::hold_reads(true)`（以及 `hold_reads_for`）时，epoll / kqueue 事件循环可能仍放过一次读取：循环通过唤醒得知暂停，而唤醒在数据所在那批 I/O 事件之后才处理。现在循环在每次读取前检查暂停。文档已注明：调用返回后暂停即生效，无论从哪个线程调用；连接所在线程上已在进行的一次读取仍可能交付。

### 修复：内核没有内存创建 ring 时的 io_uring 循环；提供的缓冲区在用到时才驻留

在空闲内存充足的主机上，`io_uring_setup` 在负载下会以 `ENOMEM` 失败（`Engine::add_listener` 或 `build` 返回 `Cannot allocate memory`）。内核把一个 ring 的 64 KiB 提交项和约 70 KiB 的完成环（默认 1024 / 4096 项）分配为 4 阶和 5 阶的连续页块。内存碎片化时它会放弃这么大的块，而逐页的后备分配（Linux 7.0）在竞争下会返回不足的页数且不做回收。现在发生这种情况时，循环改用 256 项的 ring 并给出警告：它的块是 2 阶和 3 阶，页分配器不会放弃这类块。最终的 `ENOMEM` 会说明 ring 的大小以及 ring 内存记在哪里。

每个 io_uring 循环提供的缓冲区（1024 × 读缓冲大小，默认 16 MiB）原先在循环启动时就被整块写入。现在它们是一块匿名映射，内核在缓冲区第一次被接收写入时才分配页面。16 个各有 16 个循环的引擎空闲时 RSS 从 4.3 GB 降到 100 MB。

### 变更：gzip 的 CRC-32 使用 CPU 指令，重置时保留哈希表（akio-deflate）

ADR-206，2026-11-30 HttpArena 报告第 8 项（`json-comp`，落后用 libdeflate 的 aegon 9%）。akio-deflate
仍是安全 Rust，所有级别的输出都不变：
- `Crc32` 改用 akio-crypto 的 CRC-32（运行时选择 PCLMULQDQ / ARMv8 CRC32）：4–8 KiB 从 1.5–3.0 µs 降到
  79–130 ns。akio-deflate 现在依赖 akio-crypto；akio-crypto 新增 `crc::Crc32::from_value` 与
  `crc::Crc32c::from_value`。
- `Deflater::reset` 不再清空哈希表：下一个流在窗口中接着上一个流开始，输出仍与新建的压缩器相同。

HttpArena `json-comp` 提高 23%（4096 连接 274.2k 对比 222.5k req/s）；4–8 KiB 的响应体从 7.4–11.2 µs 降到
3.8–6.5 µs，约为 libdeflate 级别 1 的一半。与 libdeflate 相同思路、
使用动态 Huffman 编码的级别 1 也测过，没有保留（req/s −7%，响应小 20%；见 ADR-206）。

### 变更：时间轮的槽改为侵入式链表（akio-timer、akio-core）

ADR-208，对应 2026-11-30 HttpArena 报告第 6 条。`akio-timer::Wheel` 把每个槽改为穿过 slab 的双向链表，
并给每级加一个位图：slab 长好之后挂定时器不再分配内存；取消的定时器立即归还它的项（以前要等到它所在的槽
轮到时才归还，所以提前取消的单请求截止时间会在整个截止时间内占着内存：`wheel-bench` 里 1,600 万个 30 s 截止时间
之后是 573 MiB，现在 4 KiB，并且快 2.4 倍）；`next_deadline` 变成 O(1)；
`advance` 跳过空 tick；同一个 tick 到期的定时器按挂的顺序触发。循环定时器（`akio::timer::after`）不再在
每次没有任务到期的循环里释放、再重新分配到期任务的缓冲区。剖析表明 HttpArena 的 `async` 测的并不是定时器：
work stealing 下每个 worker 都是 100%，定时器代码不到 CPU 的 0.5%，而内核的 TCP 工作占 79%。API 不变。

### 新增：LZ4 与 Snappy 编解码（akio-lz4、akio-snappy）

ADR-204，akit A330。为 Kafka 和 Pulsar 用到的编解码新增两个内部 crate，用安全 Rust 编写，不依赖其他 crate：
- `akio-lz4`：`compress_frame` 按 Kafka Java 客户端的方式写出 LZ4 帧格式；`decompress_frame`
  能读取 `lz4(1)` 写出的任何帧。另外提供原始块的 `compress_block` / `decompress_block`，以及 `xxh32`。
- `akio-snappy`：原始 Snappy 用 `compress` / `decompress`；`compress_xerial` 按 snappy-java 的方式写出
  xerial 分帧；`decompress_any` 两种格式都能读取。

每个解码器都接受一个输出上限，并在分配内存前检查它。

### 新增：使用 OAEP 的 RSA 加密（akio-crypto）

ADR-203，akit A329。`rsa::PublicKey::encrypt_oaep(hash, msg, label)`（RFC 8017，MGF1 使用同一散列，与 Go 的
`rsa.EncryptOAEP` 以及 OpenSSL 用 SHA-1 的 `RSA_PKCS1_OAEP_PADDING` 相同）和 `max_oaep_len`；
`rsa::PrivateKey::decrypt_oaep`，其填充检查以常数时间进行且只有一种失败；`rsa::PublicKey::from_spki_der` 和
`from_pem`（`PUBLIC KEY` 或 `RSA PUBLIC KEY`）。与 Go 的密文逐字节对照，并通过 Wycheproof 的 OAEP 向量。

### 新增：MD4（akio-crypto）

ADR-202，akit A331。`hash::Md4`（RFC 1320），形状与 `Md5` 相同，用于 NTLM 的 NT 散列。

### 修复：一个 KCP 接收批次用一个数据报确认，而不是每个分片一个（akio-kcp）

会话以前每读一个数据报就 flush，于是每个数据报都引出一个单独的确认数据报，每个确认又让发送方 flush
一次：数据报约多一倍，大块传输时接收缓冲溢出并引起重传。现在一个接收批次产生的待发内容在批次结束时
发出。对比 kcp-go v5（BENCHMARKS“KCP：一个接收批次一起确认”）：大块传输从 kcp-go 的 0.9 倍（不加密）
和 0.53 倍（aes）提高到 5.3 倍和 1.24 倍；回显 1.3–1.8 倍，每消息 CPU 约减半。

### 新增：基于调用方阻塞传输的 TLS 客户端（akio-tls）

ADR-201，akit A328。`BlockingTls` 在调用方线程上、基于调用方任意的 `Read + Write` 运行 TLS 客户端，用于在自身
交换之中启动 TLS 的协议（PostgreSQL、MySQL、SQL Server 的 pre-login）：`handshake`、`info`、`close`、
`get_ref`、`get_mut`、`Read`、`Write`。

### 新增：Go 的 Unicode 类与 POSIX 类、`\Q...\E` 和八进制转义（akio-regex）

ADR-200，akit A326。akio-regex 按 Go 的 `regexp` 读取它们：`\pL`、`\p{Han}`、`\P{Greek}`、`\p{^Lu}`
（通用类别、文字——与 Go 一样取 Script 属性——`Any`、`Assigned` 或 `ASCII`，名称按 Go 的方式比较）、方括号中的
`[[:alpha:]]` 与 `[[:^space:]]`、`\Q...\E`，以及 `\0`、`\12`、`\101`。在 `(?i)` 下先折叠再取反，与 Go
相同。只有解析器改变；原先能编译的模式编译出的程序不变。

### 新增：akio-bittorrent 的顺序下载，以及每个文件已有的字节数

ADR-199，akit A320。`Torrent::set_sequential`（以及 `AddOptions::sequential`）在读取等待的分片和高优先级
文件的分片之后，按顺序而非最稀有优先选取需要的分片。`Torrent::pieces()` 给出已有的分片，
`Torrent::file_progress()` 给出每个文件已有的字节数。

### 修复：几乎被其他套接字占满的 TURN 中继端口范围不再为每个被占端口绑定一次（akio-turn）

ADR-186 更新。分配会从随机起点逐个绑定被其他套接字占用的端口：2000 个端口中除 32 个外都被占用时
每秒只能分配 499 次。现在记住被占用的端口并跳过，只在范围内其余端口都被占用时才再试：约每秒
1 万次。

### 修复：确认前关闭的 QUIC 连接不再占用握手名额（akio-quic）

ADR-185 更新。客户端在发出 Finished 后立即关闭时，服务端的连接在整个排空期间（约 3 秒）都计为
握手，每秒几千个就会填满 `max_handshakes`，之后的 Initial 收到 Retry 或被丢弃。现在这样的连接在
开始关闭时即离开计数。

### 修复：QUIC 服务端在对端最后一个连接结束时关闭其 UDP 套接字（akio-quic）

ADR-185 更新。`QuicServer` 收到过的每个客户端地址都保留一个 UDP 对端（约 10 KiB），直到
`udp_idle_timeout`（60 秒）：每秒有数千个短连接客户端的服务端会增长数 GB，到 `udp_max_peers` 时还会
丢弃新客户端的数据报。现在某地址没有连接时即关闭该对端的套接字。

### 修复：向正在读取的 WebSocket 会话广播不再被它们拖慢（akio-ws）

ADR-189 更新。普通会话的每次读取在迟到锁内读取连接的余量，于是要等其他线程的直接写入，所有迟到发送者都
排在它后面：epoll 上从其他线程向正在读取的会话广播慢了 20%。现在在取迟到锁之前读取余量；速率回到此前
水平（BENCHMARKS“ADR-184 至 190”）。

### 变更：`Peer::write_rtp` 不再每包克隆编解码参数（akio-webrtc）

ADR-187 更新。每个转发包的服务端 CPU 少 1.7–2.7%。

### 修复：大块排队发送不再为 ADR-190 的按线程上限付出代价（akio-buf）

ADR-190 更新。每线程只保留 4 个 64 KiB（或 1 个 256 KiB）缓冲区时，队列排空释放的一批数据块被交还
分配器，补充时页面又重新缺页：大块排队发送慢 14–47%（BENCHMARKS“ADR-184 至 190”）。现在每线程
每级重新最多保留 64 个，16 KiB 及以上的级别共享整个进程的 8 MiB 预算，因此工作窃取下各缓存合计
仍有上限（akit A303）。速率回到此前水平；`relay_memory` 仍在上限之内。

### 新增：设置和读取套接字缓冲区大小（akio-sys）

akit 的 A314。`akio_sys::set_buffer_sizes(&socket, send, recv)` 设置 `SO_SNDBUF` 和 `SO_RCVBUF`，使其固定，
否则 Linux 会把它们自动调整到 `tcp_wmem[2]` 和 `tcp_rmem[2]`；`akio_sys::buffer_sizes(&socket)` 读取内核实际
采用的值。在 Linux 上，监听器的大小会被它接受的连接继承。让对端停止读取的测试用它来限定内核能吸收多少数据。

### 新增：akio-socks 的隧道传递半关闭（akio-socks、akio-http）

ADR-191，akit A312。客户端在 HTTP/1 `CONNECT` 或 SOCKS 隧道后发送请求并关闭自己的发送方向（`nc -N`、HTTP/1.0
客户端）时，现在能收到上游的完整回复：隧道把每一侧的 EOF 在已中继的数据之后作为 FIN 传给另一侧，两个方向都结束后
关闭。`ProxyConfig::half_close` / `Socks::half_close`（默认 `true`；`false` 时在第一个 EOF 处关闭两侧，与之前
相同）。akio-http 的 `RawHandler` 新增 `on_eof`（默认关闭，与之前相同）和 `RawConn::shutdown_write_after_send`。

### 修复：上游连上之前在 `CONNECT` 或 SOCKS 请求后发送的数据（akio-socks）

这些数据只在客户端下一次读到数据时才发出，所以客户端在同一次写中发送请求然后等待时，它们永远不会送达。现在在上游
连上时发出。

### 修复：TCP TURN 中继关闭时不再丢弃已排队的数据（akio-turn）

对端或客户端数据连接关闭时（RFC 6062 第 5.5 节），另一条连接被立即关闭，丢掉仍在为它排队的数据；现在在这些数据
写完后关闭。

### 新增：在调用方 engine 上运行的 akio-bittorrent 客户端

ADR-196，akit A283。`ClientConfig::engine`：客户端在这个已启动的 engine 上添加 TCP listener 并绑定 UDP socket，
在其上拨号、访问 tracker 和 web seed，`Client::close` 移除它们而 engine 继续运行。`UdpPort::attach_binding`
让端口使用运行时绑定的 socket。

### 新增：akio-bittorrent 的 tracker 存储总上限、就地修改设置、钩子

ADR-196，akit A285。`TrackerConfig::max_total_peers`（500 000）限制所有 swarm 的 peer 总数；
`TrackerServer::set_config`/`config` 就地修改设置并保留 swarm，`peers()` 统计 peer 数，`range` 遍历 swarm。
`TrackerConfig::allow_fn` 和 `authorize`（`TrackerAuth`，含请求的 passkey）拒绝 announce 和 scrape；
新增设置 `default_num_want`、`min_interval` 和 `max_scrape`。

### 变更：akio-bittorrent 的 tracker 服务端按 fib 的方式应答

HTTP announce 除非 `compact=0` 否则为紧凑格式，不带 `left` 视为下载者，HTTP 应答带 `external ip`，存储满时
回答 `tracker is full`（原为 `tracker full`），不允许的种子回答 `unregistered torrent`（原为
`torrent not tracked`），错误查询用 fib 的原因，UDP 应答不超过 1,400 字节，连接 ID 不属于该客户端的 UDP 请求
被丢弃而不应答。

### 新增：akio-bittorrent 的 tracker 与 web seed 状态、peer 来源、重新校验、按所选文件构建

ADR-196，akit A288。`Torrent::trackers()`（`TrackerState`：上一次与下一次 announce、失败、peer、做种者、下载者）、
`Torrent::web_seeds()`（`WebSeedState`）、`PeerInfo::source`（`PeerSource`）、`Torrent::reannounce` 和
`Torrent::recheck`（就地、在磁盘池上）。`metainfo::Builder::build_path_files(root, files)` 用所选文件构建种子，
`Builder::stop_flag` 让构建中途停止（`MetaError::Stopped`，新变体）。

### 新增：akio-bittorrent 的 `AddOptions::dir` 与 `storage_opener`

ADR-196，akit A286。种子自己的存储目录（`dir`），或由 info 字典创建的存储（`storage_opener`），磁力链接在
字典到达后同样适用。

### 新增：akio-bittorrent 边下载边读取种子数据，以及文件优先级

ADR-196，akit A287。`Torrent::reader(file)` 返回 `Reader`，其 `read_at(offset, len, done)` 先于其他分片请求
所需分片、向后预读（`set_readahead`，默认 4 MiB），在分片拥有并校验后于磁盘池上调用 `done`。
`Torrent::set_file_priorities`（`Skip`、`Normal`、`High`）决定下载哪些文件；`is_wanted_complete` 表示需要的
分片都已拥有。

### 新增：akio-bittorrent 的 peer 过滤、连接上限与就地修改限额

ADR-196，akit A284。`ClientConfig::filter` 按地址拒绝 peer（TCP 连接一打开就关闭、uTP 连接被忽略、
从不拨号、DHT 不应答），可用 `Client::set_filter` 替换，用 `Client::refilter` 重新询问并关闭它现在拒绝的
peer。`ClientConfig::max_conns`（200）、`max_half_open`（32）和 `disk_queue_bytes`（64 MiB）限制客户端的
连接总数、同时进行的拨号数和等待写盘的已下载分片。`Client::set_limits(Limits)` 和
`Torrent::set_limits(TorrentLimits)` 就地修改连接上限、上传名额和速率，保留 peer；`Client::connections`、
`half_open` 和 `disk_queued` 报告这些计数。

### 变更：akio-bittorrent 客户端的连接总数最多 200

新的 `ClientConfig::max_conns` 默认为 200（与 fib 相同）：种子数多于 200 / `max_peers_per_torrent` 的
客户端，除非调高该值，连接的 peer 会比以前少。

### 新增：hub 告知流的名额已空出（akio-media）

akit 的 A312，ADR-198。流离开 hub 的流表（最后的发布者和订阅者都已离开）之后，以路径调用
`HubConfig::on_stream_removed`，调用时不持有 hub 的任何锁：被已满的 hub 拒绝的发布可以再试。
`on_unpublish` 覆盖不到在路径上等待的播放者放弃时空出的名额。

### 新增：挂起或分离请求上的超时（akio-http）

akit 的 A296，ADR-195。`Suspended::deadline(after, on_expiry)` 与 `Detached::deadline(..)` 返回
`Deadline<T>`：先到者得到请求，要么是完成工作的代码（`Deadline::take`，同时取消定时器），要么是 `after`
过后的 `on_expiry`（此后 `take` 返回 `None`）。定时器是 akio-http 自己的定时器线程；其他计时需要，处理函数
可用 `akio::timer::after`（所在 I/O 线程）与 `after_send`（任意线程，可取消）。

### 新增：进程内发起、由 `Service` 应答的请求（akio-http）

akit 的 A306，ADR-194。`akio_http::serve_local(&service, req, reply)`（以及带 `LocalPool` 供
`detach_to_pool` 使用的 `serve_local_with`）为进程内构造、而非从连接读到的 `Request` 运行服务，并以其响应
调用 `reply` 一次：立即应答或稍后经 `Detached`/`Suspended` 应答，无人应答时为 `500`，流式响应连同 trailer
收集为整体，文件 body 读入 body。流式接收请求 body 的服务把 body 作为一个分块收到。

### 新增：客户端响应携带服务器证书链，以及客户端拒绝的证书（akio-tls、akio-http）

akit 的 A277，ADR-193。

- akio-tls：客户端把它拒绝的服务器证书链（没有匹配的 pin、不受信、stapled OCSP 响应被拒）保存为
  `RefusedCertificate`（证书链、`Refusal`、alert、说明），握手失败后用
  `akio_tls::refused_certificate(&ConnInner)` 读取。服务器并未证明持有私钥：用于展示和 pin，不能据此信任。
- akio-http：`ClientResponse::peer_certificates` 与 `ResponseHead::peer_certificates` 携带应答所在连接
  握手验证过的证书链（HTTP/1.1 与 HTTP/2），每条连接读一次；服务器证书被拒的请求以新增的
  `ClientError::Tls(Box<RefusedCertificate>)` 失败，而不是 `Io`/`Closed`；`H2Client::dial` / `connect`
  以 source 为 `RefusedCertificate` 的 `io::Error` 失败。

### 新增：监听在端口 0 上的 `RtcServer`（akio-webrtc）

akit 的 A268，ADR-192。`RtcServer::set_host_candidates(&self, addrs)` 为此后创建的 peer 替换服务器的 UDP
host 候选，于是可以先创建服务器、再把监听器绑定到端口 0，然后交给它引擎绑定所得的端口
（`Engine::local_addrs`、`Engine::listeners`），不再需要探测 socket。TCP、RTCP、server-reflexive 与
relayed 候选保留。

### 新增：半关闭，`Handler::on_eof` 与 `Relay::eof`（akio-core、akio）

ADR-191 第三阶段。以前对端 EOF 时整个连接关闭，转发无法在另一侧的回复还没到时把 FIN 传过去：关闭发送方向后
等回复的客户端（`nc -N`、部分 HTTP/1.0 客户端、RFC 9113 §8.5 的 CONNECT 隧道）永远收不到回复。

- `Handler::on_eof(&mut self, c)`：对端发送结束。默认实现就是以前的行为（已排队数据和所有预留的响应都写完后
  关闭），所以不覆盖它的 handler 行为不变。覆盖后连接保持半开，仍可发送。epoll 与 kqueue 事件循环、工作窃取、
  io_uring 会调用它；DPDK 和 TUN 协议栈在 EOF 时仍直接关闭。其中的 panic 以错误关闭连接。
- 对端 EOF 已到、本端发送方向已关闭（`shutdown_write_after_send`）且队列为空的连接会自动关闭。epoll 事件循环
  在半开连接挂断或 socket 出错时关闭它（工作窃取在 socket 出错时）；io_uring 和 kqueue 上对端重置要到下次
  发送或空闲超时才发现。
- `Relay::eof(from)`：`from` 转发过去的数据写完后关闭另一侧的发送方向，`from` 保持打开以接收回复；两侧都 EOF
  后两侧都关闭。`RelayConfig::half_close`（默认 `true`）可关闭此行为；不能半关闭的一侧（内核 TLS 发送、数据报
  或虚拟连接）退回直接关闭。`relay::Peer` 覆盖了 `on_eof`；`Pending::eof()` 是客户端 handler 的 `on_eof`
  里的那一行。
- 在 `shutdown_write_after_send` 之后调用 `close_after_send` 不再重复排入 TLS `close_notify`。

akio-socks 和 akio-turn 的隧道在 EOF 时仍照旧关闭。gpu51 上与 `main` 的同轮 A/B（SOCKS 大块与 echo、以客户端
EOF 结束的连接周转、64 B echo，工作窃取、事件循环、io_uring）：−1.4% 到 +0.9%，CPU 在 ±1.6% 以内，没有退化。

### 新增：akio-media 支撑 akit 的流媒体角色（akio-media）

ADR-197（akit A263、A264、A265、A266、A267、A295、A297、A298）。

- RTMP 服务端：`RtmpConfig::max_message_bytes`（默认 16 MiB）与 `start_timeout`（从接受连接到第一次
  发布或播放，30 秒）；钩子的拒绝以 `NetStream.Publish.Unauthorized` / `NetStream.Play.Failed` 应答并
  带上钩子的原因；播放的状态在订阅建立后才发出。
- RTSP 服务端：`RtspConfig::on_request`（`RequestInfo`，返回的 `Response` 代为应答），在
  `credentials` 之后运行；DESCRIBE 询问 hub 的 `on_subscribe`，其 `Content-Base` 保留查询串；能找到
  查询串之后的轨道 control；`RtspConfig::idle_timeout` 约束没有会话的连接。
- SRT：`StreamId::parse` 拆分访问控制语法 `r=` 中的查询串。
- `HttpFlvConfig::prefix`、`HlsConfig::prefix` 与 `HlsConfig::formats`（一个 `Hls` 提供两种分片格式，
  播放列表与密钥用 `?format=`，分片用扩展名）；`SegmentFormat::name` / `from_name`。
- WHEP：`WhipConfig::play_wait` 与 `max_play_waiters`（offer 被挂起直到发布者出现；超时 404，超出上限
  503），`WhipServer::play_waiters`；`RtcMediaConfig::republish_wait`。
- MP4：`mp4::Prober`（只读 box 头与表的条目数得到 `ProbedMovie`，每个文件几 KB）、`TableCounts`、
  `SampleIndex::estimate_bytes` 与 `index_bytes_estimate`。
- RTMP 客户端：`rtmps://`（`RtmpUrl::tls`、`DEFAULT_TLS_PORT`、`RtmpClientConfig::tls`、
  `ClientError::Tls`）；`RtmpClientConfig::on_state` 与 `RtmpClient::stats`（`ClientStats`）。
- SRT 客户端：`srt::push_with` 与 `SrtPushConfig { on_connect, on_close, source_wait }`。

### 变更：RTMP 的拒绝、被拒的播放、从不开始的客户端（akio-media）

ADR-197。hub 钩子的拒绝原为 `NetStream.Publish.Denied`（"denied: …"）与 `NetStream.Play.StreamNotFound`，
现在是 `NetStream.Publish.Unauthorized` / `NetStream.Play.Failed` 并带钩子的原因，RTMP 客户端不重试
`.Unauthorized`。被拒的播放不再先收到 `Play.Reset` / `Play.Start`。既不发布也不播放的 RTMP 客户端在
`RtmpConfig::start_timeout`（30 秒；`Duration::ZERO` 恢复旧行为）后被关闭。`rtsp::url_path` 会把查询串
之后的轨道 control 移入路径。`RtmpClientConfig` 与 `SrtSession` 不再是 `UnwindSafe` / `RefUnwindSafe`（它们持有钩子：
`on_state` 与 push 钩子）。

### 新增：转发节流辅助、按原因叠加的读暂停与发送队列阈值通知（akio-core、akio）

ADR-191 的第一、二阶段。把一条连接读到的数据转发到另一条连接时，节流原先要手写，每一份都绕着同样的限制：
`on_drain` 只有一个槽位、要等队列完全清空才回调，`hold_reads` 只是一个标志（转发恢复读时会把应用自己的
暂停一起解除），有的写法还没有"已暂停"标志，积压超过水位后每次读都会再次暂停并重新注册回调。

- `Conn::on_queued_below(low, f)`（`ConnInner` 上也有）：排队字节数降到 `low` 或连接关闭时调用 `f` 一次；
  可以有任意多个等待者，与 `on_drain` 互不影响，在写锁之外执行；队列已经不超过 `low` 时返回 `false`。
  没有等待者的连接每次冲刷只多一次比较。
- `Conn::hold_reads_for(HoldBy, bool)`，`HoldBy::{User, Relay}`：不同原因的暂停相互叠加，没有任何原因
  暂停时才恢复读。`hold_reads` 等同于 `hold_reads_for(HoldBy::User, _)`。
- `akio::relay`（即 `akio_core::relay`）：`Relay` 为两条连接的两个方向节流（另一侧排队超过
  `RelayConfig::high`，默认 256 KiB，就暂停这一侧的读，降到 `low`，即一半时恢复，而不必等到清空），
  `Pending` 在拨号上游期间暂停客户端并缓存早到的数据，`relay::dial` 拨号并用 `relay::Peer` 服务上游。

### 变更：akio-socks 与 akio-turn 改用 `akio::relay::Relay` 转发

SOCKS `CONNECT`/`BIND`、HTTP/1.1 `CONNECT` 隧道（akio-socks）和 TURN 的 TCP 分配（akio-turn，RFC 6062）
改用 `Relay` 节流：每次积压只暂停一次，在水位的一半时恢复读（256 KiB；`TurnConfig::tcp_relay_buffer`），
转发也不再解除客户端自己的暂停（上游连接期间的暂停）。splice、早到数据与关闭流程不变。
在 gpu51 上与 `main` 同轮 A/B（SOCKS bulk 与 64 B echo，工作窃取、事件循环、io_uring）：0.99–1.05 倍，
CPU 不变；每条隧道多约 155 字节（+4%），即转发自己的状态。回环上降到一半时恢复相对清空才恢复没有收益
（docs/BENCHMARKS.zh-CN.md）。半关闭（ADR-191 第三阶段）不在其中。

### 变更：`pin_io_threads` 会绑定工作窃取的 worker（akio）

`EngineBuilder::pin_io_threads`（或 `AKIO_PIN_IO_THREADS=1`）原先不绑定工作窃取的 worker，因此在工作窃取
成为 epoll/kqueue 上的默认调度后，默认配置下它什么也不绑。现在每个 worker 与其他线程组的 I/O 线程轮流各取
一个 CPU；独立 poller（`AKIO_WORK_STEALING_POLLERS=dedicated`）不绑核。工作窃取 listener 默认每个 CPU 一个
worker（`WorkStealingConfig`），而不是 `io_threads`。仍默认关闭。在 gpu51 上，绑核的 worker 从不更慢（handler
在逻辑线程池上的 h2c +5.9%，4 个 CPU 上 8 个 worker 无变化），在服务端两个 CPU 上有忙循环时快 15–56%
（docs/BENCHMARKS.zh-CN.md，`tools/bench/ws-pin.sh`；ADR-130 2026-11-29 更新）。

### 修复：每个已登记状态码都有原因短语（akio-http）

akit 的 A311。`reason` 原先只给 akio 自己会应答的状态码命名，所以处理器返回的 `412` 会以 `412 Unknown`
发出（`428`、`422`、`416`、`507` 同样如此）。现在它为 IANA 登记的每个状态码给出原因短语，措辞与 Go 的
`http.StatusText` 相同；其他代码仍为 `Unknown`。

### 修复：工作窃取下流式中继的内存保持有界（akio-buf）

akit 的 A303；ADR-190。在工作窃取下，akit-proxy 向慢速客户端中继的下载使进程常驻内存几乎上涨了
搬运的数据量（64 MiB 中的 51–59 MiB）。原因不是联动背压：`hold_reads`、`queued_bytes` 和
`on_drain` 跨工作线程生效，等待客户端的字节始终低于 128 KiB。内存在 akio-buf 的每线程缓存里：
每个尺寸级别最多保留 64 个已释放的缓冲区（每线程约 21 MiB），中继发送恰好 64 KiB 的数据块时，
由释放它的工作线程放回池中，每个工作线程都留下一份。现在每个线程每个尺寸级别最多保留 256 KiB
（仍最多 64 个）：512 字节和 4 KiB 级别不变，更大的级别保留 16、4、1 个，每线程合计约 1 MiB。
新测试 `akio/tests/relay_memory.rs` 在 16 个工作线程上的连接之间以联动背压中继 64 MiB，同时限制
队列和常驻内存。无 API 变化。对 akit：`stream_download` 在工作窃取下通过，固定版本前移后即可去掉
`akit_runtime::scheduled`（决策 91）。

### 修复：handler 运行期间其他线程向 WebSocket 发送的内容计入 `queued_bytes`，并以连接的上限为界（akio-ws、akio-core）

akit 的 A305；ADR-189。在不压缩的 TCP 或 TLS 服务端 WebSocket 上，连接的 I/O 线程处于 handler 之中时
其他线程发送的内容在迟到队列中等待 handler 返回，以免超过 handler 已发送的内容。这个队列对节流不可见：
`WsSender::queued_bytes` 与 `on_drain` 只看连接的队列（此时常常为空），按它们节流的生产者从不暂停；
超过固定的 4 MiB 后发送以 `Overloaded` 失败，而 `queued_bytes` 读数为 0，远低于连接的
`max_queued_bytes`；之后如果连接拒绝这些迟到字节，发送时返回 `Ok` 的消息会被悄悄丢弃（handler 中
发起的关闭也会把关闭帧放在它们前面）。现在迟到字节计入 `queued_bytes`（在 handler 中询问时还包括它在
这次读取中发送的内容）；`on_drain` 等待它们写完；上限是连接的：迟到字节、handler 的批次（至多预留
64 KiB）与连接的队列之和不超过 `max_queued_bytes`，超过时发送以 `Overloaded` 被拒绝，与连接自身的拒绝
一致；所有被接受的内容都会发出（隐藏的 `ConnInner::send_admitted`，只会被已在关闭的连接拒绝），handler
中发起的关闭会先发出迟到字节。压缩、客户端、HTTP/2 与 HTTP/3 上的 WebSocket 会话没有迟到队列。akit 的
加密 console WebSocket 不再遇到被拒绝的发送：`large_transfers_both_ways` 六份同时运行、每种后端 240 次，
之前失败 16 次（epoll）与 24 次（io_uring），之后为 0；akit 无需改动。

### 修复：io_uring 上关闭时仍有未交付输入的连接会重置对端，与 epoll 一致（akio-uring、akio-sys）

akit 的 A302；ADR-188。对端仍在写入（上传、FastCGI 应用正在流式发送响应）时对 TCP 连接调用
`Conn::close`，在 io_uring 上有时会让对端阻塞到内核的 FIN-WAIT-2 超时（`tcp_fin_timeout`，60 秒），
而 epoll 会立即重置对端。在关闭的 `shutdown` 之后才进入内核的 multishot recv（同一轮循环内恢复读取并
关闭连接，或者 recv 推迟执行）会取走套接字已排队的数据，于是最终关闭时没有未读数据，只发 FIN 而不发
重置；Linux 对 `SHUT_RD` 之后的读取不发窗口更新，面对零窗口的对端永远得不到通知。现在，从未交给 handler
的输入（读取暂停时暂存的、关闭之后读到的、或仍在进行的 recv 取走的；后者会让套接字保持打开直到 recv
结束）会让套接字以 `SO_LINGER` 0 关闭：对端在 FIN 之后被重置，io_uring 与 epoll 一致。读完对端全部数据
的连接仍然只以 FIN 结束。`Conn::close` 的文档写明了各平台上对端看到的情况（macOS 重置对端的下一个报文段）。
akio-sys 新增 `reset_on_close(&TcpStream)`。akit 无需改动。

### 修复：引擎优雅关闭时 QUIC 或 HTTP/3 客户端的连接随之关闭（akio-quic、akio-h3）

akit 的 A301 的后续。客户端的 QUIC 连接（`akio_quic::dial`、`H3Client`）不会得知 `Engine::shutdown`：
它的 UDP socket 直接被关闭，请求以“timed out”失败，服务器要等到空闲超时（默认 30 s）才得知，期间一直
保留连接状态。（它从未拖住 `Engine::wait`：引擎不给 UDP socket 排空时间。）现在客户端连接的
`QuicHandler::on_shutdown` 会在引擎关闭时运行（与服务器端已有的一致），此时 socket 仍能发出它所发送的
内容；`H3Client` 借此让请求（排队的、进行中的、流式的、上传）失败、拒绝新请求，原因都是
`H3Error::Closed("the engine is shutting down")`，WebSocket 像连接丢失那样结束，并以 `H3_NO_ERROR`
关闭连接，服务器因此立即得知。不发送 `GOAWAY`：客户端的 `GOAWAY` 只限制推送，而它从不允许推送。API
不变；`QuicHandler::on_shutdown` 的约定现在也涵盖客户端（默认实现仍然什么也不做）。

### 修复：引擎优雅关闭时 arpc 连接随之结束（akio-arpc）

akit 的 A301 的后续。arpc 的两个 acceptor 都没有 `on_shutdown`，因此已连接的客户端（`dial_blocking`、
`Pool` 的连接）会让所在引擎的 `Engine::wait`、服务端的连接会让服务端引擎的 `Engine::wait` 一直等到
`Config::shutdown_timeout`，之后连接被强制关闭，进行中的调用随之中断。现在两者都在连接的工作完成后
结束它：已发出的调用等待应答，正在处理的调用会被应答（包括 detach 出的 `Responder`）；新调用不发送，
以 `CallError::Closed` 失败，`notify` 返回 `false`，对端的新调用以 `SERVER_BUSY` 应答（notify 被丢弃），
`Peer::is_connected` 变为 `false`，客户端不再重连；没有进行中的调用时连接立即关闭。打开的流不会拖住
关闭：连接关闭时它们以 `StreamEvent::Eof` 结束。API 不变。

### 修复：引擎优雅关闭时 `TcpAllocation` 随之结束（akio-turn）

akit A301 的后续。由引擎驱动的 TCP 分配（`client::TcpAllocation`，明文或 TLS）的控制连接在
`Engine::shutdown` 时保持打开，因此保持着的分配会让 `Engine::wait` 一直等到 `Config::shutdown_timeout`，
之后才被强制关闭，服务器只能自己发现。现在引擎关闭时，分配像 `TcpAllocation::close` 那样被删除（lifetime
为 0 的 Refresh；尚未建立的直接结束），事件回调收到 `AllocationEvent::Closed`，控制连接在服务器应答后关闭；
数据连接在服务器上随分配结束，期间收到其自身 acceptor 的 `on_shutdown`。API 不变。

### 修复：引擎优雅关闭时 SOCKS 会话、CONNECT 隧道与 UDP 关联随之结束（akio-socks）

akit A301 的后续。`Socks` 会话、`Socks` 与 `connect_proxy` 隧道的上游连接，以及客户端
`SocksClient::udp_associate` 的控制连接都没有 `on_shutdown`，因此任何一个保持打开（空闲隧道、仍在协商的
客户端、等待连接的 BIND、UDP 关联）都会让 `Engine::wait` 一直等到 `Config::shutdown_timeout`，之后才被
强制关闭。现在引擎关闭时：仍在协商的会话被关闭（拒绝）；隧道在已转发的数据写到两侧之后结束（先结束的一侧
在把它转发的数据写完后关闭另一侧）；等待连接的 BIND 和 UDP 关联随其控制连接结束；HTTP/2 或 HTTP/3 流上的
`CONNECT` 在上游关闭时结束响应，代理的连接随最后一个流离开（HTTP/1.1 的 `CONNECT` 隧道此前已随 HTTP 连接
结束）。客户端的 `UdpAssociation` 关闭（`is_open` 变为 `false`）；仍在协商的关联以 `ConnectionAborted`
失败。API 不变。

### 修复：引擎优雅关闭时 RTSP、RTMP 与 SRT 会话随之结束（akio-media）

akit 的 A301 的后续。RTSP 与 RTMP 的客户端和服务器没有 `on_shutdown`，因此仍打开的会话（正在拉流或推流的
`RtspClient`、`RtmpClient`，连接到 `RtspServer`、`RtmpServer` 的客户端）会让 `Engine::wait` 一直等到
`Config::shutdown_timeout`，之后才被强制关闭。现在 `Engine::shutdown` 时：`RtspClient` 像
`RtspClient::close` 那样结束（发送 TEARDOWN，发出后关闭连接；拉流的 hub 路径随即释放；不再重连），
`RtmpClient` 也像 `RtmpClient::close` 那样结束（推流发送 `FCUnpublish`，正在进行的流发送 `deleteStream`）；
`RtspServer` 拆除其会话（播放者停止，录制的流取消发布），`RtmpServer` 结束其发布者的流，并在 Stream EOF
之后告诉播放者 `NetStream.Play.Stop`；每个连接在排队的数据发出后关闭。请求到达即应答，不会有请求被打断。
被关闭结束的客户端的 `error()` 与 `close` 之后一样保持 `None`。基于 UDP 的 SRT 从不阻塞 `Engine::wait`，
但其会话结束时不通知对端，对端要等到自己的 peer idle 超时才发现：现在呼叫方（`srt::dial`、`push`、`pull`）、
rendezvous 一方以及 `SrtServer` 的会话在引擎关闭时发送 SHUTDOWN，对端立即得到 `SrtError::PeerClosed`，
本地 handler 的 `on_close` 得到 `None` 而不是传输错误。API 不变。

### 修复：引擎优雅关闭时 WebRTC 的 endpoint 和 server 随之关闭（akio-webrtc）

akit A301 的后续。`Endpoint` 在 `Engine::shutdown` 时什么也不做：其 peer 的对端在 consent 超时之前
收不到任何消息，其 TCP 连接（`dial_tcp`、`listen_tcp`、`listen_tcp_so` 的 ICE-TCP；基于 TCP 或 TLS
的 TURN allocation）会让 `Engine::wait` 一直等到 `Config::shutdown_timeout`。`RtcServer` 只从其 UDP
连接关闭 peer，因此 peer 只经 ICE-TCP（`RtcServer::tcp`）连入的 server 同样会拖住 `wait`。现在
endpoint 或 server 的每个 acceptor（其 socket、ICE-TCP、TURN 连接、RTCP listener）都会在关闭时像
`Endpoint::close` 那样关闭它：每个 peer 发送 SCTP ABORT 和 DTLS `close_notify`（对端的 peer 立即关闭）
并收到 `on_close`，TURN allocation 被删除，ICE-TCP 停止接受和拨号，mDNS 名称发出 goodbye（RFC 6762
§10.1），TCP 连接在这些写出后关闭。由 `Peer::close` 或 `Endpoint::close` 关闭的 ICE-TCP 连接和 TURN
控制连接现在也会在已排队的数据（peer 的告别、allocation 的删除）写出后关闭，而不是将其丢弃。API 不变。

### 修复：引擎优雅关闭时 BitTorrent 的 peer 连接随之结束（akio-bittorrent）

akit A301 的后续。客户端的 TCP peer 连接（接受的和拨出的）没有 `on_shutdown`，因此仍在握手中的连接
（MSE 或 BitTorrent 握手：尚未归属任何 torrent，`Client::close` 的暂停够不到它）会让 `Engine::wait`
乃至 `Client::close` 一直等到 `Config::shutdown_timeout`（10 秒）；直接关闭引擎
（`Client::engine().shutdown()`）时，每个 peer 连接都会如此。现在引擎关闭时，每个连接在已排队的数据
（正在发送的块）写出后关闭；peer wire 协议没有告别消息，尚未开始的请求被丢弃，新的发送被拒绝，连接像
任何关闭一样离开其 torrent。`UdpPort` 的 uTP 流无法在 UDP listener 关闭后继续，现在会在 socket 关闭前
发送 RESET 结束：对端的流立即结束，而不必等到其重传放弃；本地 handler 收到 `on_close`
（`ConnectionAborted`），与 `UtpStream::abort` 一致。API 不变。

### 修复：NUMA 放置把 work-stealing 的 worker 限定在所在节点上（akio）

开启 `EngineBuilder::numa`（或 `AKIO_NUMA`）时，work-stealing 监听器（epoll/kqueue 上的默认）被报告为
`NumaStatus::Placed`，每个 worker 一条 `ThreadPlacement`，但 worker 从未被限定：这些 CPU 集合只给了独立
poller 线程，而默认的 driver 模式没有这种线程。现在每个 worker 都运行在所在节点的 CPU 上（worker `i` 在
节点 `i % n` 上），与报告一致。`NumaConfig::per_cpu` 不作用于 worker（它们总是取所在节点的全部 CPU，
从而仍能移到节点内空闲的 CPU 上），`incoming_cpu` 不作用于 work-stealing 监听器，报告如实体现
（`incoming_cpu: None`）。放置仍默认关闭；`pin_io_threads` 仍不绑定 worker。见 ADR-088（2026-11-29 更新）。

### 修复：引擎优雅关闭时 `H2Client` 的连接随之结束（akio-http）

akit 的 A301。HTTP/1 客户端在 `Engine::shutdown` 时关闭其空闲连接，而 `H2Client` 的连接（来自
`dial`、`dial_blocking` 或 `connect`，明文或 TLS）会一直保持打开，因此像连接池那样留作后续请求的连接
会让 `Engine::wait` 一直等到 `Config::shutdown_timeout`，之后才被强制关闭。现在连接的 acceptor 会像
收到服务器的 `GOAWAY` 那样结束它：发送 `GOAWAY(NO_ERROR)`，`H2Client::is_open` 变为 `false`，等待流的
请求和新请求（`send`、`request`、`open`）不会发出，以 `ClientError::Refused` 失败（`websocket` 以
`ClientError::Closed` 失败）；没有打开的流时连接立即关闭，否则在最后一个流（响应、上传、WebSocket）
结束后关闭；打开的 WebSocket 以 going away（1001）关闭，与 HTTP/1 客户端一致。`GOAWAY` 之后承诺的推送会被拒绝。API 不变；基于 `H2Client` 的 akio-grpc 客户端同样受益。

### 变更：epoll/kqueue 上 TCP listener 的默认调度改为工作窃取（akio）

epoll/kqueue 上、没有 BPF 引流、也没有调用 `Listener::scheduling` 的 TCP 或 Unix 域流 listener，现在
使用 `Scheduling::WorkStealing`（ADR-104）：一组 worker 在任意空闲的 worker 上执行连接的每一轮（读、
回调、写），同一个连接一次只执行一轮；原来是每个连接终生留在一个 I/O 线程上（ADR-001）。
`Scheduling::default()` 是 `WorkStealing(WorkStealingConfig::default())`。io_uring、DPDK、BPF 引流、
UDP 和数据报 listener 仍使用事件循环。对没有显式选择的应用，变化如下：

- `Engine::set_threads` / `set_listener_threads` 拒绝这类 listener（`Unsupported`）：需要在运行时调整
  线程数的 listener，请选择 `.scheduling(Scheduling::EventLoops)`。
- 工作窃取 listener 上的 `.threads(n)` 决定它自己那组 worker 的数量（`n` 个，除非
  `WorkStealingConfig::workers` 另行指定）；原来只是独占默认数量的 worker。
- `Metrics::loops` 为这个 listener 的每个工作窃取 worker 和 poller 各列一行，而不是每个 I/O 线程一行。

`AKIO_DEFAULT_SCHEDULING=event-loops` 让没有显式选择的 listener 恢复使用事件循环；`work-stealing` 仍可
识别。`http-bench` 示例的 `epoll` 和 `uring` 模式现在显式要求事件循环，与之前测量的一致。

### 修复：HTTP/3 上传的 `finish` 不会被自己的响应判为失败；io_uring 上 `remove_listener` 返回时被移除的监听套接字已经关闭（akio-h3、akio-uring）

`H3Upload::finish` 在发出 body 结尾之后，才去读请求是否已经失败。响应完整收到时会把上传标记为结束，
负载高时这一步可能抢在读取之前：body 已完整发出、也得到了应答（`200`），`finish` 却返回 `false`。现在它
返回的是本次调用是否结束了 body（请求在此之前已失败或已结束，或者发送已写入的数据时失败，才返回
`false`）。

在 io_uring 上，`Engine::remove_listener` 在各 I/O 线程取消 multishot accept 后就返回了，但内核在取消
完成之前仍然持有这个套接字，并继续把连接排进队列：没有 `SO_REUSEPORT` shutdown 能立刻把它摘掉的套接字
（例如 Unix 域监听），在返回之后仍可能接到一个连接，随后被重置。现在每个线程等它被取消的 accept 都完成后，
才让移除返回（仍受同样的一秒上限约束）。

### 变更：压力监视线程改为每 500 ms 采样、间隔可设、可以关闭；线程池也可以手动采样（akio-pool、akio-core、akio）

与 fib 的 taskpool（`SetAutoSample`、`SetSampleInterval`、`Sample`）对齐。监视线程现在每 500 ms
采样一次承压的线程池（`DEFAULT_SAMPLE_INTERVAL`；原来是 100 ms），有池积压过半时每秒唤醒两次；线程池
（或 I/O 线程的命令列表）平静 2 秒（原来是 1 秒）后放开，从第一次平静的采样算到后面某次采样，所以至少
相隔两次采样。`akio_pool::set_sample_interval`（`akio::set_pool_sample_interval`）立即设置间隔：运行中
的监视线程被唤醒，从那时起按新间隔采样；设为零恢复默认；`sample_interval()` 读取它。自动采样仍默认开启；
`akio_pool::set_auto_sample(false)`（`akio::set_pool_auto_sample`）立即关闭它：监视线程在下一轮放开
所有线程池（不记总结）并退出，积压超过 `queue_capacity` 一半的提交只读一下开关，别的什么也不做。
`auto_sample()`（`akio::pool_auto_sample`）读取开关。

`akio_pool::sample()`（`akio::sample_pools`）对进程里每个线程池（engine 的逻辑线程池、协议 crate 的
线程池、应用自己的线程池）按创建顺序采样一次，为每个池返回一个 `PoolSample`（名字、`id`、`max_threads`、
`queue_capacity`、`PoolStats`），供进程在自己的状态或指标接口里调用；`Pool::sample()` 只采样一个池。
手动采样和监视线程一样记录并统计升到 50、75、90、100% 的次数：已到的档位和限速状态属于线程池，两者共用，
所以一次升档不论谁先看到都只计一次；自上一次采样以来的拒绝或补位上限按 100% 计。手动采样不会把线程池交给
监视线程，也不影响监视线程的平静计时。线程池通过弱引用登记表找到，池被释放后从表中清掉。`Pool::id()`
从 1 开始给线程池编号。

### 修复：较短的代理超时最多晚一秒才触发（akio-socks）

代理的超时（握手、空闲、连接）由每个进程一个看门狗线程检查，周期为使用中最短超时的四分之一（10 ms 到
1 s）。超时缩短了这一周期的会话只是把它调小，看门狗仍会睡完已开始的较长周期，第一次检查要等到那之后：
在使用默认超时的会话（1 s 周期）之后设置的 300 ms 空闲超时约晚一秒才触发，而不是“最多晚一个周期”。
看门狗现在在条件变量上等待，较短的周期会唤醒它。

### 新增：就地修改运行中 TURN 服务器的设置，以及排空（akio-turn）

akit 的 A258，用于其 TURN 角色的重新加载（fit 的 `SetLimits`、`SetAuth` 与排空中的服务器）；ADR-186 更新 2。
`TurnLimits`（生存期、配额与上限；`TurnConfig::limits()`、`TurnServer::limits()`）与
`TurnServer::set_limits`：从下一个请求起生效，保留已有分配，超过降低后限制的已有内容保留到结束。
`TurnServer::set_auth(AuthFn)`：从下一个请求起使用新凭据，包括已有分配的请求。`TurnServer::drain()`（以及
`draining()`）：新分配以 508 拒绝，已有分配继续中继、刷新、安装许可与绑定信道；`allocations()` 与 `Freed`
事件表明何时已空。`TurnCore` 也有这四个方法。

### 新增：供嵌入 akio-turn 的服务器使用的钩子（akio-turn）

akit 的 A257，用于其 TURN 角色（fit 的 `user_bandwidth`、其事件与指标，以及只能经由中继端口访问的自身地址）；
ADR-186 更新 1。`TurnConfig::on_relay(|user, to_peer, bytes| -> bool)`：每个即将经 UDP 中继转发的数据报，在
许可、信道与对端策略放行后都会询问它，返回 false 则丢弃（在 I/O 线程上，持有分配所在分片的锁）。
`TurnConfig::on_event(|e: &TurnEvent|)`：在应答之后、不持有任何锁时收到 `Allocated`、`Refreshed`、
`Freed { reason, to_peer, to_client }`、`Refused { method, code }` 与 `AuthFailed { method, code }`，附带
用户名、客户端与中继地址（直接驱动的核心用 `TurnCore::flush_events`）。`TurnServer::holds_relay(addr)`（以及
`TurnCore::holds_relay`）不锁分片地判断服务器的中继地址（公网的或绑定的），供对端过滤器使用。`TurnStats` 新增
`permissions`、`channels`、`pending`、`dropped`、`refused`、`to_peer_bytes` 与 `to_client_bytes`，并实现
`AddAssign`；新增 `TurnServer::allocations()`。

### 新增：中继端口范围、共享的 nonce 密钥与流消息上限（akio-turn）

akit 的 A256，用于其 TURN 角色（fit 的 `port_min`/`port_max`、`nonce_secret` 与 `max_stream_message`）；
ADR-186。`TurnConfig::relay_ports(min, max)`：中继地址只绑定在该范围内的端口上（防火墙开放的范围），从范围内
一个随机端口开始尝试，跳过其他套接字占用的端口，范围用尽时以 508 应答；`EVEN-PORT` 与 TCP 分配的监听套接字也
使用它。`TurnConfig::nonce_secret(&[u8])`：nonce 密钥由它派生，使同一负载均衡器后面的服务器互相接受对方的
nonce；nonce 中的有效期现在以 UNIX 秒表示（格式不变），因此本变更之前的服务器发出的 nonce 会收到一次 438。
`TurnConfig::max_stream_message(n)`（默认 `framing::MAX_FRAME`，与之前相同）：TCP 或 TLS 客户端的下一条消息
声明的长度超过它时，一读到消息头就断开连接；读取器一侧为 `framing::FrameReader::with_max(n)` 与
`FrameError::TooLong`。

### 新增：面向 SFU 的 RTP 转发（akio-webrtc、akio-rtp）

akit 的 A260，用于其媒体服务器：发布者的包一到就转发给每个观众，而不是把每帧解包再重新打包；ADR-187。
`Peer::write_rtp(mid, &RtpPacket)` 原样发送 RTP 模式下收到的包：使用本端的 SSRC、本端为其编解码器协商的
payload type，音量、视频方向、传输偏移与播放延迟使用本端的扩展 id，序号与时间戳重新编号（保留同一来源的
空洞与迟到的包；新来源，例如被替换的发布者，接在最后发出的包之后），并保存以备重传，因此观众的 NACK 由
已发出的内容应答。`RtpPacket` 新增 `mid`、`rid`、`codec` 与 `extensions`；`Codec::kind()` 改为公开。
akio-rtp：`SendStream::write_with_seq` 以调用者给定的序号写包，其历史按序号顺序保存。

### 新增：接收端码率上限以 REMB 告知，以及每个 peer 的 ICE consent 超时（akio-webrtc）

akit 的 A261，用于其媒体服务器的 `max_bitrate` 与 `ice_timeout`；ADR-187。
`Peer::set_receive_bitrate_cap(Option<u64>)` 以 REMB（draft-alvestrand-rmcat-remb，浏览器会遵守）把上限
告诉远端发送方，覆盖接收到的每个媒体流，立即发送一次，之后每秒随 RTCP 报告发送；`None` 停止发送（远端
保留最后一个）。`RtcConfig::set_ice_timeouts(disconnected, failed)`：consent 静默 `disconnected` 后报告
`Disconnected`，静默 `failed` 后报告新增的 `IceConnectionState::Failed`；当 `failed` 更长时，在失去
consent 时关闭 peer 的服务器或 endpoint 改为在 `Failed` 时关闭；不设置时一切不变。收到的 REMB 在
`Event::Other`（`RemoteBitrateEstimate`）中报告。

### 新增：`RtcServer` 上 peer 自己的配置（akio-webrtc）

akit 的 A259，用于其 WHIP/WHEP 媒体服务器：对发布者每种媒体只应答一个编解码器，对该流的观众应答同样的
编解码器。`RtcServer::accept_offer_with(config, offer, handler)` 与 `create_offer_with(config, handler,
f)`（`Endpoint` 上同样有）用 `config` 而不是服务器的配置闭包构建 peer；ICE 模式、候选、peer 上限与连接
超时仍是服务器的。

### 新增：文件系统的大小与可用空间（akio-sys）

akit 的 A249，供其 LLM 节点使用：节点报告每个已挂载文件系统的大小与可用空间（fit 用 `syscall.Statfs`
读取），而不必运行 `df`。`akio_sys::fs::space(path)` 返回路径所在文件系统的 `Space`，含 `total`、`free`
（包括为 root 保留的部分）和 `available`（非 root 进程可用的部分，即 `df` 的 “available”），单位为字节：
Linux 上用 `statvfs(3)`，macOS 上用 `statfs(2)`（macOS 的 `statvfs` 用 32 位计数块）。服务器不应答的网络
文件系统上它可能阻塞。支持 Linux 和 macOS，通过自有的 `ffi` 绑定（与 `libc` 对照检查）。

### 新增：向进程组发送信号（akio-sys）

akit 的 A248，供其 LLM 节点使用：节点让每个任务在自己的进程组中运行，任务被取消或超时时杀掉整个进程组
（与 fit 的 `syscall.Kill(-pid, SIGKILL)` 相同），脚本启动的子进程也一并结束。
`akio_sys::process::kill_group(pgid, sig)` 向进程组中的每个进程发送信号（`killpg(2)`）；用
`CommandExt::process_group(0)` 启动的子进程，其进程组 id 就是它的 pid。`0`（调用者自己的进程组）和 `1`
（`killpg` 会把它变成“所有进程”）被拒绝并返回 `EINVAL`，与 `kill` 拒绝非单个进程的目标一样。信号常量新增
`process::SIGKILL`。支持 Linux 和 macOS。

### 新增：进程的有效用户（akio-sys）

akit 的 A247，供其 LLM 节点使用：节点只在不是 root 时才通过 `sudo -n` 运行需要 root 的命令（与 fit 的
`os.Geteuid() != 0` 相同）。`akio_sys::process::euid()` 是进程的有效用户 id（`geteuid(2)`，不会失败）：
以 root 运行时为 `0`。支持 Linux 和 macOS，通过自有的 `ffi` 绑定。

### 新增：QUIC 服务端的握手限制（akio-quic）

akit 的 A245，用于其隧道 hub 的 QUIC 监听（fit 的 `handshake_timeout` 与 `max_handshakes`）；ADR-185。
`ServerConfig::handshake_timeout(Option<Duration>)`（默认 10 秒，`DEFAULT_HANDSHAKE_TIMEOUT`）：到时仍未
完成握手的连接被丢弃，不发 `CONNECTION_CLOSE`，其 handler 的 `on_close` 收到 `TimedOut`。
`ServerConfig::max_handshakes(n)`（默认 8192，`DEFAULT_MAX_HANDSHAKES`）：进行中的握手达到一半起，没有
有效令牌的客户端须先用 Retry 证明其地址（之前从固定的 4096 起）；达到上限时新客户端的 Initial 被丢弃且
不作应答，不保留任何状态，并由 `QuicServer::refused_connections()` 计数。行为变化：此前握手只受空闲超时
限制（30 秒，客户端每个包都会刷新它），进行中的握手数不受限制。

### 新增：立即结束 WebSocket，丢弃排队的数据（akio-ws、akio-http、akio-h3、akio-quic）

akit 的 A238，用于其隧道的 WebSocket 链路（链路出错、对端被踢出、令牌吊销、角色停止）；ADR-184。
`WsSender::abort()` 立即结束 WebSocket，不发关闭帧：丢弃已排队但尚未写出的数据，之后的发送以 `Closed`
失败，handler 不再收到任何内容，两端的 `on_close` 都收到 1006。在 TCP 或 TLS 上关闭连接；在 HTTP/2
上重置流（`CANCEL`），在 HTTP/3 上双向重置流（`H3_REQUEST_CANCELLED`），连接继续存在。服务端和客户端
都支持，可在任意线程或 handler 的回调中调用；它也会截断进行中的关闭握手。为此，akio-quic 的
`Connection::notify()` 让 handler 新增的 `QuicHandler::on_notify` 在投递该连接事件的线程上运行
（运行前的多次调用合为一次；绝不在 `on_close` 之后）。

### 修复：在线程局部变量的析构函数里等待引擎（akio-pool、akio）

akit 的 A237。`Engine::wait` 先用 `Pool::is_current` 判断自己是否在逻辑池线程上，它以 `with`
读取 akio-pool 的线程局部变量 `CURRENT`：线程退出时，另一个线程局部变量的析构函数里等待（或丢弃）
引擎，会遇到已被销毁的 `CURRENT` 而 panic，而线程局部析构函数里的 panic 会使进程中止。现在
`Pool::is_current`、`on_pool_thread` 与 `blocking` 改用 `try_with` 读取，已销毁的 `CURRENT`
视为不在池线程上。

### 新增：WebSocket 的读取暂停、排空通知与对端地址（akio-ws、akio-http、akio-h3）

akit 的 A236，用于其隧道的 WebSocket 链路和 LLM 网格；ADR-183。`WsSender` 新增
`hold_reads(bool)`（在 TCP 或 TLS 上暂停连接的读取；在 HTTP/2 和 HTTP/3 上暂停流的读取，期间不归还
其窗口）、`on_drain(f)`（`queued_bytes()` 回到 0 或连接关闭时运行；在 HTTP/3 上为 QUIC 流的发送缓冲区
有空间时）、`peer_addr()`、`set_relayed(bool)` 和 `set_max_queued_bytes(Option<usize>)`（在 TCP 或
TLS 上作用于连接；在 HTTP/2 和 HTTP/3 上前者不做任何事，后者以 `Unsupported` 失败）。服务端
（`Context::upgrade_websocket`，HTTP/1.1、HTTP/2 和 HTTP/3）与客户端（`akio_ws::client`、
`H2Client::websocket`、`H3Client::websocket`）都支持，可在任意线程调用。

### 修复：`akio_ws::client::dial_blocking` 转发 `on_message_ref`（akio-ws）

交回 sender 的包装只转发 `on_message`，因此只实现 `on_message_ref` 的 handler 通过 `dial_blocking`
收不到任何消息。

### 新增：TLS 客户端的固定服务端证书（akio-tls、akio-quic）

akit 的 A235，用于其隧道和 LLM 网格到自签名 hub 的链路；ADR-182。
`ClientConfigBuilder::pin_sha256(pins)`：服务端叶子证书的 SHA-256 必须是 `pins` 之一（常数时间
比较），代替证书链、名称和有效期检查，与 Go 在 `InsecureSkipVerify` 下的 `VerifyPeerCertificate`
相同；否则握手以 `bad_certificate` 失败。叶子证书的公钥仍要验证服务端的握手签名。由这样的配置得到的
QUIC 客户端（`akio_quic::client_config_from`）同样固定；空列表使 `build` 失败。

### 新增：连接自己的发送队列上限（akio-core、akio）

akit 的 A234，用于其隧道和 LLM 网格的链路，这些链路的队列要容纳各个流的窗口；ADR-181。
`Conn::set_max_queued_bytes(Some(n))`（`ConnHandle` 上也有）为连接设置自己的上限，代替引擎的
`Config::max_queued_bytes`；`None` 恢复引擎的；`Conn::max_queued_bytes()` 读出生效的上限。可在
任意线程调用；下一次发送即按它检查（`send_room`、HTTP/1.1 被扣住的有序响应以及经由 transport 发送的
文件也一样）。把它降到已排队字节数以下不会丢弃任何内容；`write_high_watermark` 不变。`WriteState`
大 16 字节。

### 新增：连接句柄、关闭期限，以及监听器的接受与关闭钩子（akio-core、akio、akio-http）

akit 的 A232，用于其控制台的连接规则（fit 的规则：未登录的连接在接受 5 秒后关闭；有会话的连接空闲
2 分钟；超过 `max_conns` 时驱逐最早的未认证连接）；ADR-180。`ConnHandle`（akio-core，由 `akio`
重新导出；`Conn::handle()`）是不带 handler 类型的可克隆、线程安全的句柄：`id`、`is_open`、地址、
`close`、`set_idle_timeout`，以及关闭期限 `close_at` / `close_after`（到期即关闭，无论连接发送什么；
最后设置的生效）和 `cancel_close`，由连接自己的 I/O 线程上的定时器执行。`Listener::on_accept` 告诉
应用每个被接受的连接（在 filter 和 `max_connections` 之后、TLS 和 `on_open` 之前），
`Listener::on_close` 告诉应用每个关闭的连接（每个恰好一次，包括 panic 和被拒绝的连接），应用因此能
维护一张连接表并关闭它选中的那个。akio-http 中 `Context::connection()` 给出请求所在的连接（HTTP/1.1
和 HTTP/2；HTTP/3 上为 `None`）。`ConnInner` 大 8 字节；没有钩子的监听器不变。

### 新增：关闭终端回显与 raw 模式（akio-sys）

akit 的 A233，供在终端中运行的 `akit hash-password` 使用。`akio_sys::terminal::no_echo(fd)` 关闭
`ECHO`（保留行编辑和 Ctrl-C，与 Go 的 `term.ReadPassword` 相同），`terminal::raw(fd)` 把终端置于
raw 模式（与 `cfmakeraw` 和 Go 的 `term.MakeRaw` 相同：逐键读取、不回显、按键不产生信号）；两者都返回
`TerminalGuard`，在 drop 或 `restore` 时恢复它看到的原有模式；对不是终端的描述符两者都返回错误
（`ENOTTY`）。`terminal::echo_enabled(fd)` 读取回显位。支持 Linux 和 macOS，通过自有的 `ffi` 绑定
（`termios`、`tcgetattr`、`tcsetattr`，与 `libc` 对照检查）；在伪终端上测试。

### 新增：Argon2id、BLAKE2b 和 XChaCha20-Poly1305（akio-crypto）

akit 的 A230 和 A231，用于 fit 的加密存储；ADR-179。`kdf::argon2id(password, salt, time,
memory_kib, lanes, out)` 是与 Go 的 `argon2.IDKey` 相同的 Argon2id（RFC 9106，0x13 版）：违反 RFC
9106 界限的参数返回错误（`Error::InvalidLength`、新增的 `Error::InvalidParameter`），内存一次性
可失败地分配（新增的 `Error::OutOfMemory`），lane 在作用域线程上运行（每个 lane、每个 CPU 至多一个
线程），结果与单线程相同。它会阻塞，耗时与 `time × memory_kib` 成正比：不要在 I/O 线程上调用。
随之新增 `hash::Blake2b`（RFC 7693：1 到 64 字节的摘要，可带密钥）和 `hash::Blake2b512`（`Hash`
trait）。`chacha::hchacha20` 和 `chacha::XChaCha20Poly1305`（`XNONCE_LEN = 24`；
draft-irtf-cfrg-xchacha，与 Go 的 `chacha20poly1305.NewX` 相同）提供与 `ChaCha20Poly1305` 相同的
`encrypt`、`decrypt` 和原地方法。测试覆盖 RFC 9106、RFC 7693、XChaCha 草案、Wycheproof 的
XChaCha20-Poly1305 向量以及 Go 的 golang.org/x/crypto 输出（含 fit 的 Argon2id 设置）；`ct-dudect`
新增两个目标 `xchacha20poly1305-open-tag` 和 `blake2b-key`。Argon2id 在第一遍的前半之后按依赖口令的
下标读取内存，这是设计使然（docs/constant-time.md）。

### 新增：每一处线程池投递都登记了它的车道（测试）

workspace 测试 `crates/akio/tests/pool_submissions.rs` 扫描各库源码中把工作交给线程池的调用
（`try_execute`、`try_execute_batch`、`execute_batch`、`execute`、`spawn_blocking`、`resume`、
`detach_to_pool`），逐个对照一张表：所在函数、车道（新工作、已接受工作的下一步、转交调用方选择的包装、
或根本不是线程池）以及被拒绝时的处理。出现未登记的调用、登记了但已不存在的调用、登记为续投却没有调用
`resume` 的调用，或同一函数中投递之后出现定时器调用（被拒绝后稍后重试）时，测试失败。目前登记 46 处：
新工作 14 处、续投 4 处、包装 18 处、同名但与线程池无关 10 处。

压力监视线程的 "pressure over" 总结，以及 I/O 线程命令队列的 "command batches back under 1024" 一行，
现在和各档日志一样按线程池或队列限速（每 10 秒一条，下一条说明压下了多少条）：在线附近来回波动的线程池
原先大约每秒记一条。`akio_http::transport::after` 的文档不再把它说成可用于向已满的线程池重新投递。

### 新增：线程池承压时会说出来，且只在那时运行监视线程（akio-pool、akio-core、akio、akio-http、akio-bittorrent）

提交时发现线程池的积压（排队的新任务和续投任务）超过 `queue_capacity` 的一半、提交因队列已满被拒绝，
或工作被 `max_blocked_threads` 卡住，都会把线程池交给进程级的监视线程 `akio-pool-watch`，它在这时启动。
它每 100 ms 采样一次被监视的线程池，并通过 `akio-log`（target `akio-pool`）记录：积压升到容量的 50、75
或 90% 时记 warn，升到 100% 时记 error（两次采样之间的拒绝或补位上限也按 100% 计），线程在
`max_blocked_threads` 上限处阻塞时记 warn；每个线程池、每一档最多 10 秒一条，下一条会说明压下了多少条；
积压比某一档低 10 个百分点才离开该档。线程池平静一秒（低于 40%、没有拒绝、没有碰到上限）后离开监视，
并记一条 info 总结这一轮；没有线程池需要监视时线程退出，所以所有线程池都平静时没有任何定时器在跑。
提交路径只多了一次比较和一次标志读取，都在本来就持有的锁内。

- `PoolConfig::name`（默认 `"akio-pool"`）是这些日志里线程池的名字；engine 的线程池叫 `"akio"`，HTTP 和
  BitTorrent 的磁盘线程池叫 `akio-http-disk` 和 `akio-bittorrent-disk`。线程名仍是 `akio-pool`。
- `PoolStats` 新增 `warnings`（各档升档次数）和 `watched`。
- 指标端点导出线程池的 `akio_pool_resumes`、`akio_pool_max_queued`、`akio_pool_blocked`、
  `akio_pool_watched`（gauge）、`akio_pool_compensated_total`、`akio_pool_blocked_at_ceiling_total` 和
  `akio_pool_pressure_warnings_total{level}`（counter）；`Metrics::to_json` 的 `pool` 也加上这些字段。
- akio-pool 依赖 akio-log（workspace 内的 crate）。
- I/O 线程记录自己一次从命令列表取走的最深批次（`LoopCounters::max_cmd_batch`，指标
  `akio_loop_max_command_batch`；epoll、kqueue、UDP、work-stealing 和 io_uring 的 loop）。一批超过
  1024 条命令时，这个 loop 被交给同一个监视线程，它记录超过 1024、16384 和 131072 条的批次，连续一秒
  没有批次超过 1024 后放开这个 loop。

### 修复：在线程池或 engine 自己的线程上 join 线程池或等待 engine（akio-pool、akio）

- 在线程池的某个线程上调用 `Pool::join`（任务关闭自己所在的线程池后 join 它）会连同该线程一起 join，
  std 因此 panic（"failed to join thread"）。现在它只等待其他线程；调用线程在任务返回后自行退出，之后在
  线程池外调用的 `join` 会等待它。
- 在 engine 的逻辑线程池线程或 I/O 线程上调用 `Engine::wait`（以及 `run`）会等待自己的线程退出：永久占住
  那个线程池线程，或在 join 自己的 I/O 线程组时挂起或 panic。现在它立即返回、不等待，并记录一条错误日志
  （target `akio`）：应从应用自己的线程调用。I/O 线程由各后端在其上安装的定时器轮识别，因此任何 engine
  的 I/O 线程都算在内。

### 新增：等待中的线程池线程有线程顶替（akio-pool、akio-core、akio、akio-http、akio-arpc、akio-h3、akio-ws、akio-socks、akio-grpc、akio-bittorrent、akio-media、akio-webrtc）

`akio::blocking(f)`（以及 `akio_core::blocking`、`akio_pool::blocking`）执行一次等待，并告诉调用线程
所在的线程池该线程处于阻塞：没有空闲线程接手的排队工作会得到新线程，上限是 `max_threads` 加上每个阻塞
线程一个，最多多出 `PoolConfig::max_blocked_threads`（新增，默认等于默认的 `max_threads`）个。等待结束
后，超出额度的线程执行完当前任务即退出，不必等 `keep_alive`。`akio::on_pool_thread()` 和
`Pool::is_current` 判断调用者是否为线程池线程。`PoolStats` 新增 `blocked`、`compensated` 和
`blocked_at_ceiling`。

- 在逻辑线程池上运行的 handler 通过阻塞客户端调用同一 engine 上 handler 也在线程池上运行的路由并等待，
  一旦所有线程池线程都这样等待就会永久卡住（不带超时的 `wait()`）：内层请求留在队列里。各库的阻塞等待
  现在都经过 `blocking`：`ResponseFuture::wait` / `wait_timeout`、`H2Client::dial_blocking` /
  `websocket_blocking`、arpc 的 `CallFuture::wait`、`dial_blocking` 和 `ClientPool::dial`、gRPC 的
  `unary` / `collect`、HTTP/3 的 `request_blocking` / `get` / `websocket_blocking`、
  `akio_ws::client::dial_blocking`、SOCKS 客户端的 `dial_blocking` / `bind_blocking` /
  `udp_associate_blocking` 以及阻塞的 `accept` / `recv_from`、BitTorrent 的 `wait_complete` /
  `wait_metadata`、RTSP 客户端 `pull` / `push` 的握手，以及 WebRTC 的 `gather_srflx` / `gather_relay`。

### 变更：已接受的工作在线程池满时继续进行，不再被切断或重试（akio-pool、akio-core、akio-http、akio-h3、akio-grpc、akio-quic、akio-bittorrent）

`Pool::resume` 把线程池之前接受的工作的下一步放进单独的车道：先于新工作被取走，线程池运行期间
从不拒绝，并计入 `try_execute` 留给新工作的空间。`ConnInner::resume`、`akio_http::Executor::resume`、
`ConnSink::resume` 和 `akio_quic::Connection::resume` 都通向它。`PoolStats` 新增 `resumes` 和
`max_queued`；线程池丢弃已退出线程的句柄，不再为每个启动过的线程保留一个。

- 经过编码的文件响应体（`FilePump`）和 HTTP/3 文件响应体，以前每 5 ms 由定时器重新投递一次，
  一秒后切断响应；现在改为续投，等待线程。
- 在线程池上运行的 gRPC 调用（`handlers_on_logical_pool`），handler 空闲时下一条消息遇到队列满，
  以前会以 `RESOURCE_EXHAUSTED` 结束；现在改为续投。打开调用仍是新工作，忙时被拒绝。
- 已下载完整的 BitTorrent piece 在磁盘线程池队列满时被丢弃并重新下载；现在改为续投。

### 修复：macOS 上从指定接口发送 IPv4 组播（akio-sys、akio-core）

`UdpBinding::send_to_on`（以及 `akio_sys::send_to_on`）用 `IP_PKTINFO` 控制消息指定接口，而 macOS 会把它
当作限定在该接口上的路由查找：没有 224.0.0.0/4 路由的接口（`lo0`，或组播路由所在接口以外的任何接口）
返回 `ENETUNREACH`，于是 mDNS（akio-webrtc）无法在这些接口上应答，
`ipv4_group_reports_the_interface_each_datagram_arrived_on` 在只有一个网络接口的 Mac 上总是失败。现在在
macOS 上发送 IPv4 组播时，为这次发送设置 socket 的 `IP_MULTICAST_IFINDEX`（它不经路由直接选定接口），
发完再恢复，并持有一把锁；binding 的其他 IPv4 组播发送（`send_to`、`send_to_tos`）也拿这把锁，所以不会
有发送从别人指定的接口发出。Linux、IPv6 和单播不受影响。

### 修复：线程扩容后很快又缩容时连接被重置（akio-epoll、akio-uring）

扩容时，组会让持有某个 `SO_REUSEPORT` socket 的线程把它交回（这个 socket 是之前缩容时转交出去的），
而交回的目标是发命令那一刻该下标上的线程，直接投递给它。如果这条命令被处理之前组又缩容了，那个线程
可能已经退役并退出：socket 停在一个没人再读的队列里，仍留在内核的 `SO_REUSEPORT` 组中分到新连接，直到
下一次扩容替换掉那个线程时被丢弃，队列里的连接全部被重置。现在交回也通过 roster 进行，像其他转交一样在
它的读锁内投递，因此一定先于任何 `Retire` 到达 socket 的"家"或另一个活跃线程。accept 时的负载均衡
（ADR-105）转交连接也有同样的竞态：目标在锁内选出，却在锁外投递；现在两者都在锁内完成。表现为
`balancing_survives_resizing` 大约每 8 次失败 1 次（四个客户端同时被重置）；修复后 epoll 和 io_uring
各跑 60 次，没有失败。

### 变更：逻辑线程池减少唤醒（akio-pool、akio-core、akio-http）

放进逻辑线程池的任务，只有在没有空闲线程能接走它时才唤醒一个睡眠线程（原先每个任务都唤醒一次，即使
所有线程都在忙也要一次 futex 调用）；新增 `Pool::try_execute_batch` 和 `ConnInner::execute_batch`，一次
加锁放入多个任务，HTTP/2 一次 read 的请求即这样交给线程池；睡下前，同一时刻最多一个线程再找 10 µs 的活，
每次查看之间让出 CPU，并且只在最近这样做找到过活时才这样做。gpu51（4 个 CPU）上 h2c 走线程池：epoll +12%、io_uring +16%、工作窃取 +20%（每秒 68 万到 76 万–81 万请求），低负载下 CPU 与改动前相同
（docs/BENCHMARKS.zh-CN.md，其中也记录了试过的变体：忙等自旋的线程从 I/O 线程那里占走一个 CPU，慢了
4%–12%）。

### 修复：分段读到的多字段请求头与一次读到时得到相同应答（akio-http、akio-ws）

超过 32 个字段的请求头会用能容纳上限（100）的空间再解析一次；分段到达时，32 个字段的那次尝试会沿用
较大那次的计数继续，而 `fields` 用 `==` 比较，于是永远不会停在上限：超过 100 个字段、其后还有一行畸形
内容的请求头被以 400 应答，而一次读到的同一个请求头以 431 应答（模糊测试 `http1_request` 发现）。现在
一旦请求头已出现超过 32 个字段，`parse_head` 直接进行较大的那次解析（借助新增的 `Resume::fields`），
这也避免了此类请求头在每一段到达时都从头解析；akio-ws 的字段循环用 `>=` 检查上限。该输入已加入
`http1_request` 的语料种子，并有测试把请求头在每个偏移处切开喂入。

### 新增：UDP 监听器、运行时绑定的 UDP 套接字和 QUIC 服务端的接入过滤器（akio、akio-core、akio-epoll、akio-uring、akio-quic；akit A220）

ADR-178。`Listener::filter` 现在可用于 UDP 监听器：对来自尚无连接的对端的每个数据报，在 `udp_max_peers`
和 `on_open` 之前询问它，被拒绝的数据报被丢弃，不保留对端的任何记录，并计入 `LoopCounters::filtered`。
在数据报监听器（`serve_datagrams`）上每个数据报都询问，被拒绝的不会到达 handler（epoll、kqueue 和
io_uring）。`Engine::set_listener_filter` / `clear_listener_filter` 可在运行中的 UDP 或数据报监听器上替换它，
无需重新绑定（此前答 `Unsupported`，在 UDP 监听器上设置过滤器会让 `build` 失败）。运行时绑定的套接字用新增的
`Engine::bind_udp_filtered` 带上过滤器，从第一个数据报起生效，并用 `UdpBinding::set_filter` / `clear_filter`
替换。akio-quic 的服务端在 Initial 包建立新连接之前，经新增的 `Conn::filter_allows` 再询问一次过滤器（在任何
TLS 计算之前，不回送任何东西），所以 UDP 对端建立之后替换的过滤器对其新的 QUIC 连接生效；akio-h3 的监听器
经 `QuicServer` 得到同样的效果。DPDK 监听器仍不支持过滤器。

### 变更：调度模式改名：`Scheduling::Rounds` 改为 `WorkStealing`，`Scheduling::Loops` 改为 `EventLoops`（akio、akio-epoll）

ADR-104 的 2026-11-26 更新。`Scheduling::Rounds(RoundsConfig)` 现在是
`Scheduling::WorkStealing(WorkStealingConfig)`，`Scheduling::Loops` 现在是 `Scheduling::EventLoops`
（仍是默认）；akio-epoll 中 `RoundsConfig` 改为 `WorkStealingConfig`，`RoundsGroup` 改为
`WorkStealingGroup`，模块 `rounds` 改为 `work_stealing`。环境变量 `AKIO_ROUNDS_POLLERS`、
`AKIO_ROUNDS_TRACE`、`AKIO_ROUNDS_SPIN` 和 `AKIO_ROUNDS_POLL_INTERVAL` 改为 `AKIO_WORK_STEALING_*`，
`AKIO_DEFAULT_SCHEDULING` 的取值改为 `work-stealing` 或 `event-loops`（原为 `rounds` 或 `loops`），
指标中的后端标签改为 `epoll-work-stealing` / `kqueue-work-stealing`，跟踪输出的行以 `work-stealing-trace`
开头，`http-bench` 和 `tools/bench/shared.sh` 用 `work-stealing` 代替 `rounds`，`skew-bench server` 的模式
改为 `event-loops` 或 `work-stealing`（原为 `loops` 或 `rounds`）。旧名字没有出现在任何发布版本中，
所以没有保留别名。原因："rounds" 说的是内部的工作单位，即连接的一轮，而不是用户选择的东西：每个连接
绑定在一个线程上，还是由一组互相窃取工作的 worker 执行。"一轮"仍指连接的一轮。

### 变更：走线程池的 HTTP/2 响应由连接自己的线程写出（akio-http、akio-core）

开启 `H2Config::handlers_on_logical_pool` 时，在线程池任务里作答的 handler 不再自己锁住连接、写出
响应：它只把响应放进队列，每批一个任务（新增的 `ConnInner::run_on_loop`）在连接的 I/O 线程（工作窃取
模式下是处理它下一轮的 worker）上一次编码并写出整批。handler 自己投递到线程池的工作
（`detach_to_pool`、`executor`）、其他线程和定时器仍自己写出。gpu51 实测（docs/BENCHMARKS.zh-CN.md）：
走线程池的 h2c 提升 30%–39%（每秒 49 万到 65 万–67 万请求）；inline 不变。剩下的是逻辑线程池自身的
交接（每个任务一次 futex 唤醒和一次上下文切换）。

### 修复：绝对形式的请求目标按其 path 和 host 处理（akio-http、akio-h3；akit A200）

ADR-177。目标为绝对形式的 HTTP/1 请求（`GET http://a.example/admin/x?q HTTP/1.1`）按 RFC 9112 §3.2.2 对源服务器的要求处理：`Request::target` 为其 origin 形式（`/admin/x?q`，path 为空时为 `/`），目标的 authority（去掉用户信息）替换 `Host`。此前目标原样保留，路由器认不出这个路径，而代理向上游请求的是该 path：akit 的模糊测试发现这样的请求绕过了保护 `/admin/*` 的路由。`Request::raw_target()` 给出发送时的目标，访问日志记录它。HTTP/1.1 仍要求恰好一个 `Host`。不属于 RFC 9112 给源服务器的任何形式的目标（`CONNECT` 以外的 authority 形式、相对路径、`OPTIONS` 以外的 `*`、没有 host 的绝对形式）以 400 应答。在 HTTP/2 和 HTTP/3 上，`:path` 不是 origin 形式（或 `OPTIONS` 的 `*`）的请求（包括绝对 URI）是畸形请求（RFC 9113 §8.3.1、RFC 9114 §4.3.1）。

### 变更：WebAssembly guest 调用便宜 44%（akio-wasm；akit A180）

ADR-125 的 W5。在基准机上，于热实例上调用一次 fit 的 Go `headers` guest 由 9.1 µs 降到 5.1 µs（wazero 编译器
3.5 µs，其解释器 42 µs），一次类型化宿主调用由 28 ns 降到 17.5 ns。翻译器折叠并融合 Go 的 `wasm` 代码中不必要
的部分（`i64.extend_i32_u`、地址的 wrap、存储/返回/传递的常量、两次 `eqz` 的测试、栈指针的更新），分支收取目标
块的燃料，类型化宿主函数（`Linker::func_wrap`）直接操作槽而不经 `Value`。燃料计量与之前完全相同。公开 API 不变；
`examples/wasm-bench.rs` 测量一次调用及其各部分。

### 新增：每次拨号自己的连接超时，`Engine::dial_with`（akio、akio-core、各后端、akio-http；akit A12、A79）

ADR-154。`Engine::dial_with(addr, DialOptions::new().connect_timeout(d), acceptor, on_error)` 用自己的
超时约束一次拨号的 TCP 握手，可比引擎的 `Config::connect_timeout` 短或长（超时后 `on_error` 收到
`TimedOut`），这样代理的每个上游都能在同一个引擎上按自己的超时拨号。所有 TCP 后端都支持：epoll/kqueue
事件循环、工作窃取调度、io_uring，以及 DPDK（代替其协议栈的 10 s）。`HappyEyeballs::dial` 和 `connect` 现在
每次尝试都使用其 `connect_timeout`，包括单个地址和竞速线程已满时依次拨的地址（过去用引擎的），经由它们
拨号的客户端（akio-http 的 `Client`、`H2Client::connect`、akio-ws）也是如此；`H2Client::dial` 同样使用
`H2Options::happy_eyeballs.connect_timeout`。`dial_udp` 没有连接超时：UDP 没有握手。

### 新增：`akio::timer::after_send`，任何线程都能设置的定时器（akio-core；akit A45）

ADR-154。`timer::after_send(delay, f: FnOnce() + Send)` 在 akio 唯一的进程级定时器线程（`akio-timer`，
首次使用时启动，空闲 30 s 后退出）上执行 `f`，无论由哪个线程设置；`SendTimer::cancel()` 可在任何线程
调用，并说明定时器是否仍在等待。有界（`MAX_SEND_TIMERS`，最多 2^20 个待执行，超出返回
`Error::Overloaded`），从不提前，panic 的任务会被捕获并记录。供没有自己事件循环的控制面代码使用（探测及其
截止时间、清理、刷新）；任务必须很快且不阻塞，把实际工作投递到别处。在 I/O 线程上，事件循环内的
`timer::after` 仍然更便宜。

### 新增：供应用自身阻塞任务使用的 `akio::Pool`（akio、akio-core；akit A117）

`akio` 门面在 `PoolConfig`、`PoolStats` 之外再导出 `Pool`、`Rejected` 和 `Job`：应用可以在引擎的
逻辑线程池之外建一个自己的有界线程池（`Pool::new(PoolConfig)`），用于不能拖住其他任何事情的阻塞
任务（例如缓存的磁盘层），并用 `Pool::try_execute` 提交任务；它从不阻塞，队列已满或线程池已关闭时
把任务作为 `Rejected` 交还。`akio_core::Pool` 不再是 `#[doc(hidden)]`。

### 新增：`Telemetry::open_accepted`（akio-core、各后端；akit A30）

`Telemetry::open_accepted()`（以及 `Metrics::open_accepted`、`Metrics::to_json` 中的
`"open_accepted"`）统计当前打开的、由各 TCP listener accept 的连接，不含 `open_connections` 同样
计入的拨出连接、接管的流（adopt）、UDP 对端和 TUN 设备：网关在同一个引擎上拨上游时，这正是它要报告
的客户端连接数。每个后端（epoll/kqueue 事件循环、工作窃取调度、io_uring、DPDK）在关闭时说明连接的种类
（面向后端的 `Telemetry::conn_closed` 接收它）；一次 accept 仍然只做一次原子更新。

### 新增：被排空的空闲 HTTP/1 连接在宽限期后关闭（akio-http；akit A54）

`HttpConfig::idle_drain_grace`（默认 250 ms）：排空监听器时（`Engine::shutdown_listener`、
`Engine::shutdown`），空闲的 HTTP/1 keep-alive 连接不再被立即关闭，从而与客户端可能已经发出的请求
竞争。它最多保持打开到宽限期结束；期间到达的请求、或已在接收缓冲区中的请求，以
`Connection: close` 应答，并在响应后关闭连接；只收到一部分的请求、或 body 正在到达的请求，算作
忙碌，同样如此应答；没有请求则在宽限期结束时关闭连接。排空的期限是宽限期的上限。
`Duration::ZERO` 保持旧行为。在宽限期内转为 HTTP/2 的连接立即收到 `GOAWAY`。

### 新增：监听器的响应观察者，每个请求不分配内存（akio-http、akio-h3；akit A29）

ADR-158。`ResponseObserver::on_response(&self, resp, req, words: [u64; 2], started: Instant)`，
用 `HttpAcceptor::observer`（HTTP/1.1 和 HTTP/2）或 `akio_h3::serve_with_observer`（HTTP/3）设置
一次；请求用 `Context::set_observed(words) -> bool` 选择被观察，它把两个字和时间内联存储。每个被
观察的请求，观察者在其响应发出时运行一次，在发送它的线程上，位于过滤器之后，无论响应是内联发出、
分离后发出、挂起后发出、经扣住的响应头发出还是流式发出（在响应头时）；从未发出的响应不被观察。
每个连接克隆自己对观察者的句柄，所以请求不会增加其他线程共享的计数；被观察的 HTTP/1.1 请求不分配
内存（有测试计数）。新增 `transport::ConnSink::observer` 和 `transport::conn_observer`，供接缝上的
传输使用。HTTP/2 会话装箱在 HTTP/1 会话中（每个 HTTP/2 连接一次分配），让空闲的 HTTP/1 连接保持在
其大小预算内。

### 新增：可以挂起 body 流式到达的请求（akio-http、akio-h3；akit A75）

ADR-159。对 body 流式到达的请求（`BodyMode::Stream`），`Context::suspend` 不再返回 `None`：从挂起
起扣住 body 的读取（HTTP/1.1 停止读连接，HTTP/2 停止归还窗口，HTTP/3 扣住流），已经读到的数据
（一次读取的量，或一个流窗口）被保留，`Suspended::resume` 的闭包返回后，恢复的上下文的 `on_body`
接收器按序拿到完整的 body，读取继续。在闭包中扣住读取（`body_reads`）的处理器保持扣住；期间离开
的客户端触发 `on_gone`；未恢复就被丢弃的请求应答 `500`，其 body 被读过。HTTP/1.1、HTTP/2 和
HTTP/3。

### 新增：每个连接自己的空闲超时（akio-core、akio-epoll、akio-uring；akit A78）

ADR-155。`Conn::set_idle_timeout(Option<Duration>)` 让一个 TCP 连接或 UDP 对端（接受的或拨出的）用
自己的空闲超时代替引擎的（`Config::idle_timeout`、`Config::udp_idle_timeout`）：`None` 表示无论空闲
多久都保持打开。可在任何线程调用；连接在自己的 I/O 线程上以 `ErrorKind::TimedOut` "idle timeout" 关闭，
与引擎的空闲关闭相同。`Conn::set_idle_counts_writes(bool)` 把发出的数据也算作活动（每隔超时的八分之一
检查一次），供两边都不发送才算空闲的转发使用。支持 epoll/kqueue 事件循环、工作窃取调度、io_uring 和 UDP
事件循环；DPDK 与 TUN 返回 `Unsupported`。不设置的连接行为与以前完全相同：事件循环只在设置改变时才读取
它（`LoopLink::retime_conn`）。

### 新增：在运行时添加、移除并排空 UDP listener（akio、akio-epoll、akio-core、akio-quic、akio-h3；akit A22）

ADR-155。`Engine::add_listener` 接受按对端区分的 UDP listener（使用独立线程），`Engine::remove_listener`
/ `shutdown_listener(id, drain)` 可以移除它们：来自新地址的数据报被丢弃，而 listener 已有的对端继续得到
服务；有排空时每个对端收到 `on_shutdown`，到截止时间仍在的被关闭；listener 在所有线程上都没有对端后
关闭 socket，线程随之退出，除非它们还服务 `dial_udp` / `bind_udp`。`UdpBinding::shutdown(drain)` 以
同样方式排空运行时绑定的 socket。QUIC 服务端的连接会得知此事（`QuicHandler::on_shutdown`），akio-h3
发送 `GOAWAY`，回答进行中的请求，并以 `H3_REQUEST_REJECTED` 拒绝之后的请求（引擎关闭现在也会发送
`GOAWAY`）。数据报 listener 与 DPDK 仍为 `Unsupported`。

### 新增：连接的 TCP 计数器、带首写的拼接、拼接隧道（akio-ebpf、akio-mux、akio-socks；akit A170）

ADR-156。用 sockmap 中继拼接两个 `akio` 连接的代理不再需要伸手去拿 `Conn::inner`：

- `akio::ebpf::conn_byte_counts(&Conn<H>)`（以及 `inner_byte_counts(&ConnInner)`）读取连接的 TCP
  计数器。`ByteCounts` 新增 `unread`（`SIOCINQ`，接收队列）和 `consumed()`（`received - unread`：
  用户态读走的字节，包括 PROXY 头或 ClientHello）。其背后的三次调用会重读，直到 `TCP_INFO` 在前后
  一致。收到的 FIN 不再在 `received` 中计为一个字节，本端已被确认的 FIN 也不再计入 `written`
  （拨出的 socket 的 `written` 仍像内核那样计入其 SYN）。
- `Relay::splice_conns_with(&Conn<A>, &Conn<B>, first: &[u8]) -> Result<Splice, SpliceError>`
  （以及面向 `ConnInner` 的 `splice_inner_first`）在两个 socket 都进入 map 之后、中继任何字节之前，
  把 `first` 写入 `b` 的 socket。`SpliceError` 带有错误以及 `first` 已写出的字节数。
  `Splice::base()` 保存中继开始时两个 socket 的计数器，在闸门下读取（`consumed` 在 socket 进入 map
  之前读取，因为进入后 `SIOCINQ` 可能报告的是 psock 的队列）；所有连接间的拼接都会填充它。
- `akio::ebpf::Tunnel`（`Relay::tunnel`、`Relay::tunnel_inner`）运行一对拼接的连接：`base`、
  `counts`、`relayed_from`、空闲探测（`activity`、`moved`）、`close_after_forward`（结束一侧收到的
  全部字节进入另一侧发送队列后再关闭另一侧，或在停滞后关闭，由唯一的 `akio-ebpf-drain` 线程轮询）
  以及 `late_payload`。它只弱引用两个连接。
- akio-socks 的 `CONNECT` 拼接改为基于 `Tunnel`：其私有的 drain 线程被移除；一侧的 drain 目标现在
  计入拼接时还在另一个 socket 接收队列里的字节（先发问候的服务器），旧的目标漏算了这部分。
- akio-mux：`ProxyHeader::wire_len()` 是读取到的头在线上的长度（`parse`，因而也包括
  `ProxyProtocol` 附加的头），本地构造的头为 `None`。该结构体新增一个私有字段（请用 `proxy` /
  `local` 构造头），相等比较与哈希忽略它。

### 新增：HTTP/1 响应的 `Connection: close` 关闭连接并停止读取 body（akio-http；akit A24）

ADR-157。`Connection` 字段含 `close` 的响应（用 `respond` 发出、来自 `Detached`、在被扣住的
响应头之后，或作为流式响应头）现在写出后关闭 HTTP/1 连接，不论请求要求什么，且连接不再读取：
服务拒绝的请求 body（`413`、`401`）的其余部分不再读取，排在其后的流水线请求不再处理。完整响应
在发出时停止读取，流式响应在结束时停止。此前该字段会发出，但 keep-alive 只由请求决定，body 一直
读到 body 超时。HTTP/2 和 HTTP/3 与之前一样丢弃该字段。

### 新增：`Context::limit_body`，由中间件限制的请求 body（akio-http、akio-h3；akit A49）

ADR-157。`Context::limit_body(max) -> bool` 降低请求 body 的上限，可在 handler 设置 sink 之前或
之后调用。已到达（缓冲）的 body 长于 `max` 时回答 `413`。流式 body（`BodyMode::Stream`）声明的
长度超限时立即拒绝，增长超过 `max` 时在那时拒绝：其 sink 收到新的 `BodyEvent::TooLarge`，之后
什么也收不到；除非响应已被取走（此时由 handler 回答），请求被回答 `413`；body 的其余部分不再
读取：HTTP/1 在回答后关闭连接，HTTP/2 停止给流窗口并在回答后重置它（`NO_ERROR`），HTTP/3 发送
`STOP_SENDING`（`H3_NO_ERROR`）。`transport::Started::body_refused` 告知 akio-http 之外的传输层。
被拒绝时返回 `false`：中间件不再调用 handler。

**破坏性变更（1.0.0 之前）：**`BodyEvent` 新增变体 `TooLarge`；对它的穷尽 `match` 需要增加
分支（它只在 `limit_body` 之后出现）。

### 新增：按 `Content-Length` 定界的流式 HTTP/1 响应（akio-http；akit A35）

ADR-157。HTTP/1 上的 `stream_response`（及 `Detached::stream_response`）现在按响应头给出的
`Content-Length` 为 body 定界：不用 chunked，各片按原样写出，超出长度的写入被拒绝（`Error::Io`，
类别 `InvalidInput`，一个字节也不写），body 不足其长度时 `finish` 关闭连接（请求以 `End::Gone`
结束，其 tap 收到 `TapEnd::Cut`）。响应过滤器设置的流式编码（`compress` 中间件的）或 body 过滤器
会丢掉该字段并改用 chunked，因为 body 不再是那个长度。没有长度时定界与之前相同（keep-alive 的
HTTP/1.1 上用 chunked，否则以关闭连接定界）；chunked 的响应头不再在 `Transfer-Encoding` 旁带
`Content-Length`。HTTP/2 和 HTTP/3 不变。

### 新增：`Request::local` 和 `Context::local_addr`，请求到达的地址（akio-http、akio-h3、akio-quic；akit A148）

ADR-157。与 `Request::peer` 一样填写：HTTP/1.1 和 HTTP/2 上是连接的本地地址，HTTP/3 上是 UDP
socket 的本地地址，没有时为未指定地址（`Request::new`、Unix 域 socket）。
`akio_quic::Connection::local_addr` 给出 QUIC 连接的本地地址。

### 新增：绑核时为逻辑线程池保留 CPU（akio、tools/bench）

`EngineBuilder::reserve_pool_cpus(n)`（或 `AKIO_POOL_CPUS=n`），配合 `pin_io_threads`：进程可用
CPU 中的最后 `n` 个运行逻辑线程池的线程，I/O 线程绑到其余 CPU 上。未开启绑核、NUMA 放置时以及
线程池已有启动钩子时忽略。仅 Linux。`http-bench` 新增 `AKIO_BENCH_H2_POOL=1`（HTTP/2 handler
在逻辑线程池上执行）、`AKIO_BENCH_POOL_MAX=n`（线程池线程数上限）和 `work-stealing` 后端参数，
`tools/bench/shared.sh` 新增 `-h2pool`、`-cap<N>` 和 `-pool<N>` 模式。

实测（docs/BENCHMARKS.zh-CN.md）：绑核后 h2c 的下降来自逻辑线程池（inline 执行时，绑核的 h2c
最快，每秒 400 万请求 ±1%）；4 个 CPU 中保留 2 个给线程池对 io_uring 有帮助（49.6 万到 84 万），
对 epoll 没有（48.5 万到 33.7 万），并且让 HTTP/1.1 下降。同一批测量还表明，对很轻的 HTTP/2 handler
来说线程池交接占了大头：inline 每秒 320 万–400 万请求，`H2Config::handlers_on_logical_pool` 开启（曾默认开启一天，见下文）约 49 万。

### 新增：engine 范围的排队字节预算、接受连接数上限，以及只服务 HTTP/2 的 HTTP 服务端（akio-core、各后端、akio-http）

akit 的 A214、A215 和 A168，对应 fit 的 `limits.max_pending_bytes`、`limits.max_conns` 和只有 `h2c` 的 listener：

- `Config::max_pending_bytes: Option<usize>`（ADR-172；默认 `None`，可重载，`Live::set_max_pending_bytes`）：当 engine
  所有连接待发送的字节达到它时，每个连接在当前这次读之后暂停读，就像写水位暂停单个连接的读一样；回落到它的四分之三时
  恢复。一个监视线程（`akio-budget`，仅在设置了预算时存在）每毫秒（低于预算一半时每 10 毫秒）对各 I/O 线程已有的
  `queued_bytes` gauge 求和；写路径不变，读只多一次 relaxed load。连接通过每个后端都会询问的 `ConnInner::read_held`
  暂停，每轮挂起一次，并像 `hold_reads(false)` 那样被唤醒。新增：`LoopCounters::budget_pauses`
  （`akio_budget_pauses_total`）、`Telemetry::pending_bytes`、`Telemetry::over_budget`。
- `Config::max_accepted_connections: usize`（ADR-173；默认 0，不限制；可重载，`Live::set_max_accepted_connections`）：
  超过它的 TCP 接受连接在 `accept` 后立即关闭并计入 `rejected`，不论 engine 拨出了多少连接；`max_connections` 仍统计
  所有连接。它读取 akit A30 的计数器（`Telemetry::open_accepted`，按 `claude/akit-open-requests` 上的原样引入）。
- `HttpConfig::http1: bool`（ADR-174；默认 `true`）：为 `false` 时服务端只说 HTTP/2，就像只以 prior knowledge 提供
  `h2c` 的 listener：前几个字节偏离客户端 preface 的连接收到 `GOAWAY`（`PROTOCOL_ERROR`）并被关闭；不接受
  `Upgrade: h2c`。
- `tools/bench/echo.sh connect`（每秒新建 TCP 连接数，即 accept 路径），以及基准服务端的
  `AKIO_BENCH_MAX_PENDING_BYTES` / `AKIO_BENCH_MAX_ACCEPTED`，用于 docs/BENCHMARKS.zh-CN.md 中的 A/B
  （“engine 预算与接受连接数上限”）。

### 新增：I/O 线程绑核，以及共享线程组基准（akio、tools/bench）

`EngineBuilder::pin_io_threads(bool)`（或 `AKIO_PIN_IO_THREADS=1`），默认关闭，把每个 I/O 线程
绑到进程可用 CPU 中的一个，在各线程组之间轮流分配（共享和独占的 listener、客户端线程；`set_threads`
新增的线程和运行时新增的线程组接着轮转）。NUMA 放置或 BPF 引流已绑定的线程组保持不变；工作窃取调度的
worker 不绑核。仅 Linux。

原因（docs/BENCHMARKS.zh-CN.md，“共享 I/O 线程组与 I/O 线程绑核”）：忙碌 I/O 线程数与 CPU 数相同
时（按 CPU 数确定大小的共享组就是如此），调度器有时会把其中两个叠在同一个 CPU 上；不绑核时，3 个
listener 共享 4 个线程的 HTTP/1.1 在每秒 612k 到 752k 请求之间波动，绑核后稳定在 754k（±1%），
达到或超过 12 个独占线程。但 handler 在同一组 CPU 的逻辑线程池上执行的 h2c 绑核后最多下降一半，
所以默认关闭。`tools/bench/shared.sh` 测量共享与独占线程组，各自绑核与不绑核（`http-bench` 新增
`AKIO_BENCH_LISTENERS` 和 `AKIO_BENCH_SHARED`）。

### 修复：拒绝 RFC 9112、RFC 9113 和 RFC 9114 规定为畸形的请求（akio-http、akio-h3）

akit 的 A169，由 akit I25 的一致性测试套件发现：akio 的服务端曾把这些请求交给应用，akio 上的代理再把它们转发给上游：

- HTTP/1：带多个 `Host` 字段的请求按 RFC 9112 §3.2 的要求以 400 应答并关闭连接（此前会接受，中间设备可能按其中任意一个路由）。
- HTTP/2：请求或 trailer 字段的名字含 0x00-0x20、0x41-0x5A 或 0x7F-0xFF 范围内的字节，或值（伪首部字段的值也算）含 NUL、CR 或 LF 时，以 `PROTOCOL_ERROR` 重置该流（RFC 9113 §8.2.1）。此前只拒绝大写名字；值里的 NUL 会到达应用，HTTP/1.1 客户端随后把它写给上游。
- HTTP/3：同上，按 RFC 9114 §4.2 的要求。

HTTP/2 的这些检查没有可测出的开销：HPACK 解码器在读取字符串时用一张 256 项的表算出每个字段的字节类别，并和
动态表条目存在一起（按索引给出的字段完全不扫描），服务端对一个块只做一次 UTF-8 检查取得文本，而不是每个名字和
值各一次。处理函数内联时，h2c 比第一版逐字节检查快 10–14%（docs/BENCHMARKS.zh-CN.md）。

### 修复：HTTP 客户端请求的超时不再把请求一直保留到超时时间（akio-http）

akit 的 A171，由 akit I25 的基准测试发现：akit 的代理每个请求约增长 240 字节（每秒 23 万请求的 35 秒运行中达 1.8 GiB）。定时器线程上为请求的 `timeout`（`Client`）以及 h2 流的超时和 header、idle 检查（`H2Client`）安排的任务，在请求结束后仍留在队列中，一直保留其 exchange 的内存（或其回调和流控制）直到延迟过去。超时为 60 秒时就是一分钟的请求，为一小时时就是一小时的请求。现在请求结束时就取消该任务，已取消任务的堆条目在数量超过存活任务后被清理。

安排和取消任务不再唤醒定时器线程，也不再碰所有线程共享的计数器：每个线程把任务和取消放进自己的队列，只有某个任务
在定时器线程下次醒来前到期（或它空闲睡眠时来了取消）才唤醒它，队列不断有消息时它每 10 ms 收集一次，所以被取消的
任务在 10 ms 内释放。10 秒超时现在让 HTTP/1.1 客户端在 epoll 上慢 1.6%、io_uring 上慢 3.3%，此前是 15–17%；带
超时的 h2 客户端快 1.11 倍（epoll）和 1.69 倍（io_uring）（docs/BENCHMARKS.zh-CN.md）。

### 新增：`Client::close_idle`（akio-http，akit 的 A10）

`akio_http::client::Client::close_idle` 立即关闭客户端所有空闲的 keep-alive 连接，并且此后每个连接在收到响应后
关闭而不再放回空闲池，与引擎的优雅关闭已有的做法相同；之后发出的请求仍会被处理，各用一个新连接。此前客户端的空闲连接
只在 `ClientOptions::idle_timeout`（默认 90 秒）之后、服务器关闭它们时或引擎关闭时才关闭：丢弃 `Client` 不会关闭它们，
因为每个空闲连接都持有一个克隆。放弃一个客户端的应用（akit 中被重载替换的上游池）调用它，让连接随之关闭。测试：
`client` 的 `close_idle_closes_idle_connections_now`。

### 修复：TLS 服务端接受 server name 为 IP 地址的 ClientHello（akio-tls）

akit 的 A172，由 akit I25 的基准测试发现：wrk 对 `https://127.0.0.1/` 的 HTTPS 请求全部失败。wrk（OpenSSL）即使在主机是 IP 地址时也把 URL 的主机作为 SNI 发送（RFC 6066 不允许），akio-tls 的服务端随即以 `decode_error` 应答。现在这样的名字被视为没有名字，与 Go、OpenSSL 和 nginx 的服务端一致；主机名末尾的点被去掉，而不再使握手失败。空名字或非 ASCII 名字仍会使握手失败。

### 修复：使用工作窃取调度的 Unix 域 listener 能正常服务（akio、akio-epoll）

使用 `Scheduling::WorkStealing` 的 `Listener::unix`（或 `unix_from_std`）listener，以及在
`AKIO_DEFAULT_SCHEDULING=work-stealing` 下的任何 Unix 域 listener，过去被当作 TCP listener 绑定在其未指定
地址上：socket 文件从未出现，连接它会失败，TCP listener 上的 `unix_mode` 也没有被拒绝。工作窃取调度组
现在服务 Unix 域 socket（`WorkStealingGroup::bind_unix_listener`；accept 任务 accept 时不读取地址，连接的
地址为 `UNIX_ADDR`），`unix_mode` 也像事件循环一样被校验。akio-http 的 `unix_listener` 测试在
工作窃取调度下通过。

### 变更：TCP listener 默认共享一组 I/O 线程（akio、akio-epoll、akio-uring、akio-core）

ADR-130 第一至三阶段。epoll/kqueue 事件循环上的 TCP listener（绑定的、继承的或 Unix 域的）
不再各自获得每核一个 I/O 线程，而是共享一组，大小由新增的 `EngineBuilder::io_threads(n)` 决定
（默认每核一个线程）。8 核上的 HTTP、gRPC 和管理三个端口现在运行 8 个 I/O 线程，而不是 24 个。
每个线程监听所有 listener 的 socket，并运行该 listener 的 acceptor 和 accept 过滤器；连接留在
接受它的线程上。

- `Listener::threads(n)` 和新增的 `Listener::dedicated()`（每核一个）照旧让 listener 独占一组
  线程：为管理端口或对延迟敏感的协议提供隔离。UDP、数据报、DPDK 和 BPF 引流的 listener 仍独占
  线程组。
- io_uring：ring 选项（`UringConfig::entries`、`sqpoll`）相同的 listener 共享一组，大小由
  `io_threads` 决定；每个监听 socket 有自己的 multishot accept，其 `user_data` 标明 listener 和
  socket。移除一个 listener 会取消它的 accept，并只排空它的连接。io_uring 不可用时它们退回 epoll
  的共享组（或在 `strict` 时报错）。
- 工作窃取调度（ADR-104）：`WorkStealingConfig`（解析后的 poller 数和 worker 数）相同的 listener 共享其
  worker 和 poller，而不是各自一个池；每个 listener 保留自己的 accept 任务和过滤器，之后加入的
  listener 的 accept 任务投递给 poller，移除一个 listener 只关闭它的任务、只排空它的连接。Unix
  域 listener 也一样共享。
- 按 listener 的 API 仍然每个 listener 一项：`local_addrs`、`listeners`、`threads` 以及各个
  `ListenerId`。`threads()` 为共享组的每个 listener 报告该组的大小（移除后为 0）；对共享 listener
  调用 `set_threads` / `set_listener_threads` 会调整共享组的大小，影响组内所有 listener。
- 对共享 listener 调用 `remove_listener` / `shutdown_listener` 只关闭它的 socket、只排空它的
  连接；线程继续为其他 listener 服务直到 `shutdown`。
- 遥测：共享线程的 `LoopMeta::listener` 为 `None`；`ConnInfo::owner.listener` 标明每个被 accept
  的连接来自哪个 listener。
- 面向后端：`Group::add_listener`、`remove_listener`、`await_listener_removed`、
  `set_listener_filter` 和 `akio_core::ListenSocket`；`EpollGroup::shared`、
  `WorkStealingGroup::shared` 和 `UringGroup::shared`。一个 epoll/kqueue
  事件循环现在保存所在组的 listener 表。

### 修复：在逻辑线程池上调用 HTTP 客户端不再使线程池死锁（akio-core、akio-http、akio-ws）

HTTP/1.1 客户端（复用 keep-alive 连接时）和 HTTP/2 客户端（每个请求、流式请求、WebSocket、取消、
超时和 `close`）通过向逻辑线程池投递一个空任务、让它的完成回调在连接的事件循环上执行，来进入该
事件循环。因此，在线程池上执行的 handler 发出请求并等待（`send(..).wait()`）时，请求要开始就还需要
另一个线程池线程：所有线程池线程都这样等待时，没有一个请求能开始；而请求默认没有超时，它们会永远
等下去。服务端的请求头、空闲和请求体超时，以及 HTTP 服务端连接和 WebSocket 客户端连接的优雅关闭 `on_shutdown`
也走同一条路径，所以线程池卡住时它们也会停止。

- 新增 `Conn::run_on_loop(f)`（akio-core）：直接投递到事件循环、不经过线程池任务，`f` 在所属
  I/O 线程上执行并获得 handler 的 `&mut` 访问权。上述各处现在都使用它。
- 交给某个连接的请求，如果该连接在事件循环开始处理它之前关闭，不再丢失（原先完成回调被静默丢弃，
  `wait()` 永不返回）：HTTP/2 客户端以 `ClientError::Closed` 让它失败，HTTP/1.1 客户端为它重新建立
  连接。
- docs/rules.zh-CN.md 规则 2：线程池任务从不等待同一线程池中的其他任务，线程池任务中的阻塞调用都带
  超时，进入事件循环使用 `run_on_loop`。

### 变更：`run_on_pool` 改名为 `handlers_on_logical_pool`，所有协议默认关闭（akio-http、akio-h3、akio-grpc、akio-arpc）

把每个请求的中间件和 handler 放到引擎逻辑线程池上执行的开关，按它实际移动的内容改名：
`HttpConfig::handlers_on_logical_pool`、`H2Config::handlers_on_logical_pool`、
`H3Config::handlers_on_logical_pool`、`GrpcServer::handlers_on_logical_pool(bool)` 和
`Routes::handlers_on_logical_pool(bool)`（arpc），原名都是 `run_on_pool`（尚未随任何版本发布，所以不保留
deprecated 别名）。`H2Config` 的开关自 2026-11-25 起默认开启，现在改回关闭（ADR-094 的 2026-11-26
更新；同轮 A/B 和 profile 见 ADR-176）：同样 4 个 CPU 上，线程池交接让很轻的 HTTP/2 handler 从每秒 320 万–400 万请求降到约 49 万
（docs/BENCHMARKS.zh-CN.md；工作窃取模式下、线程池限制为 16 个线程时上限相同，线程更少则更低）。
除非服务自己打开开关，HTTP/2 stream 重新在 I/O 线程上 inline 执行；
单个请求仍可用 `Context::detach_to_pool` 放到线程池。

### 修复：四处引擎挂起（akio-epoll、akio-uring、akio-http、akio-ws、akio-h3、akio-quic、akio-webrtc、akio-turn、akio-kcp）

- **共享定时器线程上的 panic 不再让进程里之后的所有定时器停摆。** akio-http、akio-ws、akio-h3
  （客户端请求截止时间）、akio-quic、akio-webrtc、akio-turn 和 akio-kcp 的定时器线程运行任务时不捕获
  panic，而这些任务会走到用户回调（handler 的 `on_close`、请求的回调）。一次 panic 就会杀死该线程；
  此后 `after` 系列函数静默丢弃任务，请求、握手和关闭超时全部失效。现在会捕获任务中的 panic，与
  akio-media 的定时器已有的做法一致。
- **事件循环在排空之后投递给自己的命令不再被搁置。** 在循环自己的线程上投递时会跳过唤醒，因为循环
  在每批事件之后都会排空队列；但在那次排空之后运行的回调（空闲、写或握手定时器触发的 `on_close`，
  退役或排空时的回调）可能为同一循环上的其他连接投递命令，这些命令要等到别的事情唤醒循环才会处理：
  在一个没有剩余定时器的空闲循环上，永远等不到。现在循环若给自己投递过命令，会在阻塞之前再排空一次
  （epoll/kqueue 的 TCP 与 UDP 循环，以及 io_uring）。
- **工作窃取调度下，接受过滤器可以停止自己的监听器。** 过滤器在监听套接字的锁下运行，而
  `stop_listening` 关闭套接字时要拿这把锁：移除自身监听器的过滤器会让 worker 死锁。现在过滤器在
  这把锁之外运行；监听器关闭时正在检查的连接会被丢弃。
- **driver 模式的工作窃取调度会轮询每个 poller。** worker 总是先尝试第一个 driver，其他线程排入的
  工作也总是唤醒第一个 driver，不管是否有 worker 在其中等待；于是空闲 worker 少于 poller 时（例如
  `WorkStealingConfig::new(2, 1)`），第二个 poller 的监听器、拨号和连接可能永远得不到轮询。现在 worker
  轮流使用各个 driver；只要另有 driver 无人等待，阻塞中的 worker 每 10 ms 醒来轮询下一个；投递者会
  打断确实有 worker 阻塞其中的 driver；即将阻塞的 worker 会先运行它上次查看之后排入的工作。

### 修复：客户端的截止时间、连接断开和池满不再导致挂起或重复发送（akio-grpc、akio-arpc、akio-h3、akio-http）

- **调用的 `done` 不再在截止时间线程上运行**（akio-grpc、akio-arpc）。每个 crate 用一个线程触发
  所有客户端截止时间，它会运行超时调用的调用方回调：gRPC `bidi` 调用的 `done`、arpc
  `call_async` 的 `done`。在那里发起的阻塞调用（`unary`、`collect`、`call(..).wait()`）会等待
  一个只有该线程才能触发的截止时间，进程内所有截止时间从此停摆。这些回调现在在回调线程
  （`akio-grpc-callbacks`、`akio-arpc-callbacks`）上运行；crate 自己的等待者仍在截止时间线程上
  被唤醒。API 文档和手册说明了 `done` 在哪里运行。
- **`default_timeout(None)` 的 gRPC `collect` 和 `unary` 不再永远等待**：若 HTTP/2 连接在调用
  开始后、请求到达连接的 I/O 线程前断开（此时经逻辑池的那一跳被跳过，请求被丢弃而没有任何事件），
  调用现在以 `UNAVAILABLE` 结束。
- **逻辑池拒绝读文件时，HTTP/3 文件响应不再在 I/O 线程上读文件**（akio-h3）。读取改为每 5 ms
  从 HTTP 层的定时器线程重新提交，与 HTTP/1.1 和 HTTP/2 的文件泵相同；池持续满一秒后重置该 stream。
- **`H2Upload::try_write` 不再重复发送字节**（akio-http）。逻辑池拒绝去往连接 I/O 线程的那一跳时，
  它返回 `Err(Closed)` 却把字节留在队列中，调用方再写一次就会发出两遍。现在字节会被收回。

### 修复：在应用线程上进行 HTTP/3 QPACK 编码和 WebSocket 发送不再死锁（akio-h3、akio-quic）

与客户端请求锁同类的死锁：在 QUIC 连接的 handler 之外调用该连接的方法，会在调用线程上驱动连接，
为待处理的事件运行 handler；另有两处调用方持有 handler 也要拿的锁：

- 使用动态表的 QPACK 编码（服务端响应默认开启；客户端设置 `qpack_encoder_capacity` 后开启）在持有
  编码器锁时于编码器流上发送插入指令，而 handler 读取对端解码器流时要锁编码器。在应用线程上写出
  响应头或 trailers（分离的请求、流式响应的 trailers），或客户端发出请求时，若对端的确认正待处理，
  该线程会永远挂起。现在插入指令在释放锁之后、按顺序、在一把 handler 从不等待的发送锁下发出（发现
  该锁被占用的线程把它们留给持有者）。
- 基于 HTTP/3 的 WebSocket（RFC 9220）在两端都持有发送方的锁进行发送，而 handler 回应 ping 或关闭、
  以及应用回调中再发送时都要拿这把锁。在 ping（或其回调会发送的任意消息）待处理时从应用线程发送会
  挂起。其流上的发送不再在调用线程上驱动连接。

为此新增：`akio_quic::Connection::without_driving(f)`，在其中对连接的调用把驱动连接（及运行其 handler）
交给连接的定时器线程，供持有 handler 也会拿的锁的调用方使用。akio-quic 的 `testing` feature（非公开
API）提供一个强制这种交错的钩子，akio-h3 的 `off_handler` 测试使用它。

### 移除：akio-prefork（akio-prefork、akio、akio-sys）

ADR-129。akio 和 akit 不使用 prefork；该 crate 自 cb49a04b 起暂停维护、不再测试。对这些项的外部
使用者是破坏性变更：

- crate `akio-prefork`（`Prefork`、`BpfSteering`、`ListenMode`、`CpuPinning`、`Controller`、
  `Supervisor`、`Status`、`WorkerInfo`、`Worker`）、它的示例 `prefork-http` 以及书中“多进程服务
  （prefork）”一章。
- `akio::EbpfConfig::shared`（只有 akio-prefork 的 worker 设置它）。`akio_ebpf::SharedSteering`
  保留。
- `akio_sys::process::{ChildSetup, configure_child, take_inherited_fd, reserve_reuseport,
  SIGQUIT, SIGUSR1}`，以及隐藏的 `akio_sys::ffi` 中的 `prctl`、`PR_SET_PDEATHSIG`、`getpid`、
  `getppid`、`ESRCH`、`SIGQUIT`、`SIGUSR1`。
- 保留：`Listener::tcp_from_std`（systemd socket 激活）、`akio_sys::process::{allowed_cpus,
  pin_current_thread, signal_pipe, kill, SIGHUP, SIGINT, SIGTERM, SIGUSR2}`。

### 新增：由别处的工作扣住响应头、过滤响应 body（akio-http、akio-h3）

ADR-128，ADR-125 的里程碑 W6（akit 的 A166 和 A167，用于 I72 的 Proxy-Wasm 响应回调），HTTP/1.1、HTTP/2 和
HTTP/3 一致：

- `Context::hold_response_head(timeout, f)`：普通响应过滤器运行之后，`f` 以 `HeldHead` 得到响应头并把它交出去
  （例如交给插件的池）；从任意线程 `resume` 后响应继续（经过外层过滤器），也可以用 `respond(Response)` 替换，或经
  `fail`、丢弃或截止时间切断（关闭 HTTP/1 连接，重置 HTTP/2 和 HTTP/3 的流，请求以 `End::Gone` 结束）。期间写入的
  流式 body 被扣住（最多 4 MiB，计入 `BodyStream::queued_bytes`）。
- `Context::add_body_filter(impl BodyFilter)`，以及 `BodyChunk` 和 `FilterDone`：body 经过在别处应答的调用，
  一次一个，期间写入的内容被扣住并交给下一次调用；最后一次调用带 trailer，可修改或添加；输出由客户端限速，然后编码
  （`compress`）并经过 tap。整体与文件 body 以流的形式经过它，不带 `Content-Length`。`BodyFilter::abort` 得知在最后
  一次调用之前结束的响应。对 `HEAD`、`1xx`、`204`、`304`、`CONNECT` 和升级不调用。
- 不公开的传输接口增加带默认实现的 `ConnSink::reset` 和 `BodySink::reset`，由 akio-h3 实现，使被切断的响应重置其
  HTTP/3 流。

### 新增：akio-wasm 的实例池，里程碑 W4（akio-wasm、akio）

ADR-125 的第四个里程碑：WebAssembly 在拥有实例的线程上运行，绝不在 I/O 线程上运行。至此 akit 的 I71 需要的 API 已经完整；
本 crate 仍属实验层，何时调整由维护者决定（docs/api-stability.zh-CN.md）。

- `InstancePool<S>`，由 `InstancePool::builder(module, linker, |index| state)` 创建，配合 `PoolConfig`（实例数：CPU 数，至多 16；
  `queue` 1024；`instance_queue` 1024；`wait_timeout` 1 s；`call_timeout` 100 ms；`init_timeout` 1 s；`start_attempts` 3；
  `InstanceLimits`）与可选的 `on_start` 钩子（Proxy-Wasm 的 `proxy_on_vm_start`）；`build()` 等到每个实例都创建完成（包括 WASI
  reactor 的 `_initialize`），否则以 `StartError` 失败。
- `submit(job, done)` 经一个有界共享队列交给任一空闲实例，`submit_to(InstanceId, job, done)` 经该实例自己的有界队列交给指定实例，
  优先处理；队列已满、池已关闭或失败、或者 id 取得之后实例已重建时，立即以 `Refused { reason: Refusal, job, done }` 拒绝，从不等待。
  任务 `FnOnce(&mut Pooled<S>) -> R` 在开始后 `call_timeout` 的截止时间内运行（`Pooled::call`、`call_typed`、`typed_func`、
  `budget`、`discard`）；`done` 在池的线程上得到 `Result<R, JobError>`，不阻塞地交回调用方的 I/O 线程（akio-http 的
  `Suspended::resume`）。在 `wait_timeout` 内没有开始的任务，在等待到期时得到 `JobError::Expired`，即使所有实例都忙（由一个
  reaper 线程看守队列）。
- 被陷入结束的实例（包括超过截止时间的客户代码）、任务 panic 的实例或被 discard 的实例，在其线程处理下一个任务之前丢弃并重建；
  排给它的任务得到 `JobError::Remade`。连续 `start_attempts` 次无法创建的实例使池失败：排队中与之后的任务得到 `JobError::Failed`。
  `close()`（或丢弃池）以 `JobError::Closed` 交回排队的任务，并中断正在运行的任务。
- `stats()`：`PoolStats`，含共享队列与每个实例队列的深度、运行中的任务、调用数、拒绝、过期、`TrapStats`（按种类的陷入）、panic、
  重建、创建失败。
- `Store::trap()`：结束 store 的那次陷入。
- 测试（`tests/pool.rs`）：卡住的客户代码在截止时间停止并重建实例、队列满时拒绝、实例忙时等待过期、`submit_to` 先于共享队列、
  发往已重建实例的任务、panic 的任务、无法实例化的模块与超过截止时间的初始化使构建失败、无法重建的实例使池失败、带排队任务与运行中
  客户代码的关闭、在完成回调中丢弃最后一个句柄、四个线程同时提交。

### 新增：akio-wasm 的宿主 API 与 WASI，里程碑 W3（akio-wasm、akio）

ADR-125 的第三个里程碑：插件可以使用宿主函数与 WASI，fit 的客户模块能够运行。W4 之前属于实验层。

- `Linker<S>`：按模块名与名字登记的宿主函数，可以是类型化的（`func_wrap(module, name, |caller, (a, b): (u32, i64)| -> Result<R, Trap>)`，
  支持 `i32`、`u32`、`i64`、`u64`、`f32`、`f64`），也可以基于 `Value`（`func_new`）；`instantiate(&mut Store<S>, &Arc<Module>, &Budget)`
  解析每个导入并检查类型；`trap_unresolved(true)` 让没有定义的函数导入在被调用时陷入，而不是拒绝模块。`Clone + Send + Sync`，
  可在多个 store 与线程间共享。`LinkError`、`InstantiateError::UnknownImport`。
- `Caller`：调用方实例内存的带边界检查视图（`read`、`read_mut`、`write`、`read_u32`、`read_u64`、`write_u32`、`write_u64`）、
  它的导出、调用的截止时间与中断、`consume_fuel`，以及 `call`：在同一预算下回调进 guest，最多嵌套 64 层（Proxy-Wasm 宿主用
  `proxy_on_memory_allocate` 正是这样做的）；其中的陷入会结束外层调用。
- `Store::typed_func::<P, R>` 与 `TypedFunc`（只检查一次，可由宿主或宿主函数调用）、`WasmTy`、`WasmParams`、`WasmResults`；
  `Store::initialize_reactor`（WASI reactor 的 `_initialize`）。
- WASI preview 1，ADR-125 的子集（`Linker::wasi_preview1(WasiConfig)`，模块 `akio_wasm::wasi`）：参数、环境变量、实时与单调时钟、
  随机字节（akio-crypto，本 crate 唯一的依赖）、标准输出与标准错误送往接收函数（`OutputStream`）、只等时钟的 `poll_oneoff`
  睡眠不晚于调用的截止时间、`proc_exit` 即新的 `Trap::Exit(code)`；没有文件系统和套接字（`EBADF`、`ENOSYS`），越出内存的指针返回
  `EFAULT`。全部 46 个函数都有定义。
- 测试：链接器、内存视图、嵌套调用及其上限、类型化调用、每个 WASI 函数；fit 的客户模块（`tests/guests`，gzip 压缩，由
  `tests/guests/build.sh` 重新构建）：Go 的 `headers` 插件（fit 的 ABI：修改字段、直接应答请求、`/loop` 在截止时间停止、
  `/grow` 与 `/panic` 陷入、实例重建）、Proxy-Wasm Go SDK 的 `http_routing`（宿主函数在 guest 中分配内存），以及 fit 的 Rust
  同步插件。`wasm_exec` 模糊测试目标的导入现在会回调进 guest。

### 新增：akio-wasm 可以运行模块，里程碑 W2：翻译与解释器（akio-wasm、akio）

ADR-125 的第二个里程碑：`akio-wasm` 现在能运行它加载的模块，仍是安全 Rust、无依赖，W4 之前属于实验层。

- `Module::new` 在验证每个函数之后把它翻译一次，成为寄存器形式：操作数栈的每个位置是固定的槽，`local.get` 不复制，常量成为立即数，
  比较与其分支合为一条指令；每字节代码至多四条 16 字节的指令，时间线性。解释器是带显式帧的 `match` 循环，从不使用原生递归。
- `Store<S>`：实例（`instantiate(&Arc<Module>, &[Extern], &Budget)`，实例之间可以相互导入）、宿主函数
  （`func_new(FuncType, Fn(&mut Caller<S>, &[Value], &mut [Value]))`）、宿主创建的全局变量、表和内存、导出、
  `call(Func, &[Value], &mut [Value], &Budget)`。`Send`，不是 `Sync`。陷入会结束 store（之后的调用返回 `Trap::Ended`）。
- `InstanceLimits`：内存（128 MiB；超过时 `memory.grow` 返回 `-1`）、表元素（10 M）、值栈（1 Mi 个槽）、调用深度（10 000）。
- `Budget`：截止时间、燃料和 `InterruptHandle`，在进入基本块时大约每 10 000 条指令检查一次（批量内存和表指令按字节计费），
  所以调用在截止时间后几十微秒内停止，无需看门狗线程；`Store::fuel_used`。
- `Trap`（规范的陷入及其措辞、运行上限、`Deadline`、`OutOfFuel`、`Interrupted`、`Host`、`Ended`、`BadCall`）、`InstantiateError`、
  `Value`、`ExternRef`，句柄 `Func`、`Table`、`Memory`、`Global`、`Instance`、`Extern`。
- 浮点遵循规范，NaN 规范化：执行是确定的。
- 测试：完整的 WebAssembly 2.0 规范测试集（21 453 个 `assert_return`、2 354 个 `assert_trap`、栈耗尽、链接、实例化）、翻译器的边界情形、
  预算、每个运行上限的低于/等于/超过、宿主函数、线性时间的翻译。模糊测试目标 `wasm_exec`（`wasm-smith` 模块，小上限）和
  `wasm_diff`（与 wasmi 对比），两者的依赖只在模糊测试中。

### 新增：akio-wasm，插件用的 WebAssembly 运行时，里程碑 W1：解码器与验证器（akio-wasm、akio）

ADR-125（已采纳），akit 为其 WASM 插件（I71）和 Proxy-Wasm（I72）提出（A165）。新 crate `akio-wasm`，
安全 Rust（`#![forbid(unsafe_code)]`）、无依赖，在 API 完整（W4）之前属于实验层；门面 crate 在 `wasm` feature 下提供
`akio::wasm`。这个里程碑只加载模块，运行模块是 W2。

- `Module::new(&bytes, &ModuleLimits)` 一遍完成二进制模块的解码与验证，时间与模块大小成线性：WebAssembly 2.0 去掉 SIMD
  （1.0 加可变全局变量、符号扩展、不陷入的浮点转整数、批量内存、多返回值、引用类型；一个 32 位内存），即 Go、TinyGo
  和 Rust `wasm32-wasip1` 生成的内容。`Module` 列出导入、导出（`export(name)`）、类型、函数类型、表、内存、全局变量和 start 函数。
- 其他特性在加载时以 `ErrorKind::Unsupported(Feature)` 拒绝并给出名字：SIMD（含 relaxed）、线程、异常处理、尾调用、
  memory64、多内存、扩展常量、类型化函数引用、GC、custom page sizes、wide arithmetic、组件。其余拒绝为 `Malformed` 或
  `Invalid`，带规范的措辞和字节偏移。
- `ModuleLimits`，每个计数在为其分配任何东西之前检查：模块大小（64 MiB）、类型（100 000）及其元数（1 000）、
  函数（100 000）、导入和导出（各 10 000）、表（100）及其初始大小（10 M）、全局变量（100 000）、每个函数的局部变量（50 000）、
  块嵌套（1 000）、`br_table` 目标（100 000）、元素段和数据段（各 100 000）。超限时为 `ErrorKind::Limit(Limit)`。
- 测试：WebAssembly 2.0 规范测试集的解码与验证命令（由 `tools/wasm-spec/convert.sh` 转换，提交在
  `crates/akio-wasm/tests/spec`）、被拒绝特性的提案文件作为拒绝检查、每个上限的低于/等于/超过、默认上限处的模块在有界时间内加载。
  模糊测试目标 `wasm_decode`（字典 `fuzz/dict/wasm.dict`）。

### 新增：由中间件修改的请求，以及得知请求的结束（akio-http，ADR-126、ADR-127）

- `Context::req_mut() -> Option<&mut Request>`（ADR-126）：中间件在处理器之前修改请求的字段、
  目标、方法或消息体；`path()`、`header()`、其后的处理器、`Files` 和响应过滤器都看到修改。请求
  被共享后（`detach`、WebSocket 升级）返回 `None`。路由参数仍读取它们匹配时的路径。`suspend`
  现在把整个请求移入恢复后的上下文，后者可以修改它。
- `Context::on_end(f) -> bool`、`Detached::on_end(f)` 和 `enum End { Sent, Gone }`
  （ADR-127）：请求结束时 `f` 恰好运行一次：响应完整交给连接后为 `Sent`（流式响应在完成时，而非
  响应头发出时），客户端先离开（分离等待或流式发送时都能得知）或响应被放弃（未完成就被丢弃的
  `Detached` 或 `BodyStream`）时为 `Gone`。多个钩子按顺序运行；结束之后添加的立即运行。`on_gone`
  保持原意，现在与它们并存（不再占用传输层唯一的对端离开槽位）。适用于 HTTP/1.1、HTTP/2 和
  HTTP/3。两者都不注册的请求没有额外分配。

### 修复：HTTP/3 客户端恢复读取、取消或超时一个请求时不再死锁（akio-h3）

在 QUIC 连接的 handler 之外调用该连接的方法，会在调用线程上驱动连接，为待处理的事件运行
handler，其中包括调用方请求自己的事件。客户端在持有某把锁时发起这类调用，而 handler 随后在同一
线程上去拿这把锁，线程于是永远等待自己：

- `H3Upload::hold_reads(false)` 在恢复流时持有请求的锁；若被暂停的数据里含有响应的结束，handler
  在结束请求时去拿这把锁。读取暂停前响应已几乎全部到达时，恢复读取的线程每次都会挂起。
- `H3Upload::cancel` 在重置流时持有这把锁；若该流有一段待处理的 body（接收线程已读入数据报、
  尚未交出其事件），同样会挂起。`write` 或 `finish` 期间待处理的可写事件也会如此。
- 请求超时线程在持有连接请求表锁时重置过期的流，而 handler 处理任何响应都要锁这张表。

handler 不再等待请求的锁（请求的失败与暂停标志改为原子量，handler 拿不到锁时的 flush 交给锁的
持有者完成），取消与超时在释放锁之后才重置流。公开 API 不变；`hold_reads(false)` 仍可能在返回
前于调用线程上报告被暂停的数据。

### 变更：io_uring 后端通过环发送响应（akio-uring、akio-core）

ADR-106。行为不变；公开 API 没有变化：

- io_uring 连接不再由 loop 调用 `write`/`writev`。loop 回调排队的数据留在队列里并描述给后端；loop
  进入内核之前，每个连接排队的字节变成一个 `IORING_OP_SEND`（多个缓冲区时为 `SENDMSG`），所有
  连接的发送都随 loop 每批完成事件后的那一次 `io_uring_enter` 交给内核。每个连接同时只有一个发送
  在途；短发送从停下的地方继续；每个连接的顺序（包括其他线程的发送、仍由 loop 执行的 kernel TLS
  socket 操作和 `sendfile` 块）保持不变；背压、`close_after_send`、`write_timeout` 以及有发送在途
  时的关闭与以前一样。
- io_uring 上，排队的不超过 1 KiB 的自有缓冲区被拷进队列尾部并立即还给池（排队的缓冲区现在要活到
  这一批的发送完成）。
- `AKIO_URING_SENDS=write` 恢复旧路径（用于 A/B 测量）。epoll 和 kqueue 不变。
- `ConnInner` 为此新增了 `#[doc(hidden)]` 的后端接口（`set_ring_sends`、`uncork_flush_ring`、
  `flush_queue_ring`、`ring_redescribe`、`ring_sent`、`ring_release`、`RingSend`、`RingSent`、`RING_IOV`）。

### 新增：TCP listener 的工作窃取调度，默认关闭（akio、akio-epoll、akio-sys）

ADR-104，均为新增：

- `Listener::scheduling(Scheduling::WorkStealing(WorkStealingConfig))`：连接的每一轮（读、handler、写）在 worker
  池中任意空闲的 worker 上执行，同一连接同一时刻只执行一轮；空闲的 worker 自己在 `epoll_wait` 中等待，
  与 Tokio 的 runtime 相同。负载按工作量而不是按连接分摊。`WorkStealingConfig { pollers, workers }`，0 表示
  默认值（1 个 epoll 实例；每个 CPU 一个 worker）。默认仍是 `Scheduling::EventLoops`
  （thread-per-core，ADR-001）。
- `AKIO_DEFAULT_SCHEDULING=work-stealing|event-loops` 为没有显式选择的 listener 指定调度方式（测试开关）。
- 只支持 epoll/kqueue 和 TCP（UDP listener 继续使用事件循环）；`Engine::set_threads` 会被拒绝。
- `akio_sys::Registry`（可在任意线程做边沿触发注册）与 `Event::hup`。
- 示例 `skew-bench`：CPU 密集的请求、连接少或负载不均，用于对比两种模式；另有 `churn`（短连接）和
  `rate`（固定的低请求速率）两种客户端。

### 变更：工作窃取调度在 worker 上 accept 和关闭连接，轻负载时唤醒更少的线程（akio-epoll）

ADR-104 第二次修订，API 不变：

- accept 不再在 driver 上执行：在 Linux 上，工作窃取模式的 listener 每个 worker 一个 `SO_REUSEPORT`
  socket，socket 就绪时投递一个 accept 任务，由某个 worker 执行（accept、创建、注册、第一轮）。连接
  及其空闲 / 写 / 握手定时器从 driver 移到一张按 id 分片的表中，由 worker 直接更新：关闭连接时把它从表中
  移除，不再向 driver 发消息，也不写 eventfd。
- 轻负载时（其它 worker 都在 park），一次轮询为它发现的第一个连接不唤醒其它 worker（由轮询的 worker
  接着执行）；通过搜索找到任务的 worker 在还有任务排队时唤醒另一个；只有一个 park 的 worker 每 10 ms 值守
  一次，而不是每个 park 的 worker 都每 10 ms 醒一次。
- `AKIO_WORK_STEALING_TRACE=1` 还会报告每秒的 unpark、driver 唤醒和 park 次数。
- 连接创建时就处于已调度状态，所以注册与第一轮之间的边沿事件不会让它入队两次；关闭开始时被 accept 的连接
  只执行一次 `on_shutdown`；因有任务被唤醒的值守会把值守交给别的 worker；被对端中止或重置的 accept 不再
  让监听 socket 暂停。
- gpu51，服务端 8 个 CPU，与本次修改前的工作窃取（以及事件循环）对比：短连接 512 x 10 个请求 513k → 703k req/s
  （事件循环 716k），512 x 1 个请求 103k → 207k 连接/s（事件循环 205k），2048 x 10 个请求 691k → 905k req/s（事件循环
  757k~878k）；1024 个连接上 10k 请求/s 时每请求服务端 CPU 16.3 → 11.3 µs（事件循环 9.1），延迟不变；50k/s 时
  15.6 → 9.9 µs。skew 场景和 64 个连接的 echo 不变，256~1024 个连接的 echo -2.5%。

### 新增：工作窃取模式的 listener 可在运行时添加、移除和排空，支持 accept 过滤器和运行时修改的写超时（akio、akio-epoll）

ADR-104 第三次修订，API 不变：

- `Engine::remove_listener` 和 `shutdown_listener` 对工作窃取模式的 listener 与对事件循环的一样工作（ADR-099）：
  调用返回之前关闭每个 worker 的全部 `SO_REUSEPORT` socket（之后执行的 accept 任务找不到 socket），所以端口
  可以重新绑定，同地址替换之后紧接着的连接会被服务；已打开的连接继续运行，排空时发送 `on_shutdown` 并在截止
  时间关闭剩下的连接，最后一个连接关闭后 worker 和 driver 结束（线程还服务 `dial` 的 builder listener 除外），
  由 engine 回收；仍在服务的已移除 listener 计入 `max_listeners`。
- accept 过滤器（`Listener::filter`、`set_listener_filter`）在工作窃取模式的 listener 上执行，所以
  `AKIO_DEFAULT_SCHEDULING=work-stealing` 不再让带过滤器的 listener 留在事件循环上。
- 用 `Engine::reload` / `Live::set_write_timeout` 设置或清除的写超时对已打开的工作窃取模式连接生效（ADR-108）；
  之前只读取构建时的 `Config`。
- 工作窃取模式的 listener 仍然拒绝 `set_listener_threads`。在 gpu51 上没有测到吞吐变化（工作窃取的类 echo、skew
  和 churn 场景，事件循环的 echo）。

### 新增：HTTP/2 和 HTTP/3 流上的 CONNECT，以及关闭连接的发送方向（akio-http、akio-h3、akio-socks、akio-core）

ADR-122，由 akit 提出（A134）：

- akio-http：HTTP/2 流上只带 `:method` 和 `:authority` 的 `CONNECT`（RFC 9113 §8.5）立即分派，
  目标是 authority，DATA 是流式请求体；流式的 `2xx` 使该流成为两半各自关闭的隧道。带 `:scheme`
  或 `:path`、或缺少 `:authority` 的被重置（`PROTOCOL_ERROR`）；此前所有普通 CONNECT 都会被重置。
  `H2Client` 也按这种形式发送 `CONNECT` 请求，其 `:authority` 取请求的 `Host` 字段。
- akio-h3：`CONNECT`（RFC 9114 §4.4）在收到头部时分派，而不是等流结束。
- akio-socks：`connect_proxy` 为 HTTP/2 或 HTTP/3 流上的 `CONNECT` 做中继（此前它不应答就返回），
  检查、超时、失败状态码与 HTTP/1.1 隧道相同，双向背压；客户端的 END_STREAM 关闭上游的发送方向。
- `Conn::shutdown_write_after_send` 与 `ConnInner::shutdown_write_after_send`：队列写完后发送 FIN，
  继续读取（epoll、kqueue、io_uring）。

### 新增：Unix 域流监听器，以及限定 TLS 1.2 的 TLS 服务端（akio、akio-epoll、akio-uring、akio-sys、akio-tls）

ADR-121，由 akit 提出（A23、A9）：

- `Listener::unix(path)`、`Listener::unix_from_std(UnixListener)` 与 `Listener::unix_mode(mode)`：
  套接字文件上的流监听器，像 TCP 监听器一样提供服务，支持 epoll、kqueue 和 io_uring，可在构建时
  加入或通过 `Engine::add_listener` 加入；权限在监听前设置，残留的套接字文件被替换，正在使用的
  （或不是套接字的文件）返回 `AddrInUse`。其连接的地址为 `UNIX_ADDR`。
- `EpollGroup::bind_unix_listener`、`UringGroup::bind_unix_listener`。
- `akio_sys::listen_unix` 与 `akio_sys::accept_stream`。
- `ServerConfigBuilder::tls12_only` 与 `ClientConfigBuilder::tls12_only`（公开；隐藏的
  `__tls12_only` 调用它们）。与 `tls13_only` 同时设置时 `build` 失败。

### 新增：`Files` 作为网关的静态文件处理器、内存有界；文件消息体编码（akio-http）

ADR-124，由 akit 提出（A14、A15、A92）：

- `Files::index_files`、`redirect_directories`、`mime_types`（`MimeTypes::builtin` 即 Go 的表，
  `MimeTypes::system` 再按 Go 的方式读入系统的 `mime.types`）、`default_type`、`sniff`
  （`files::sniff`，即 Go 的 `http.DetectContentType`）、`error_response` 与
  `serve_prefixed`（目录列表与重定向写出完整路径）。
- `Files::max_cache_bytes`（默认 64 MiB）：内存中保留的字节，包括孪生文件与压缩副本，按最近
  最少使用淘汰；`Files::disk_timeout`：磁盘池未能及时回答的请求回 `503` 并带
  `Retry-After: 1`。
- 消息体为文件、且响应过滤器设置了流编码（`Response::set_stream_coding`）的响应以流式发送：
  在磁盘池上以 64 KiB 分片读取、编码并写出，受连接的背压控制。

### 变更：`Files`（akio-http）

- 不可读的文件回 `403`；既不是普通文件也不是目录的（不再打开：FIFO 曾占住磁盘池线程）以及
  带尾斜杠请求的文件回 `404`；带 `:` 的名字可以访问。
- 默认最多在内存中保留 64 MiB 的文件（`max_cache_bytes`）。
- 挂在路由下时，请求的尾斜杠有效（目录被列出而不是重定向），尽管路由的通配符会去掉它。

### 新增：握手之外使用的根证书；仅用于握手的 ALPN 协议（akio-tls）

ADR-123，由 akit 提出（A57、A58）：

- `RootCerts::store()` 与 `From<RootCerts> for akio_x509::RootStore`：把根证书（包括系统的）
  交给调用者自己的 `Verifier`。
- `ServerConfigBuilder::handshake_only_alpn(protocols)`：协商到其中之一（`acme-tls/1`，
  RFC 8737）的连接在握手完成后关闭，它发送的任何内容都不会到达应用。

### 新增：拨号 Unix 域套接字，以及在其上的 HTTP 客户端（akio、akio-http、akio-sys）

ADR-120，由 akit 提出（A135）：

- `Engine::dial_unix(path, acceptor, on_error)`：像拨出的 TCP 连接一样服务的 Unix 域流连接，
  支持 epoll 和 io_uring，事件循环和工作窃取调度（ADR-104）都支持；它的 `peer_addr` 和 `local_addr` 是新常量 `UNIX_ADDR`（`0.0.0.0:0`）。
  `Group::dial_unix`（默认不支持）。
- `Client::with_unix_socket(Option<PathBuf>)`：该客户端的每个请求都发往这个套接字，URL 的主机
  仍是 `Host` 字段，也仍是空闲连接的键。
- `akio_sys::connect_unix_nonblocking`、`ffi::AF_UNIX` 和 `ffi::sockaddr_un`。

### 新增：代理隧道在连接建立后检查，以及它的连接超时（akio-socks）

ADR-119，应 akit 的请求（A132、A133）：

- `ProxyConfig::connected`（`Connected`）：在每条 `CONNECT` 隧道（SOCKS 与 HTTP）的上游连接打开后、使用
  之前做出判定，参数是所请求的目的地（名字或地址）、所连接的地址和本地地址；拒绝时应答 SOCKS5 2、SOCKS4
  `0x5b` 或 HTTP `502`，且不再尝试其他地址。
- `ProxyConfig::connect_timeout`：从 `CONNECT` 请求到上游连接建立的最长时间；超过后应答 SOCKS5 4、SOCKS4
  `0x5b` 或 HTTP `504 Gateway Timeout`。
- 访问钩子的 `Request::client` 是受信任 PROXY 头所指的客户端（前面有 akio-mux 的 `ProxyProtocol` 层），
  与 ADR-118 以来 akio-http 的请求一致。
- 名字解析被逻辑线程池拒绝（已满）的 SOCKS 请求，在关闭前会收到应答 1。

### 新增：正则表达式的匹配位置、分组与 Go 的模板（akio-regex）

ADR-115，应 akit 的请求（A32）：

- `Regex::find`、`find_at`、`find_iter`、`captures`、`captures_at`（`Captures`：`get`、`name`、`range`、
  `len`）、`captures_len` 与 `group_names`：按 Go `regexp` 与 `regex` crate 的方式求最左优先匹配，由带捕获的
  Pike VM 以线性时间完成。
- `Regex::expand` 与 `replace_all`，规则同 Go 的 `Regexp.Expand` 与 `ReplaceAllString`。
- 惰性重复与 `(?U)` 现在会改变匹配的结束位置（它们从不改变文本是否匹配）。分组超过 1000 个、或分组重复到超过
  20 000 条指令的模式，在编译时被拒绝。

### 新增：消息体旁路、外层响应过滤器与 `parse_http_date`（akio-http）

ADR-116，akit 的需求（A111、A112、A113）：

- `Response::tap_body(impl BodyTap)`、`BodyTap`（`data`、`end`）与 `TapEnd`（`Finished`、`Trailers`、
  `Cut`）：响应过滤器能看到流式消息体在经过流编码后发出的字节，以及它如何结束。
- `Context::add_outer_response_filter`：在所有普通过滤器之后运行的过滤器，后添加的先运行，外层中间件因此
  看到内层中间件处理后的响应。
- `akio_http::parse_http_date`：解析 RFC 9110 三种格式中任意一种的 HTTP 日期。

### 新增：HTTP/1 客户端的 TLS 服务器名；检查客户端证书的私钥（akio-http、akio-tls）

ADR-117，应 akit 请求（A108、A109）：

- `Client::with_tls_server_name(name)`：每个 `https://` 连接都在 SNI 中发送 `name` 并以它校验
  服务器证书，代替 URL 的主机名；连接仍按主机和端口入池，空名字恢复 URL 的主机名。
- `ClientConfigBuilder::build` 像服务端构建器一样，检查客户端证书的叶证书可解析且带有私钥的公钥；
  不匹配时报 `client certificate: private key does not match the certificate`（以前是每次索要证书的
  握手失败）。

### 变更：请求的对端是受信任 PROXY 头所指的客户端（akio-http）

ADR-118，akit 提出（A105）：

- 在 HTTP/1.1 与 HTTP/2 上，akio-mux 的 `ProxyProtocol` 层若给连接挂上了给出地址的 PROXY 头，
  `Request::peer` 与 `Context::peer` 就是该头的源地址；否则与以前一样是套接字的对端。
  `Conn::peer_addr` 不变。akio-http 现在依赖 akio-mux。

### 新增：HTTP/2 客户端遵循响应头超时、空闲超时与 `CancelToken`（akio-http）

ADR-111，akit 的需求（A66）：

- `H2Client::request` 与 `open` 遵循 `ClientRequest::response_header_timeout`（从请求的 END_STREAM 到最终
  响应的 HEADERS）、`response_idle_timeout`（从响应头起 DATA 帧之间的最长间隔，暂停读取的时间不计）和
  `cancel`（`CancelToken`，现在也覆盖 HTTP/2 请求）：流被重置（`CANCEL`），或仍在等待流的请求不发送即丢弃，
  请求以 `ClientError::HeaderTimeout`、`IdleTimeout` 或 `Cancelled` 失败一次，连接留给其他流。

### 新增：任何响应过滤器都能设置的流编码，以及缓存文件的压缩副本（akio-http）

ADR-112，akit 的需求（A90、A91）：

- `akio_http::Coding`（`gzip`、`deflate`、`br`、`zstd`、`name`）、`Response::set_stream_coding` /
  `stream_coding` 与 `Response::is_streaming`：调用方自己的响应过滤器像 `compress` 中间件一样选择流式消息体的编码。
- `Response::keep_until_sent(value)`：把一个值保留到响应发出为止（流式响应：到它的 `BodyStream`
  结束或被丢弃），供限制同时进行的响应数的过滤器使用。
- `Files::compress(&[...])`：内存中缓存的文件也按每种编码各保存一份压缩副本，在磁盘线程池上做一次，
  提供给首选它的客户端。
- `middleware::compressible` 公开；现在也包括字体、图标、BMP 和 `application/ecmascript`，
  `compress` 中间件也会压缩它们。

### 新增：HTTP/1 客户端在 `101 Switching Protocols` 时交出连接；对 HTTP/2 扩展 CONNECT 的流式 `2xx` 应答即隧道（akio-http）

ADR-113，akit 的需求（A93、A94）：

- `ClientRequest::upgrade(protocol)`（`Connection: Upgrade`、`Upgrade: <protocol>`）与
  `ResponseHandler::on_upgrade(&ResponseHead, &RawConn) -> Option<Box<dyn RawHandler>>`：对请求升级的请求返回的
  `101` 结束该请求（其超时与令牌不再生效），把连接连同头部之后的字节作为字节流交给返回的 `RawHandler`；默认
  （`None`）把 `101` 作为无响应体的响应交付并关闭连接。
- 变更：`101` 的连接不再回到 keep-alive 池；对未请求升级的请求返回的 `101` 以 `ClientError::Protocol` 失败。
- HTTP/2：对扩展 CONNECT 的流式 `2xx` 应答（`Context::stream_response`、`Detached::stream_response`）使该流成为
  隧道，与 `upgrade_websocket` 相同：两半各自关闭（我方 END_STREAM 不再重置仍在发送的对端），对端一直不结束其一半
  时在我方结束 5 秒后以 `CANCEL` 重置。HTTP/3 本就如此（已补测试）。

### 新增：HTTP/2 客户端流式请求的重置、超时与请求尾部字段；按流的背压；服务端的流上限、`GOAWAY`、连接超时与 ALPN（akio-http）

ADR-110，akit 的需求（A51、A52、A53）：

- `H2Upload::stream()` 返回 `H2Stream`（`Clone`）：`cancel()` 重置流（`CANCEL`），`on_event` 以
  `ClientError::Cancelled` 失败一次（另有 `H2Upload::cancel`）；`hold_reads(bool)` 暂停期间不归还流的接收窗口，恢复时
  归还欠账；`id()`。
- `H2Client::open` 启用 `ClientRequest::timeout`：超时后重置流，`on_event` 收到 `ClientError::Timeout`。
- `H2Upload::finish_with_trailers(Headers)`；`H2Upload::try_write`（`Err(Closed)` / `Err(Overloaded)`）、
  `queued_bytes` 和 `on_drain`；写入受新的 `H2Options::max_queued_bytes`（64 MiB）限制，并成批投递到 I/O 线程。
- `H2Client::max_concurrent_streams`、`open_streams` 和 `waiting_streams`：客户端遵守服务端的
  `SETTINGS_MAX_CONCURRENT_STREAMS`；超过上限的请求在新的 `H2Options::max_pending_streams`（1024）以内等待，否则以新
  的 `ClientError::Busy` 失败。
- 新的 `ClientError::Refused`：高于 `GOAWAY` 最后流 id 的流（流式请求的 `on_event` 现在会得到通知）、`GOAWAY` 之后发起
  或当时仍在等待的请求、被 `REFUSED_STREAM` 重置的流（原为 `Protocol("stream refused")` 和 `Closed`）。收到或发出
  `GOAWAY` 后 `H2Client::is_open` 为 `false`。
- `H2Options::happy_eyeballs`：`H2Client::connect` 的竞速与连接超时。
- TLS 上 `dial` 和 `connect` 在服务端第一帧到达后才调用 `ready`；ALPN 未选择 `h2` 时以携带新的 `NotH2 { alpn }`
  （`NotH2::of`）的 `io::Error` 失败。
- 变更：响应先于请求体结束的流被重置（`CANCEL`），不再半开；流结束后 `H2Upload::write` 和 `finish` 返回 `false`。

### 新增：HTTP/1 客户端的响应头超时、空闲超时与取消，服务端请求得知客户端离开，运行时修改写超时（akio-http、akio-h3、akio-core、akio-epoll、akio-uring）

ADR-108，纯新增，应 akit 的需求（A36、A37、A38）：

- `ClientRequest::response_header_timeout` 与 `response_idle_timeout`（默认值在 `ClientOptions` 中）：请求完整写出后
  （流式请求体：从 `RequestBody::finish` 起）等待响应头的时长，以及两次读取消息体之间的最长间隔，在
  `ResponseBody::hold_reads` 暂停读取期间停表。超时后请求以新的 `ClientError::HeaderTimeout` / `IdleTimeout` 失败并
  关闭连接；`ClientError::is_timeout`。
- `CancelToken` 与 `ClientRequest::cancel_with`：在任意时刻取消请求（发送前直接丢弃，发送后关闭其连接），请求以新的
  `ClientError::Cancelled` 失败一次；一个令牌可覆盖多个请求。
- `Context::on_gone` 与 `Detached::on_gone`：客户端在响应完成前离开时运行一次：HTTP/1 上连接关闭或客户端 EOF 到来
  （akio-core 新增的 `ConnInner::on_peer_gone`），HTTP/2 上流被重置或连接关闭，HTTP/3 上通过新的
  `ConnSink::on_gone`（默认从不调用），akio-h3 实现了它。
- 修复：流式接收请求体的 HTTP/1 请求在客户端离开后不再保留其 context 和消息体 sink：会话在连接关闭时丢弃它们，并在
  客户端的 EOF 于消息体中途到来时关闭连接。
- `Live::set_write_timeout` / `write_timeout`：`Config::write_timeout` 可热加载（`Engine::reload` 把它列在
  `applied` 中），支持 epoll 与 io_uring。
- 修复：更短的超时在扫描线程休眠期间调低其 tick 时，HTTP 截止时间的粗粒度时钟会滞后最多一秒（此时设置的客户端 300 ms
  响应头超时约 40 ms 后就触发）。调短 tick 的注册现在会更新时钟并唤醒扫描线程。测试：`akio-http/tests/deadline_clock.rs`。

### 新增：bcrypt、每个请求上的客户端证书，以及请求的挂起与恢复（akio-crypto、akio-tls、akio-quic、akio-http、akio-h3）

ADR-109，新增 API，应 akit 的请求（A63、A64、A65）：

- `akio_crypto::bcrypt`：`Hash::parse` / `verify` / `Display`、`hash` 与 `hash_with_salt`，支持 Go
  与 `htpasswd -B` 生成的 `$2a$`、`$2b$`、`$2y$` 哈希。
- `Request::peer_certificates`：客户端发送并经 TLS 握手验证的证书链，出现在每个 HTTP/1.1、HTTP/2 和
  HTTP/3 请求上，按连接共享；另有 `TlsInfo::peer_certificates`、`akio_tls::peer_chain`（`PeerChain`）
  和 `akio_quic::Connection::peer_certificates`。
- `Context::suspend` 与 `Suspended::resume`：暂停请求，之后可在任意线程从暂停处继续（下一个中间件、
  处理器）；`Context::suspend_to_pool` 用它在逻辑线程池上运行工作（线程池满时回 `503`）。不适用于
  消息体流式传递的请求。

### 修复：监听器移除后立即发起的连接不再落到其旧 socket 上（akio、akio-uring、akio-epoll）

`Engine::remove_listener` 与 `shutdown_listener`（ADR-099）原先在变更投递给 I/O 线程后即返回，并且在 io_uring 上，被移除
监听器的 `SO_REUSEPORT` socket 在其 multishot accept 的取消完成前一直处于监听。于是在同一地址上替换监听器（先加入新的，再
移除旧的，akit 的 reload 就是这样做的）时，移除后立即发起的部分连接会排队到旧 socket 上，并在其关闭时被重置：在 io_uring
上约四次 akit reload 测试运行中有一次，epoll 上较少。现在 io_uring 线程在处理移除时立即让 socket 停止监听
（`shutdown(SHUT_RD)`），并且两个调用都在该监听器的每个 I/O 线程处理完移除后才返回（对忙碌的线程最多等一秒；在 I/O 线程上
调用时不等待）。回归测试：`tests/runtime_listeners.rs`，在同一地址上替换监听器 50 次。

### 新增：证书签名请求（akio-x509）

ADR-107，纯新增：`CsrParams` 为密钥生成 PKCS#10 请求（RFC 2986），subjectAltName、extKeyUsage 和其他扩展放在
`extensionRequest` 中，即 ACME 客户端完成订单时发送的请求（RFC 8555）；`CertificateRequest` 从 DER 或 PEM 严格
解析请求并检查签名（`verify_signature`），受 `MAX_REQUEST_LEN` 和 `MAX_ATTRIBUTES` 限制。模糊测试目标
`x509_csr`；与 rcgen 和 OpenSSL 互通。

### 新增：带联动背压的流式消息体（akio-http、akio-h3）

ADR-101，均为新增，应 akit 的需求（A19、A20、A21）：

- `ClientRequest::streamed(len)` 与 `Client::request_streamed(req, on_ready, done)`：通过 `RequestBody`
  （`write`、`queued_bytes`、`on_drain`、`finish`、`finish_with_trailers`）边产生边写出的 HTTP/1 请求体，按
  `Content-Length` 或分块编码。这样的请求从不重试也不跟随重定向；消息体写完前到来的响应照常交付，连接随后关闭。
- `Client::request_with(req, handler)`：响应边到达边交付给 `ResponseHandler`（`on_request_body`、`on_head`、
  `on_data`、`on_end`、`on_error`），用 `ResponseBody::hold_reads` 暂停和恢复读取，用 `cancel` 放弃。
  `max_body_bytes` 不适用；不跟随重定向。
- `Context::body_reads()` 与 `BodyReads::hold`：暂停和恢复流式请求体的读取（HTTP/1.1 上是连接的读取，HTTP/2 与
  HTTP/3 上是流的流控窗口）。暂停期间消息体超时不触发。
- `BodyStream::on_drain(f)`：流式响应排队的字节让开路后运行 `f`。
- 带默认实现的 `transport::ConnSink::hold_reads` 与 `transport::BodySink::on_drain`，由 akio-h3 实现。

### 新增：面向网关的静态文件：调用者给出的路径、按 q 值选择副本、候选路径、目录列表（akio-http）

ADR-100，均为新增：

- `Files::serve(ctx, path)` 提供调用者给出的路径（百分号编码，像路由参数一样检查），供按自己的路径路由的调用者
  使用。
- `Files::twins(&[&str])`：提供的压缩副本（`br`、`zstd`、`gzip`），按 q 值相同时的偏好排列；`&[]` 不查找副本，
  也不发送 `Vary: Accept-Encoding`。
- `Files::try_paths(&[&str])`：依次尝试的候选路径（nginx 的 `try_files`），`{path}` 代表请求的路径，结尾的 `/`
  表示目录。路径解析的结果保存（最多 4096 个路径）`check_interval` 那么久。
- `Files::hide(f)`：`f` 返回 true 的路径答 404，候选被跳过。
- `Files::list_directories(max_entries)`：为带斜杠请求、没有索引文件的目录生成 HTML 列表（默认关闭）。

### 变更：`Files` 按客户端的 q 值选择压缩副本（akio-http）

ADR-100：提供的副本是 `Accept-Encoding` 按 q 值（RFC 9110 第 12.5.3 节）排得最高的那个，相同时取 `br`、`zstd`、
`gzip` 中靠前的。`br;q=0` 不再得到 `br` 副本；`*` 得到第一个副本；编码名不区分大小写。

### 新增：HTTP/1 客户端请求自带的 `Host` 与 `User-Agent`（akio-http）

应 akit 的请求（A11），供反向代理把客户端的字段转发出去。均为新增：

- `ClientRequest::headers` 中的 `Host` 字段代替从 URL 取得的 `Host` 发出；连接的地址与 TLS 请求的
  名称仍由 URL 决定。重定向到同源时保留，重定向到别的源时与凭据一样被去掉。此前该字段会被丢弃。
- 值为空的 `User-Agent` 字段表示不发送 `User-Agent`，也不再补上 `User-Agent: akio-http`，与 Go 的
  客户端一致。此前空字段会原样发出。

### 新增：不做 I/O 地读取 MP4 文件并切成 HLS 分段（akio-media）

ADR-097，均为新增（akit 的请求 A7）：

- `akio_media::mp4`：非分片 MP4 文件的读取器，本身不做 I/O。`Locator` 指出为找到 `moov`（在开头或末尾，支持
  64 位大小）所需的头读取，`Movie::parse` 解析 `moov`。轨道包含 handler、语言、名字、时间刻度、编辑列表、格式码
  与编解码器（`avc1` / `avc3`、`hvc1` / `hev1`、`av01`、`vp08` / `vp09`、`mp4a`、`Opus`；`ac-3` 等其他格式保留
  为 `Codec::Unknown`）。
- `SampleIndex`：`stts`、`ctts`、`stss`、`stsc`、`stsz` / `stz2` 与 `stco` / `co64` 的紧凑索引（一小时 60 fps
  含 B 帧加 AAC 为 1.6 MB），可按序号、解码时间与关键帧查询，并以每采样常数代价遍历。`Mp4Track::keyframe_at`
  找出某时刻对应的关键帧。
- `Plan` 在视频关键帧处把影片切成分段。`Segment` 给出要读取的字节范围与规范包（`Segment::packets`），并把它们
  复用为 fMP4（`write_fmp4`）或 MPEG-TS（`write_ts`）；`Plan::vod_playlist` 写出点播播放列表。
- `Limits` 限制 `moov` 字节数、box、轨道、每轨采样、编辑与分段的数量；各表与其 box、彼此以及文件大小核对。
  模糊测试目标 `mp4_read`；ffmpeg 互通测试 `tests/mp4_interop.rs`。
- `fmp4::Muxer::set_next_sequence`：下一个分片的 `mfhd` 序号，用于不按顺序生成的分段。

### 新增：TUN 设备（akio-tun、akio、akio-sys）

ADR-096，纯新增；akit 请求 A8（fit 的 VPN 路线）：

- 新 crate `akio-tun`（启用 cargo feature `tun` 后为 `akio::tun`）：`TunDevice::create(&TunConfig)` 打开并配置 TUN 接口
  （Linux 上以 `IFF_TUN | IFF_NO_PI` 打开 `/dev/net/tun`，可选多队列；macOS 上为 `utun`）：名字、MTU、IPv4 / IPv6 地址、
  up / down，之后可经 `TunControl` 修改。`TunServer::start` 或 `Engine::serve_tun` 服务它：每个队列一个 I/O 线程（任何后端上
  都是 epoll / kqueue）和一个连接；handler 在 `on_data` 中以借用的 `&[u8]` 拿到每个包，`Conn::send` 与可克隆的 `TunWriter`
  可从任意线程非阻塞地写包，经由以 `max_queued_bytes` 为上限的队列（`Overloaded`），并有 `on_drain` 与 `hold_reads`。
  设备被删除时以该错误关闭连接。需要 `CAP_NET_ADMIN`（Linux）或 root（macOS）；没有时其测试会跳过，除非设置
  `AKIO_TEST_EXPECT_TUN=1`。
- akio-sys：`tun_open`、`tun_is_multi_queue`、`utun_open`、`utun_name`、`read_packet`、`write_packet`、`tun_gone`，以及
  基于 ioctl 的接口设置：`if_mtu`、`if_set_mtu`、`if_is_up`、`if_set_up`、`if_index`、`if_add_addr`、`if_del_addr`。

### 新增：不终止 TLS 按 SNI 路由，以及 PROXY 协议（akio-mux、akio-core）

ADR-095，用于 akit 的 TLS 透传和负载均衡后的监听器：

- `Rule::TlsSni(SniMatcher)`（精确名和单标签 `*.` 通配，不区分大小写）和
  `Rule::TlsHello(Arc<dyn Fn(&ClientHello) -> bool>)`（服务器名、ALPN）：按 ClientHello 路由连接而
  不终止 TLS，hello 会重放给选中的路由。hello 可以跨多次读取和多个 TLS 记录。带有这类路由的 mux
  默认嗅探到 `TLS_SNIFF_BYTES`（16 KiB + 5），除非设置过 `max_sniff_bytes`。
- `akio_mux::tls`：`parse_client_hello`、`ClientHello`（`server_name`、`alpn`、`offers_alpn`、
  `legacy_version`、`consumed`）、`HelloError`、`SniMatcher`；独立解析器（akio-mux 不依赖 akio-tls）。
- `akio_mux::proxy`：PROXY 协议 v1 和 v2（TLV、校验 CRC32C、LOCAL、IPv4 / IPv6 / Unix）。
  `ProxyProtocol::new(next)` / `new_any(next)` 在 `next` 运行前读取头部（`header_timeout` 5 秒、
  `max_header_bytes` 4096、`versions`、`allow_missing`、`trusted`），并把它附加到连接上：
  `proxy::header(&conn)`、`proxy::client_addr(&conn)`。拨号侧：`ProxyHeader::proxy` / `local` /
  `with_tlv`、`encode_v1` / `encode_v2`、`proxy::send_header`。
- akio-core：`Conn::attachment::<T>()` 和隐藏的 `ConnInner::attach`，每个连接一个只写一次的值，
  由监听侧的层在处理器运行前设置。
- 模糊测试目标 `mux_tls_hello` 和 `proxy_header`。

### 变更：`Mux` 严格按顺序尝试路由（akio-mux）

匹配的路由现在会在更早的路由仍未决定（`NeedMore`）时等待，而不是立即接手连接；到达嗅探上限时仍由
第一个匹配者胜出。这正是"路由按顺序尝试"所承诺的，也是放在 `Rule::Tls` 之前的 SNI 路由所需要的。

### 新增：运行时增加、移除和排空 TCP listener；accept 过滤器（akio、akio-core、akio-epoll、akio-uring）

ADR-099（2026-11-23），增量：

- `Engine::add_listener(Listener) -> io::Result<ListenerId>` 在运行中（或尚未启动）的 engine 上像
  `build` 一样绑定 TCP listener：它的后端（epoll / kqueue / io_uring，含回退与 `strict`）、线程数
  （Linux 上每线程一个 `SO_REUSEPORT`）、`Accel`、继承的 socket、过滤器、engine 的配置与实时设置、
  NUMA 放置。UDP / 数据报 listener 被拒绝（`InvalidInput`），DPDK 返回 `Unsupported`。
- `Engine::remove_listener(id)`：停止接受连接并关闭监听 socket；已打开的连接继续运行，每个线程在
  最后一个连接关闭后退出。`Engine::shutdown_listener(id, drain)`：还会立即对每个打开的连接调用
  `on_shutdown`，并在 `drain` 之后关闭剩余连接。
- `ListenerId`（builder 的 listener 为 `0..n`，之后是加入的）、`Engine::listeners() ->
  Vec<ListenerInfo>`（id、地址、线程数、accel、udp）、`Engine::set_listener_threads(id, n)`。
- `EngineBuilder::max_listeners(n)`（默认 1024）：同时存在的 listener 数，包括已移除但仍在服务的；
  超过时 `add_listener` 以 `QuotaExceeded` 失败。
- `Listener::filter(Fn(&SocketAddr) -> bool)`：在 `accept` 之后立即在 I/O 线程上运行，早于
  `max_connections`、acceptor 与 TLS；被拒绝的连接计入新的 `LoopCounters::filtered`
  （`akio_connections_filtered_total`）。`Engine::set_listener_filter` / `clear_listener_filter`
  在运行时替换它，对调用之后的每次 accept 生效（每次 accept 一次原子读，不加锁）。
- 被移除 listener 已退出线程的每线程计数器离开 `Metrics::loops`；其计数保留在 `Metrics::total` 中。

### 变更：`Engine::wait` 等待 `shutdown`（akio）

`wait`（因此 `run`）现在只在 `shutdown` 被调用且所有 I/O 线程（包括运行时加入的 listener 的线程）
都已退出后才返回。没有 listener 也没有 client 线程的 engine 以前会立即返回。

### 新增：由可稍后应答的解析器按握手选择服务端证书（akio-tls）

ADR-098，均为新增（akit 的 A2：服务期间续期证书，以及按需 TLS）：

- `CertResolver::resolve(&ClientHelloInfo, CertDone)`，用 `ServerConfigBuilder::cert_resolver` 或
  `ServerConfig::builder_with_resolver`（没有默认证书链）设置。`ClientHelloInfo` 给出 SNI 名称、客户端
  提供的 ALPN 协议、签名算法、密码套件、版本以及是否为 QUIC。`CertDone`（`Send`）可在任意线程上应答一次：
  `complete(CertifiedKey)`、`use_default()`（配置自身的证书链）、`fail(CertAlert)`；不应答就丢弃则以
  `internal_error` 失败；`is_abandoned()` 表示已无人等待。
- 在调用内应答，握手在同一次调用中继续（不挂起、不唤醒）。稍后应答只挂起这一个握手，与 ADR-062 的异步
  防重放存储相同：I/O 线程继续服务其他连接，应答后握手在该线程上继续。适用于 TCP（引擎与阻塞式 stream）
  和 QUIC、TLS 1.2 与 1.3；会话恢复的握手不调用解析器，HelloRetryRequest 之后只调用一次。
- `cert_resolver_timeout`（10 s，超时则 `internal_error`）与 `max_pending_cert_resolutions`（每个配置
  1024 个等待中的握手；超过后需要等待的握手失败）。
- `CertifiedKey`（只校验一次的证书链与私钥，`from_pem`、`with_ocsp_response`、`chain_der`）以及
  `CertStore`：在调用内按名称（精确名称或一层子域的 `*.`）应答的解析器，名称随时可用
  `insert` / `remove` / `set_default` 替换。
- 静态证书路径不变（每次完整握手多一次 `Option` 判断）。在安静的 x86_64 主机上同轮 A/B（`tls-bench
  handshakes`，内存中的 TLS 1.3 完整握手，单核，10 轮交替、每轮 2 s，取中位数，main 50a82315 → 本分支）：
  X25519 5526 → 5551/s（+0.5%），secp256r1 5663 → 5655/s（−0.1%），X25519 加 RSA-2048 3280 → 3284/s
  （+0.1%），均在各轮的波动范围内。

### 新增：协议 handler 在逻辑线程池上执行，按协议配置，默认关闭（akio-core、akio-http、akio-h3、akio-grpc、akio-arpc、akio-quic）

ADR-094，均为新增：

- `HttpConfig::handlers_on_logical_pool`（HTTP/1.1）、`H2Config::handlers_on_logical_pool`（HTTP/2）和 `H3Config::handlers_on_logical_pool`
  （HTTP/3）让每个完整请求的中间件和 handler 在 engine 的逻辑线程池上执行。handler 可以阻塞，同一连接上
  的多个请求同时处理。
  - 不论 inline、线程池和 detach 的请求如何交错，HTTP/1.1 的响应仍按请求顺序发出。
  - 可能接管连接的请求和流式请求体仍在 I/O 线程上执行。
- `GrpcServer::handlers_on_logical_pool(bool)`：每个调用的 handler 在线程池上执行，消息逐条、按顺序交付；不同调用
  同时执行。
- `Routes::handlers_on_logical_pool(bool)`（arpc）：请求和通知在线程池上执行；stream 仍 inline。新常量 `SERVER_BUSY`
  是线程池拒绝请求时的错误文本。
- 线程池满时立即答复：HTTP 返回 `503`，gRPC 返回 `RESOURCE_EXHAUSTED`，arpc 返回 `SERVER_BUSY`。
- `Context::detach_to_pool(f)` 和 `Context::executor()`（akio-http，配合新的 `Executor`）把单个请求送到
  线程池。
- 更底层的接口：
  - `Conn::execute`、`ConnInner::execute` 和重新导出的 `Job`（akio-core）。
  - `Connection::execute`（akio-quic）。
  - `ConnSink::execute` 和 `transport::dispatch_conn_on_pool`（akio-http）。

### 新增：UDP 数据报的到达接口；mDNS 据此确定查询所在链路（akio-core、akio-epoll、akio-sys、akio-webrtc）

ADR-093（2026-11-23），均为新增：

- `UdpBinding::set_recv_interface(on)`：请内核报告已绑定套接字收到的每个数据报的到达接口（Linux
  `IP_PKTINFO`、macOS `IP_RECVPKTINFO`，以及 `IPV6_RECVPKTINFO`；其他平台返回 `ErrorKind::Unsupported`）。
  默认关闭。
- `Conn::rx_interface()`：在 `on_data` 中，该数据报到达接口的索引（未请求或平台未报告时为 0）。与流量类别和 TTL
  一样按数据报给出。epoll、io_uring 与 kqueue 上的已绑定套接字由同一个 UDP 循环服务，三者都会报告。
- akio-sys：`enable_recv_interface(fd, on)`、`RecvInfo { tos, ttl, interface }`、`RecvBatch::info` /
  `RecvBatch::interface`（Linux）、`recv_from_info`（macOS）。接收槽的控制消息缓冲增大到 128 字节（Linux 原为
  96，macOS 原为 64），使 GRO、流量类别、TTL 与包信息能同时放下。
- akio-webrtc 的 mDNS 在其套接字上开启它，按查询的到达接口确定其链路，只在平台不提供时才从源地址推断。来自与另
  一接口共享前缀的链路的查询，现在在它自己的链路上得到应答；单播应答（QU、传统单播）从查询进入的接口发出。
- 未开启的套接字接收方式不变（gpu51，同轮 10 轮：为 main 的 0.999；开启后在饱和的接收方上约多花 0.6%）：A/B 见
  [BENCHMARKS](docs/BENCHMARKS.zh-CN.md#已绑定-udp-套接字的接收到达接口adr-093同轮-ab)。

### 新增：放弃接收的视频包时请求关键帧（akio-webrtc）

ADR-092 更新（2026-11-23，"放弃一个包时请求关键帧"），新增：`RtcConfig::set_keyframe_on_loss(bool)`，
默认打开。

akio-webrtc 的行为变化（帧模式）：

- 从帧组装器出来的视频帧，若在被放弃的包之后（`contiguous = false`）或含有只恢复了一部分的包，且
  不是关键帧，就向发送方请求关键帧：在带 `nack pli` 的媒体行上发 PLI，否则在带 `ccm fir` 的行上
  发 FIR。无论是否打开视频播放缓冲，无论包是在播放截止时间还是按包数被放弃。
- 请求在关键帧出来或经过 `max(RTT, 200 ms)` 之前都算未完成；只有之后再出来的无法解码的帧才发下
  一个。应用的请求（`Peer::request_keyframe`、`request_layer_keyframe`）也算作未完成的请求。
- 播放缓冲溢出（没有关键帧可恢复而丢帧）时的请求以同样方式限速，受同一开关控制。
- 周期统计计数这些请求（`keyframes_requested`）。
- `tools/interop/webrtc`：`client-loss`，pion 发送 VP8 并漏掉一个包，检查收到一个 PLI，且在 pion
  发出关键帧之后不再收到。
- 代价：gpu51 上同轮 A/B（`webrtc-bench`，base 为 `main` 的 `50a82315`）：没有可测量的变化；`media` 1.002，`video` / `video-jb` 每秒帧数 1.000，每帧 CPU 0.996 / 1.000（每轮比值中位数，每个范围都跨过 1）。见 BENCHMARKS。

### 新增：host 候选的 ICMP，向 TURN 客户端报告“包过大”与“超时”（akio-webrtc、akio-turn、akio-sys）

ADR-091 的第二次更新（2026-11-23），了结第一次更新留下的各项：

- akio-webrtc：`Endpoint` 自己的 socket（`bind`、`bind_rtcp`、`bind_transport_socket`）能收到其数据报引起的
  ICMP 错误（`Engine::bind_udp_icmp`：Linux `IP_RECVERR`，macOS 用循环的 ICMP socket），硬错误（端口或协议
  不可达）让 host 与服务器反射候选发往该地址、正在进行的检查立即失败（RFC 8445 7.2.5.2.2 节），与中继候选已有的
  处理相同：对关闭端口的检查在几毫秒内失败，而不是在约八秒内发送七次之后。
- akio-turn 服务器：内核以大于路径 MTU 为由拒绝（`EMSGSIZE`）的 `DONT-FRAGMENT` 数据报，以带 `ICMP` 的 Data
  indication 报告给客户端：IPv4 中继上为“需要分片”（3/4），IPv6 中继上为“包过大”（ICMPv6 2/0），带路径 MTU
  （RFC 8656 13.2 与 14 节），每个中继每 100 ms 最多一次；此前被静默丢弃。
- akio-turn 服务器：客户端在 TTL 1 处被丢弃的数据报，针对其对端产生一个带 `ICMP` 超时（11/0，ICMPv6 3/0）的 Data
  indication，每个分配每 100 ms 最多一次（RFC 8656 13.2 节的路由器行为，在带内送达）。两者都由
  `TurnConfig::relay_icmp(false)` 关闭，并计入 `TurnStats::icmp`。对端在 TTL 1 处被丢弃的数据报仍被静默丢弃：
  告知对端需要原始 socket（已拒绝，见 ADR-091）。
- akio-sys：`path_mtu(dest)`，主机所知的到某地址的路径 MTU（Linux `IP_MTU` / `IPV6_MTU`，macOS 为接口的 MTU）。
- `tools/interop/webrtc/turn-ttl-df.sh` 针对 akio-turn 检查这两种报告。

### 新增：借用的 WebSocket 消息；更快的 WebSocket 回显（akio-ws、akio-core）

ADR-114，均为新增：

- `WsHandler::on_message_ref(&WsSender, MessageRef<'_>)` 交出借自连接缓冲区的消息（`MessageRef::Text(&str)` |
  `Binary(&[u8])`），只在本次调用内有效：每条消息没有分配也没有复制。默认实现复制消息后调用 `on_message`，后者
  现在有空的默认实现（实现其一即可）。`MessageRef::to_message`、`as_bytes`。
- `protocol::Decoder::decode_ref` 与 `protocol::EventRef`（及 `EventRef::to_event`）：以借用形式交出解码器的
  事件。`decode` 不变，建立在它之上。
- 解码器在消息之间保留消息缓冲区（至多 64 KiB）；一次读到的完整、未分片、未压缩的帧只做一次 UTF-8 校验，而不是两次。
- 服务端、TCP、未压缩的发送端发送不分片的消息时不再获取互斥锁、不再经过临时缓冲区复制（帧头和载荷直接进连接的
  队列）；它的关闭帧与关闭一起入队，竞争的发送端不能在它之后再发数据帧。
- 这样的会话还把 handler 在一次读期间发送的内容在读结束时整体一次交给连接（每条消息不加锁）；期间其他线程的发送
  排在其后，因 handler 发出的消息而引起的发送不会越过它。
- `ws-echo` 示例（Autobahn 的测试目标）改用 `on_message_ref`。

### 变更：TCP 监听器在 accept 时把连接均衡到各线程（akio、akio-core、akio-epoll、akio-uring）

ADR-105。`SO_REUSEPORT` 的哈希把 1024 个等负载连接分到 8 个线程上时每线程 119..141 个；在固定 100 万请求/秒
（HttpArena `latency-1m`）下，最忙的线程饱和，p99 达到 1.35 s，而其他线程尚有余力。

- `akio::Balance { Kernel, LeastConnections }`（`#[non_exhaustive]`）与 `Listener::balance`。默认是
  `LeastConnections`：线程接受一个连接时，若它持有的连接比本监听器最少的线程多出 `2 + min / 32` 以上，就在读取任何
  数据之前把连接交给那个线程；`on_open` 及所有回调都在那里运行（ADR-001 仍成立）。
- 挂载了 `Accel::Ebpf` 分流程序的监听器、启用 NUMA `incoming_cpu` 的引擎以及 UDP 监听器不启用。`Balance::Kernel`
  恢复之前的行为。
- `LoopStats::load`、`handoff_begin` / `handoff_done` 以及隐藏的 `akio_core::balance` 与 `Group::set_balance`
  把它传给 epoll/kqueue 与 io_uring 后端。

### 新增：I/O 循环上的定时器（akio-core、akio、akio-http、akio-epoll、akio-uring、akio-dpdk）

ADR-103，仅新增：

- `akio::timer`（`akio_core::timer`）：`after(delay, f)` 在 `delay` 之后于调用它的 I/O 线程上执行 `f`，
  用该循环自己的时间轮：不加锁，不经过别的线程，不唤醒；`f` 不需要 `Send`。绝不提前（毫秒时间轮）；
  `Timer::cancel`；`on_loop()`；`MAX_TIMERS_PER_LOOP`（2^20，超过返回 `Error::Overloaded`）、
  `MAX_DELAY`（超过截断）。在非 I/O 线程上 `after` 返回 `Error::Closed`。循环退出时未到期的定时器被
  丢弃；单个定时器 panic 会被捕获并记录。每种循环都有：epoll / kqueue 的 TCP 与 UDP、io_uring、DPDK。
- `akio_http::Context::after(delay, f)`：分离请求，`delay` 之后在连接自己的 I/O 线程上调用
  `f(Detached)`（保持 HTTP/1.1 流水线顺序；HTTP/2、HTTP/3 同样适用）；在非 I/O 线程上退回到 akio-http
  的定时器线程。
- 手册新增“I/O 循环上的定时器”；迁移指南不再建议“自己的定时器线程”。

### 变更：压缩中间件按线程保留 gzip/deflate 压缩器（akio-http）

`compress` 原先为每个响应新建一个 akio-deflate 压缩器，分配并清零约 260 KiB 的窗口和表；现在每个线程为每种在用的
格式和级别各保留一个，`reset()` 只清理上一个请求体用过的哈希槽。输出逐字节相同。在 M 系列核心上，每个 6 KB 的
JSON 请求体节省 2 到 2.4 微秒（gzip 级别 5：22.3 到 19.6 微秒；级别 1：12.0 到 10.1 微秒）。安静基准主机上的数字
待补。

### 变更：HTTP/3 服务端默认使用 QPACK 动态表；按 UDP 对端记住 QUIC 路由（akio-h3、akio-quic）

ADR-102（2026-11-24）：

- akio-h3：`H3Config::qpack_encoder_capacity` 默认改为 4096（原为 0），`H3ClientOptions` 仍为 0。
  对提供动态表的对端（nghttp3：curl 的 libcurl-ngtcp2、h2load），响应的 `date`、`content-type`
  等重复字段在第二次出现后变为一字节引用；不提供动态表的对端不受影响。`date` 现在会被插入
  （每秒一个值）。设为 0 即恢复只用字面值的旧编码。
- 修复（akio-h3）：开启编码器时，编码器流放不下的插入（连接发送缓冲区已满）会被丢弃，引用
  它们的字段段永远无法解码。现在只在编码器流的发送余量之内插入。
- akio-quic：发往 UDP 对端上次所用连接 ID 的短头部数据报直接交给该连接，不经端点与连接表的
  锁；服务端连接经上次所用的 socket 发送，不查共享 socket 表。

### 新增：之后出现的接口上的 mDNS；来自未知子网的查询（akio-core、akio-webrtc）

ADR-078 的第四次更新（2026-11-23），均为新增：

- `UdpBinding::join_multicast(group, interface)` / `leave_multicast(group, interface)`：在已绑定的套接字上加
  入或离开组播组（接口按索引指定，与 `Engine::bind_udp_multicast_on` 一致；重复加入不算错误）。
- akio-webrtc 的 mDNS 会重新读取接口列表（至多每 5 秒一次，在解析名字或收到来自未知子网源地址的查询时），在
  `resolve_mdns` 之后出现的接口上加入 `224.0.0.251` / `ff02::fb`，并离开已消失的接口：查询会从这些接口发出，
  其上的应答也能收到。
- 来自未知子网源地址的查询（只有 169.254 地址的查询方）现在以组播应答，每条记录只在它自己的链路上发出，而不再
  以全部记录从默认接口发出或以单播发出；传统单播查询方只得到适用于所有链路的记录。

### 新增：经 TURN 中继复制 TTL、按 DONT-FRAGMENT 行事、macOS 上的 ICMP、ICE 处理 ICMP（akio-turn、akio-ice、akio-webrtc、akio、akio-core、akio-epoll、akio-sys）

ADR-091 的更新（2026-11-23），了结它留下的各项：

- akio-turn 服务器：中继的数据报以进入时的 TTL / 跳数限制减 1 发出，双向（RFC 5766 12 节、RFC 8656 13 节）；
  以 1 到达的数据报被丢弃并计数（`TurnStats::ttl_expired`）。`TurnConfig::copy_ttl`（默认 true；false 时用
  socket 的默认值）。macOS 不能按数据报设置 IPv4 TTL：那里的 IPv4 数据报保持默认值。
- akio-turn 服务器：按 `DONT-FRAGMENT` 行事：带该属性的 Send 指示以 DF 置位发给对端（UDP 客户端时为 IPv4 到
  IPv4，流式客户端时任意地址族）；其余一律 DF 清零。不能设置 DF 的环境对带该属性的 Allocate 回 420，并丢弃这样
  的 Send 指示（RFC 8656 7.2 与 11.2 节）。
- 面向嵌入者：`IpFields`、`TurnCore::handle_client_ip` / `handle_peer_ip`、`TurnEnv::send_to_client_ip` /
  `send_to_peer_ip`（默认调用 `_tos` 方法）以及 `TurnEnv::sets_dont_fragment`（默认 false）。
- akio：`Engine::bind_udp_icmp` 在 macOS 上也报告 ICMP 错误，由 I/O 线程的无特权 ICMP socket 读取；akio-turn
  的 ICMP 转告（RFC 8656 11.5 节）因此在那里也可用。
- akio-ice：`IceAgent::handle_icmp_error`：硬 ICMP 错误（端口或协议不可达）让检查尚在进行的候选对失败（RFC 8445
  7.2.5.2.2 节）；已成功的候选对交给同意新鲜度处理。akio-webrtc 把 TURN 服务器为中继候选转告的 ICMP 错误交给它。
- akio：`UdpBinding::set_dont_fragment`。akio-sys：`set_dont_fragment`、`dont_fragment`、`enable_recv_ttl`、
  `send_to_ip`、`RecvBatch::ttl` / `tos_ttl`、`Batch::push_ip`、`recv_from_ip`（macOS）、`parse_icmp_error` /
  `IcmpPacket`、`IcmpListener` / `icmp_source_matches`（macOS）。隐藏：`Conn::rx_ttl`、`Conn::enable_rx_ttl`、
  `Conn::send_segments_ip`、`UdpBinding::send_to_ip`、`UdpBinding::enable_rx_ttl`。
- 行为变化：akio-turn 中继的数据报带递减后的 TTL（原为 socket 的值，通常 64）；中继 socket 发送时 DF 清零
  （Linux 原先对能放进路径 MTU 的数据报置 DF）；没有覆盖 `sets_dont_fragment` 的 `TurnEnv` 现在对带
  `DONT-FRAGMENT` 的 Allocate 回 420，而不是接受。
- `tools/interop/webrtc/turn-ttl-df.sh`（跨 1500 字节链路，与 coturn 对比 TTL 与 DF），`turn-relay-bench` 支持
  `TURN_BENCH_COPY_TTL=0`，新 fuzz 目标 `sys_icmp_error`。与 main 的中继 A/B：没有可测出的变化；
  复制 TTL 比不复制约多 5%，在波动之内（docs/BENCHMARKS.zh-CN.md）。

### 变更：更快的 brotli 压缩，输出不变（akio-brotli）

akio-brotli 编码器在级别 0..=6 上每个被搜索的位置只哈希一次，按桶大小特化的循环配合字节计数维护桶表，
命令编码、位写入与字面量上下文聚类的工作更少。各级别输出逐位相同（一次性、带字典与流式）。gpu51 上
同批 A/B：Silesia 在级别 1、4、5、6 快 1.21–1.29 倍，HTTP 负载快 1.16–1.45 倍；`compress` 中间件的流
（质量 4）写 16 KiB 分块快 1.21 倍，小事件快 5%。API 不变；见 docs/BENCHMARKS.md（“Brotli：编码器写入
开销”）。`tools/codec-bench` 新增 `BENCH_DEC=0` 与 `BENCH_AKIO=0`。

### 修复：端口为 0 的 BitTorrent 客户端与其他套接字争用端口（akio-bittorrent）

`listen` 端口为 0 时，`Client::new` 先探测 TCP 与 UDP 都空闲的端口号，再让引擎绑定；两步之间其他套接字可能占用
该端口，`new` 因而以 `AddrInUse` 失败（并行测试下 `tests/resume.rs` 偶发失败）。现在会重新选择端口并重试绑定，
最多 20 次。显式给定的端口仍然立即失败。

### 新增：接口列表；按接口发送 mDNS 记录与 IPv4 组播（akio-sys、akio-core、akio、akio-webrtc）

ADR-078 的第三次更新（2026-11-23），只有新增：

- `akio_sys::interfaces()`：由 `getifaddrs(3)` 读取的本机网络接口（Linux 与 macOS）：
  `Interface { name, index, flags, addrs }`、`InterfaceFlags`（`is_up`、`is_running`、`is_loopback`、
  `is_point_to_point`、`is_multicast`、`bits`）、带 `contains` 的 `InterfaceAddr { ip, prefix_len }`；
  IPv6 链路本地地址不带 macOS 嵌入的作用域 ID。`akio_sys::send_to_on(&UdpSocket, data, addr, interface)`
  从指定接口发出一个数据报（`IP_PKTINFO` / `IPV6_PKTINFO`）。
- `UdpBinding::send_to_on(data, addr, interface)`：引擎绑定上的同一功能；发往组播组时选定链路，相当于
  `IP_MULTICAST_IF` 对整个套接字的作用。
- `Engine::bind_udp_multicast_on` 对 IPv4 组也接受接口索引（各自在接口的第一个 IPv4 地址上加入；此前除
  `&[0]` 外一律以 `InvalidInput` 拒绝）。未知接口或没有 IPv4 的接口被跳过（全部跳过时返回
  `AddrNotAvailable`）。
- akio-webrtc mDNS：IPv4 在每个支持组播且有 IPv4 地址的接口（回环除外）上加入 `224.0.0.251` 并从每个接口
  发出，与 IPv6 在 `ff02::fb` 上一样；每个被隐藏的地址（现在 IPv4、全局与 ULA IPv6 也是）只在持有它的接口上
  探测、宣告、撤回与应答（RFC 6762 §6.2），应答从查询所来的接口发出（带该接口的记录，以及地址落在其子网内的
  记录）。回环地址，以及来自不在任何已知子网的
  源的查询，仍发往所有链路、在所有链路上得到应答。
- `tools/interop/webrtc/mdns4.sh`：容器中的两条 IPv4 链路，avahi 位于非默认的那条。

### 新增：在播放截止时间放弃缺失的视频包，考虑帧大小的时延，从 SDP 取 Opus 频带，晚到并被播放的包（akio-rtp、akio-webrtc）

ADR-092 更新（2026-11-23），API 仅新增：

- `FrameAssembler::blocked()`（在缺失包之后等待的帧）、`give_up_hole()` 与 `accepts(seq)`。
- `VideoPlayout::hole_deadline(ts, now)`：何时放弃该包。取等待帧的播放时刻，但不早于开始等待后
  一个往返、目标时延或 10 ms。`VideoPlayout::hole_given_up()` 为其计数。
- `VideoPlayout` 的目标加上帧大小一项：对每帧的时延变化与大小变化做卡尔曼滤波（libwebrtc 的
  抖动估计器），得到每字节时延，乘以近期最大帧与平均帧之差。无论上一个关键帧隔了多久，关键帧
  都有余地。
- `VideoPlayoutStats::{size_delay, holes_given_up}`。
- `BurstLossModel::on_late_arrival()`：记为丢失、之后到达并被播放的包。

akio-webrtc 中的行为变化：

- 打开 `set_video_playout_buffer` 时，缺失的视频包由 peer 的定时器在该截止时间放弃。此时视频
  重排包数至少为 1024 个包（只作上限）。在丢包又无修复的线路上，画面不再在每次丢包时停住约
  400 ms。
- 接收的 Opus 在 VoIP 指标中按远端 `sprop-maxcapturerate` 的频带评分（≤ 12000 为窄带，
  ≤ 24000 为宽带，否则全带）。
- 应答不再回显提议中 Opus 的 `sprop-maxcapturerate` / `maxplaybackrate`。
- VoIP 指标报为丢失、之后到达并被播放的包从丢失计数中收回。不被播放的变为丢弃，现在也包括
  帧组装器（无抖动缓冲时）已经越过的包。
- `webrtc-interop`：`AKIO_INTEROP_PLAYOUT=1` 经两个播放缓冲接收。
- gpu51 上同轮 A/B（BENCHMARKS，"视频播放缓冲第二轮"）：端到端没有可测出的变化（VP8 `media` 0.999；`video-jb` 每帧 CPU 10.01 对 10.03 µs）。缓冲本身每帧多 16 ns（60.3 对 43.9 ns），即卡尔曼更新。

### 新增：视频播放缓冲，E-model 时延等级与房间噪声，VoIP 包长与迟到丢弃（akio-rtp、akio-webrtc）

ADR-092（docs/adr/092-video-playout-emodel-classes.zh-CN.md）完成 ADR-087 的遗留项，仅新增：

- `VideoPlayout<T>`（及 `VideoFrameFlags`、`VideoPlayoutFrame`、`VideoPlayoutStats`、
  `VIDEO_PLAYOUT_MAX_FRAMES`、`VIDEO_PLAYOUT_MAX_BYTES`）：不做 I/O 的完整视频帧播放缓冲。
  - 帧在 RTP 时间戳加偏移处播放：偏移是最快传输时间加目标时延。
  - 目标覆盖各帧时延的第 95 百分位和最近关键帧的时延；有帧需要修复时再加一个往返（NACK）。
  - 修复过的帧不进统计。
  - 迟到帧立即交出。
  - 时延在关键帧处立即缩短，否则每秒一帧。
  - 上界 256 帧、16 MiB：丢到某个关键帧为止，或请求关键帧。
  - 时钟跳变时重新同步。
- E-model：
  - `DelaySensitivity`（G.107 / G.107.2 表 1），配 `EModel::with_delay_sensitivity` 与
    `delay_sensitivity`。
  - `EModel::with_room_noise(send, receive)`：G.107 的 `Ps` / `Pr`；G.107.2（03/2023）由噪声算出
    `Ro,FB`。不给时 `Ro,FB` 仍为 148。
  - `EModel::max_rating`。
  - `EModel::for_codec_monotic`：G.113 表 IV.1。
  - `EModel::opus(OpusBand, bitrate)`：窄带 / 宽带 Opus 用 Alahmadi、Pocta、Melvin 发表的仪器法
    取值；全频带同前。
- `BurstLossModel::on_late_discard`。
- akio-webrtc：
  - `RtcConfig::set_video_playout_buffer(Option<PlayoutDelay>)`（默认关闭）：收到的视频帧在播放
    时刻交出（`MediaData::playout_time`）。经 RTX 补齐的标为已修复，NACK 线路使用往返时间，没有
    关键帧可恢复而丢帧时发送 PLI。
  - `RtcConfig::set_voip_delay_sensitivity`。
  - `Peer::video_playout_stats(mid)`。
- API 未变但取值变化：
  - XR VoIP 块的突发与间隙时长、E-model 评分所用的码率，按测得的包长计算，不再总是 20 ms。
  - 被报为丢失、在后续区间迟到丢弃的包计为丢弃。
- 音频 `JitterBuffer` 与 `VideoPlayout` 共用时延估计器（行为不变）。
- `webrtc-bench video` / `video-jb` 与 `jitter-bench video`。
- gpu51 上同轮 A/B（BENCHMARKS，"视频播放缓冲"）：缓冲关闭时没有可测出的变化（视频每帧 CPU
  8.94 对 8.92 µs，VP8 `media` 1.000）；打开时每帧多 1.14 µs CPU，主要是定时器唤醒；缓冲本身每帧
  44 ns。

### 新增：brotli 容器写入器的其余块，校验重复元数据（akio-brotli）

ADR-079 更新（2026-11-23），只有新增 API：

- `ContainerWriter::add_resource(&Resource, Option<DictionaryRef>)` 写出带全部元数据的资源：名称、修改
  时间（`mt`）、自定义字段、尾部元数据、隐藏标志和哈希码；`DictionaryRef::{Resource, Shared}` 选择字典。
  `add_global_metadata(fields)` 写出全局元数据。`part_size(n)` 把长数据写成一串部分数据块（同一个流靠
  “保留解码器”延续；使用序列化字典时每块一个流）。`repeat_metadata(true)` 在中央目录之前把每个元数据块
  和尾部元数据块复制到重复元数据块中，更小时作为一个流压缩。元数据在压缩更小时压缩。
- `Resource::fields`、`Resource::footer` 和 `Container::read`（资源加全局元数据）返回读取器以前跳过的
  元数据；读出的容器能原样写回。
- 读取器对照被重复的块校验重复元数据（RFC 9841 第 8.4.9 节）：每个元数据块和尾部元数据块各一个，顺序
  和类型相同，字段完全复制，某个副本给出的字段在所有原块含有它的副本中都给出，能独立解码；中央目录的
  重复元数据指针必须指向第一个重复块。以前违反这些规则的容器也会被接受。
- 模糊测试：`brotli_container` 覆盖写入器能写出的每种块，并把能读取的容器重新写出。

### 新增：TURN 转告 ICMP、经中继保留 DSCP、交还一个地址族（akio-turn、akio、akio-core、akio-sys）

ADR-091，只有新增：

- akio-turn 服务器：中继给对端的数据报引起的 ICMP 错误，以带 `ICMP` 属性、不带 `DATA` 的 Data 指示转告
  客户端（RFC 8656 11.5 节；Linux 上经 `IP_RECVERR`）：ICMPv4 目的不可达 / 超时，ICMPv6 目的不可达 / 包过大 /
  超时，仅限有许可的对端。`TurnConfig::relay_icmp`（true）、`TurnStats::icmp`、`TurnCore::handle_icmp`。
- akio-turn 服务器：中继的数据报两个方向都保留 DSCP 与 ECN 码点（14 节的首选行为，coturn 也如此）。
  `TurnConfig::copy_dscp`（true；false 时发出 DSCP 0）。嵌入用：`TurnCore::handle_client_tos` /
  `handle_peer_tos`、`TurnEnv::send_to_client_tos` / `send_to_peer_tos`，后两者的默认实现把 ECN 位交给
  `_ecn` 方法。
- akio-turn 客户端：`ClientEvent::Icmp { peer, icmp_type, code, mtu }`；`Client::release_family(now, v6)`
  删除双分配中的一个中继地址（Refresh，lifetime 0，带 `REQUESTED-ADDRESS-FAMILY`）。STUN：`attr::ICMP`、
  `Message::icmp`、`MessageBuilder::icmp`。
- akio：`Engine::bind_udp_icmp(addr, acceptor, on_icmp)` 与 `akio::IcmpError`：绑定的 UDP socket，其 ICMP
  错误（目的地址与端口、类型、代码、MTU、发送者）在其 I/O 线程上交给回调（Linux `IP_RECVERR` /
  `IPV6_RECVERR`，由事件循环读空错误队列；其他平台等同 `bind_udp`）。在这种 socket 上，ICMP 留下的待处理
  错误会让 `UdpBinding::send_to` 重试一次。
- akio / akio-core / akio-sys 的隐藏或底层接口：数据报的整个流量类别字节（`Conn::rx_tos`、
  `Conn::send_segments_tos`、`UdpBinding::send_to_tos`、`RecvBatch::tos`、`SendBatch::push_tos`、
  `send_to_tos`、`recv_from_tos`）；`akio_sys::recv_icmp`、`enable_recverr`、`is_icmp_error`、
  `IcmpReport`（Linux）。
- 行为变化：akio-turn 中继的数据报带发送方的 DSCP（原为 socket 的，通常为 0），其 UDP 中继 socket 在
  Linux 上开启 `IP_RECVERR`。
- 未改变：`Endpoint::gather_relay` 仍只请求一个地址族（原因见 ADR-091）；TTL 不复制（后来已做，见上面 ADR-091
  的更新）。
- `turn-relay-bench` 支持 `TURN_BENCH_TOS`；`tools/interop/webrtc/turn-dual.sh` 检查 DSCP、ICMP 与按地址族
  交还。与 main 的中继 A/B：没有可测出的变化；带 DSCP 的数据报与带 ECN 标记的开销相同
  （docs/BENCHMARKS.zh-CN.md）。

### 变更：服务端每个 HTTP 请求不再分配，HTTP/3 客户端和 QUIC 热路径分配更少（akio-http、akio-h3、akio-quic、akio-core、akio-epoll、akio-buf；ADR-081 更新）

docs/adr/081-per-thread-head-storage.zh-CN.md，2026-11-23 的更新。无公开 API 变化，快照不变。

- **`text` 响应体按线程复用缓冲区。** `Response::text` / `Context::text` 传入 `&str` 时，把它复制进
  本线程的备用响应体缓冲区，而不是生成 `String`（其他类型照旧转换；`String` 被移动）。HTTP/1.1、
  HTTP/2 和 HTTP/3 把响应体复制进输出后交回缓冲区（不超过 4 KiB）。
- **HTTP/3 客户端在复用的存储里构建响应头。** 被丢弃的 `Headers` 存储会填充本线程空着的响应备用，所以
  在客户端回调里读完并丢弃的响应把存储借给下一个响应。响应体仍是调用方的 `Vec<u8>`。
- **QUIC：** 数据报缓冲区取自 akio-buf 的池；ACK 帧原地读取，不用向量；每个连接保留一个确认列表；备用
  帧列表最多保留到在途包数。
- **UDP flush（akio-core、akio-epoll）：** `sendmmsg` 映射和 GSO 分片不用堆向量，单连接 flush 不构建
  列表，epoll 循环保留连接列表。
- 隐藏的新增：`akio_buf::text::as_str`、`akio_http::transport::{response_headers,
  recycle_response_body}`；akio-core 隐藏的 `ConnInner::flush_datagram_peers` 对连接句柄泛型化。
- 分配器调用（bpftrace，gpu51）：HTTP/1.1、pipeline 和 h2c 每请求 1.0 → 0（epoll 和 io_uring）；
  `quic-bench h3` 两端 6.0 → 2.03（客户端的响应体和基准程序的请求回调）；QUIC bulk 每 MB 482 → 21.5。
- gpu51 上 `quiet.sh` 下的同轮 A/B（7 轮，取中位数）：服务端每请求用户态周期 HTTP/1.1 0.975 倍、
  pipeline 1.004 倍（噪声）、h2c 0.989 倍；req/s 1.003 / 1.000 / 1.008 倍；HTTP/3 req/s 1.005 倍
  （指令 0.980 倍）；QUIC bulk 1.025 倍。第一版从 akio-buf 的池取响应体，使 pipeline HTTP/1.1 的周期
  多了 3.3%，已替换。

### 新增：引擎线程的 NUMA 放置，默认关闭（akio、akio-sys、akio-pool）

ADR-088（docs/adr/088-numa-placement.zh-CN.md），只有新增：

- `EngineBuilder::numa(NumaConfig)`：`NumaPlacement::{Off, Spread, Nodes, Interface}` 把每组的 I/O 线程放到 NUMA
  节点上（线程 `i` 放在节点 `i % n`、指定的节点或网卡所在的节点），限制在节点的 CPU 上，或用 `per_cpu` 每线程一个
  CPU；`incoming_cpu` 在每个线程的监听套接字上设置 `SO_INCOMING_CPU`；`pool`（默认）限制逻辑池；`strict` 在无法放置
  时让构建失败。`AKIO_NUMA`（`spread`、`nodes:0,1`、`iface:eth0`、`+cpu`、`+incoming`、`+nopool`、`+strict`）在构建器
  未被告知时提供配置。`Engine::numa_status()` 报告 `Off`、`Placed(NumaReport)` 或 `Degraded(原因)`。仅 Linux；由 eBPF
  CPU 分流绑核的组与 DPDK 组保持不变。
- 放置下的 io_uring（akio-uring）：每个循环的 ring 在一个绑定到该循环 CPU 集合的临时线程上创建，内核因此在该节点上
  分配它（临时线程与 single-issuer / `R_DISABLED` 配置保持不变）；启用 `UringConfig::sqpoll` 时，内核轮询线程用
  `IORING_SETUP_SQ_AFF` 绑定到集合中的一个 CPU（共用同一集合的循环依次取后续 CPU），由
  `ThreadPlacement::sq_thread_cpu` 报告。eBPF 分流的 `pin_threads` 同样适用。放置关闭时没有任何变化。
- `akio_sys::numa`：`nodes`、`interface_node`、`parse_cpulist`、`set_incoming_cpu`、`incoming_cpu`（sysfs、
  `SO_INCOMING_CPU`）。
- `tools/bench/numa.sh`：通过 `AKIO_NUMA` 做放置 A/B。在单节点的 gpu51 上，各模式与关闭放置相比都在噪声范围内
  （HTTP 0.995–1.005x）。

### 更名：项目现在叫 `akio`

crates.io 上的 `ak` 名称已被占用，因此项目从 **only** 更名为 **akio**（在 crates.io 上连同所有子 crate 名称都未被占用）。
所有 crate、路径、标识符和名称随之更改；下面的条目已使用新名称（更下方从 `flash` 到 `only` 的更名条目保留其原有名称）。

| 之前 | 之后 |
|---|---|
| crate `only`（`use only::...`） | `akio`（`use akio::...`） |
| crate `only-*`（代码中为 `only_*`），目录 `crates/only-*` | `akio-*`（`akio_*`）、`crates/akio-*` |
| 环境变量 `ONLY_*`（`ONLY_TEST_BACKEND`、`ONLY_UDP_GSO`、`ONLY_CRYPTO_PORTABLE`、`ONLY_LOG` 等） | `AKIO_*` |
| Prometheus 指标 `only_*`（`only_connections_open`、`only_http_requests_total` 等） | `akio_*` |
| 日志 target `only`、`only_http::access`、`only_webrtc` 等 | `akio`、`akio_http::access`、`akio_webrtc` 等 |
| 线程名 `only-io-*`、`only-pool`、`only-quic-timer` 等 | `akio-io-*`、`akio-pool`、`akio-quic-timer` 等 |
| `only_media::srt` 中的别名 `OnlyConn` | `AkioConn` |
| API 快照 `api/only-*.txt`、工具的 Docker 镜像与卷 `only-*` | `api/akio-*.txt`、`akio-*` |
| 仓库与站点 `github.com/lesismal/only`、`lesismal.github.io/only` | `github.com/lesismal/akio`、`lesismal.github.io/akio` |

生成的测试夹具（`tests/data`、签名的消息与 CRL）保持原有字节，因此 X.509 测试中这些证书携带的 `*.only.test`
主机名保持不变。

### 变更：mDNS 探测前延迟，链路本地名字只在其链路上（akio-webrtc）

ADR-078 的 2026-11-22 第二次更新，API 没有变化：被隐藏名字的第一次探测等待随机 0–250 ms（RFC 6762 §8.1），
链路本地 IPv6 地址只在其链路上探测、宣告、撤回与应答（§6.2）；其他地址照旧在每条链路上发出。

### 新增：TURN 双分配与经中继保留 ECN（akio-turn、akio-webrtc）

ADR-083，只有新增：

- akio-turn 服务器：`TurnConfig::additional_relay_ip` / `additional_public_ip`（另一地址族的中继）。双分配
  遵循 RFC 8656 `ADDITIONAL-ADDRESS-FAMILY`：
  - 成功响应带两个 `XOR-RELAYED-ADDRESS`，IPv4 在前；
  - 每个地址族有自己的生存期，带 `REQUESTED-ADDRESS-FAMILY` 的 Refresh 刷新或删除其中一个（连同它的权限与
    通道）；
  - 权限与通道交给对端所属地址族的中继地址（缺少时回 443）；
  - 部分成功时带 `ADDRESS-ERROR-CODE` 440 或 508；7.2 节中格式不对的组合回 400，不支持的地址族回 440。
  `TurnServer::relays_of` / `TurnCore::relays_of` 列出分配的中继地址。
- akio-turn 服务器：中继的数据经 UDP 与 DTLS 双向保留 ECN 码点（RFC 8656 14 节）：入口为 `Conn::rx_ecn`，
  出口为 `UdpBinding::send_to_ecn` / `Conn::send_segments_ecn`。供嵌入者使用：
  `TurnCore::handle_client_ecn` / `handle_peer_ecn`，以及 `TurnEnv::send_to_peer_ecn` /
  `send_to_client_ecn`（默认实现丢弃码点）。
- akio-turn 客户端：`ClientConfig::dual_allocation`、`Client::relayed_addrs`、`relayed_addr_for`、
  `address_error`。STUN：`attr::ADDRESS_ERROR_CODE`、`Message::address_error_code`、
  `MessageBuilder::address_error`。
- akio-webrtc：`RelayServer::dual_allocation(true)` 让 `Endpoint::gather_relay_via` 为每个地址族加一个中继
  候选。
- 兼容 coturn 4.6：接受 turnbis 草案编号 0x8032 的 `ADDITIONAL-ADDRESS-FAMILY`（应答时也在 0x8033 带
  `ADDRESS-ERROR-CODE`），客户端两个码点都发送。
- 行为变化：设置了 `additional_relay_ip` 时，请求该地址族的 `REQUESTED-ADDRESS-FAMILY` 成功（原为 440）；
  `relay_ip` 为 IPv6、附加地址为 IPv4 时默认分配 IPv4。未设置时，双分配请求以 `ADDRESS-ERROR-CODE` 440
  应答（以前该属性被忽略）。
- `turn-relay-bench` 支持 `TURN_BENCH_ECN`；新增 `tools/interop/webrtc/turn-dual.sh`（coturn、pion/turn）
  与 pion 工具的 `turn-family-raw` 模式。中继与 main 的 A/B：没有可测出的变化（docs/BENCHMARKS.zh-CN.md）。

### 新增：全频带与按码率的 E-model、音频抖动缓冲（akio-rtp、akio-webrtc）

ADR-087（docs/adr/087-fullband-emodel-audio-jitter-buffer.zh-CN.md），仅新增：

- `EModel::fullband(ie_fb, bpl_fb)`（ITU-T G.107.2：`R = 148 - 1.48 Idd - Ie,eff,FB`，
  式 7-10 含突发比与 `with_burst_robustness(brf)`，按 `R / 1.48` 评分）、`EModel::is_fullband`、
  `EModel::scaled_delay_impairment`。
- `EModel::for_codec_rate(name, plc, bitrate)`：按码率取 G.113 的值：
  - 64 / 56 / 48 kbit/s 的 G.722，以及带附录 III / IV 丢包隐藏时的取值（`Bpl,wb` 7.1 / 5.1）；
  - 按模式取 AMR-WB 的值，来自表 IV.3 / IV.4；
  - 按码率取 EVS（SWB 模式）的值，来自表 V.3，13.2 时 `Brf` 为 3.28；
  - 5.3 kbit/s 的 G.723.1；
  - 按码率取全频带的 Opus，`Ie,FB` 由 P.863 推导（非 ITU-T），`Bpl` 取 EVS 的值。

  `Plc::of_codec` 增加了 EVS 与 AMR / AMR-WB。
- `JitterBuffer<T>`（以及 `PlayoutDelay`、`JitterBufferStats`、`JitterFrame`、`JitterPush`），
  一个不做 I/O 的音频抖动缓冲：
  - 自适应播放时延：超出最快传输时间的时延的第 95 百分位；变长立即生效，变短在讲话段开始时
    生效（或每秒一帧）；
  - 处理乱序、重复包、迟到与溢出丢弃，跳过 FEC 序号；
  - 上限为 1024 帧和 256 KiB；
  - 提供它的 RFC 3611 抖动缓冲配置。
- akio-webrtc：
  - `RtcConfig::set_audio_jitter_buffer(Option<PlayoutDelay>)`（默认关闭）：收到的音频帧按顺序、
    在各自的播放时刻交出，带 `MediaData::playout_time`；它的丢弃与时延填入 XR VoIP 指标的丢弃
    字段与抖动缓冲字段。
  - `Peer::jitter_buffer_stats(mid)`。
  - VoIP 指标按测得的码率为 Opus 评分。
- API 不变而数值改变的：
  - 宽带 E-model 现在按 G.107.1（06/2019，勘误 1）计算：`Ie,eff,WB` 中用 95，采用它自己的
    讲话者回声项与 `1.29 Idd`。ADR-085 用的是 129 和窄带的回声项。
  - G.722 取 G.113 的双耳 `Ie,wb` 5（原为 13）。
  - akio-webrtc 中的 Opus 流按测得的码率评为全频带。
- `webrtc-bench audio` / `audio-jb` 与 akio-rtp 的 `jitter-bench` 示例。

### 新增：RFC 6679 的 "ice" / "leap" ECN 启动方式、对端的 `ect=`、ECN 重试、RTCP 与 DTLS 客户端的 DTLS 锁定（akio-webrtc、akio-ice）

ADR-086，只有新增的 API：

- akio-ice：RFC 6679 的 STUN ECN-CHECK 属性。`IceAgent::check_ecn` 在选定的路径对上发送带 ECN
  标记的检查。`handle_receive_ecn` 回显检查到达时的码点。`poll_transmit_ecn` 返回数据报及其码点。
  `IceEvent::EcnChecked` 报告结果。`ECN_CHECK_SENDS` / `ECN_CHECK_INTERVAL` / `ECN_CHECK_GIVE_UP`
  给出时间参数。
- akio-webrtc，开启 ECN 标记时：
  - 使用 ICE 时各节提议 `a=ecn-capable-rtp:ice,rtp ...`（`a=ice-options` 加上 `rtp+ecn`），应答时
    取 offer 列出的我们的第一个方式。
  - "ice" 在标记 RTP 之前用一次带标记的 STUN 检查验证路径。
  - `RtcConfig::set_ecn_initiation(EcnInitiation::LeapOfFaith)` 一开始就标记每个包，并把 `leap`
    放在提议的最前面。
  - 对端的 `ect=` 偏好决定码点和 CE 响应。
  - 失败的路径 10 s 后重试，逐次加倍直到 300 s；从全部标记回退三次后不再重试。
  - 统计项 `ecn_state` 可能为 "verifying"。
- akio-webrtc，无 ICE 的锁定：
  - RTCP 自己的 DTLS 握手（不复用 rtcp-mux 时）与 RTP 的一样锁定。
  - 本端是 DTLS 客户端时，来自未知来源的数据报（保活）让握手暂时转向该来源，并以 SDP 指纹为准。
  - `RtcConfig::set_plain_keepalive(every)` 在每条无 ICE 的路径上发送 RFC 6263 的 STUN Binding
    Indication。
  - endpoint 把未知来源的 STUN 交给正在锁定的 peer。
- 修复：没有 ICE 且没有 BUNDLE 时，DTLS-SRTP 从不读取对端指纹，握手不会开始。
- 修复：`webrtc_sdp` 模糊测试的检查把回显的 `m=` 字段中的 `a=crypto:` 当成了密钥行。
- 未做：DTLS 换钥。没有对端会换钥：Chrome 与 pion 拒绝 DTLS 1.2 重协商，DTLS 1.3 的 KeyUpdate 不改变
  SRTP 密钥（ADR-086 第 6 节）。
- 互通：`latch.sh` 增加 RTCP 自己的握手和网关作为 DTLS 客户端的情形。新的 `ecn6679.sh` 在两个 akio 端之间、
  经 Linux NAT 运行 rtp / leap / ice 以及清除 ECN 的路由器。

### 新增：RTSP 服务器的 REDIRECT 与客户端跟随；RTMP 重连时重新解析（akio-media）

ADR-080（docs/adr/080-rtsp-server-redirect-rtmp-lookups.zh-CN.md），只有新增：

- `RtspServer::sessions()`（`RtspSessionInfo`：id、路径、对端、是否录制、是否已重定向）、
  `RtspServer::redirect_session(id, &Redirect)` 与 `RtspServer::redirect_path(path, &Redirect)` 用
  `REDIRECT` 请求（RFC 2326 10.15）把活动会话迁移到另一个 URL：`Redirect::new(location)`、
  `.at(SystemTime)`（以 `Range: clock=` 发送）、`.grace(Duration)`（10 s）。会话继续运行，直到客户端拆除它
  （服务器随后关闭连接），或直到迁移后的宽限期过去（服务器关闭它），所以忽略请求的客户端也会被干净地结束。
- RTSP 客户端在活动会话中跟随服务器的 `REDIRECT`：回答 `200`，在 `Range` 起点到达时（`clock=` 或 `npt=`；
  没有则立即）拆除会话，并立即用 `reconnect` 的 engine 在新位置建立会话（算一次重连，不经退避）；没有
  `reconnect` 时以新增的 `ClientError::Redirected(location)` 结束。行为变化：以前回答 `501`。
- 两个客户端依次拨主机名的各个地址，直到有一个连上。RTMP 客户端在每次重连尝试时（在一个短命线程上）重新解析
  名字，解析失败会重试；`RtmpClient::addr` 是最近拨号的地址。行为变化：以前每次重连都拨启动时解析的地址。
- 测试：`Range` 时间，状态机的回答，本 crate 的服务器把重连中的拉流与推流（TCP、UDP、带 `Range` 时间）迁移到
  另一台服务器，忽略请求的客户端在宽限后被关闭，地址遍历，RTMP 名字先不能解析再迁移。新增
  `tools/interop/media/rtsp-server-redirect.sh`：ffmpeg 6.1.1（gpu51，经 TCP 与 UDP 播放和录制；macOS 上的 9.0.2 亦然，只是未试经 UDP 录制），对我们服务器的 `REDIRECT` 回答 `501` 并照常继续；GStreamer 1.24.2 的 `rtspsrc` 与 `rtspclientsink`（TCP、UDP）回答 `200` 并照常继续；从我们服务器拉流的 mediamtx 1.15.3（路径的 `source`，TCP 与 UDP）不回答，立即拆除会话并重新拉同一 URL。它们都不迁到新位置；我们的服务器在其 TEARDOWN 时或请求后 4 s（测试的宽限期）结束了每一个这样的会话。我们的客户端被我们的服务器迁到 mediamtx：拉流继续从那里带来媒体（检查中 310 至 335 个包），在 `Range` 时间迁移的推流可从 mediamtx 读回，TCP 与 UDP 均如此。RTMP：在 Docker 网络中名字 `rtmpsrv` 从 mediamtx A（172.31.248.10，已移除）迁到 mediamtx B（.20），在该网络的容器中运行、自动重连的推流与拉流都拨到了 .20（B 的路径等待推流回来期间，拉流重连了 11 次）。未试 live555（openRTSP）：Ubuntu 24.04 与 Debian 12 都不再打包它。
- 与 main 在 gpu51 上同轮 A/B（`quiet.sh`，单个固定核心，9 轮交替，取中位数，head / base）：RTMP 拉流 0.997、RTSP 拉流 1.000、RTSP RECORD 入流 1.002（`tests/client_bench.rs`）；hub 分发 0.987 / 0.994 / 1.000（1 / 16 / 256 个订阅者），FLV 解码 1.010（H.264）与 1.006（H.265）（`tests/media_bench.rs`），都在噪声之内：媒体路径没有改动（会话列表只在 SETUP / ANNOUNCE 与 TEARDOWN 时访问，解析只在连接时进行）。

### 性能：短 ChaCha20-Poly1305 消息的解密；不用 `mulx` 的 P-256 约简（akio-crypto）

无 API 变化。

- **ChaCha20-Poly1305 解密 64 字节为 ring 的 0.84 倍 → 0.98 倍，加密 0.99 倍 → 1.11 倍**（Zen 4，安静主机，同次运行 A/B）。解密慢的原因是 Zen 4 无法转发的存储，而不是必须先校验标签：AVX-512 行内核用 zmm 存储写出密钥流头后立即读回 Poly1305 密钥，AAD 的不完整分组在栈上拼接后跨越较窄的存储读回。现在行内核还在通用寄存器中返回密钥，只存储地把密钥流头写进调用方拥有的未初始化存储（不清零，不拷贝 256 字节），不完整分组在寄存器中拼接。1 KiB 解密 +4%，1 KiB 的 TLS 1.3 ChaCha20 记录相对 rustls + ring 1.16 倍 → 1.21 倍。`tools/ct-dudect` 新增针对短消息路径的目标 `chacha20poly1305-open-tag-64`。
- **x86_64 上的 P-256**：整点运算的 Montgomery 约简用移位计算 `m·p₃`（`p₃ = 2⁶⁴ - 2³² + 1`），不再每步一条 `mulx`，从而腾出唯一的乘法端口：验签 +5.2%（ring 的 1.09 倍 → 1.15 倍），ECDH +1.7%（1.17 倍），生成密钥 +1.2%，secp256r1 TLS 1.3 握手相对 rustls + ring 1.07 倍 → 1.10 倍。在独立的域乘法（受延迟限制的求逆链）中做同样的改动没有收益，未采用。

### 变更：brotli 每次刷新写入的开销减半（akio-brotli）

ADR-074 在 2026-11-22 的第二次更新，API 不变。写一个元块不再分配内存（缓冲区由编码器和流保留），前缀码的构建
时间与用到的符号数成正比，流在再次发送某类上一次写出的码不比新码多花比特时就再次发送。gpu51 上质量 4：每次刷新
的 87 字节事件 1.98 → 1.07 us，16 个事件的响应 56.5 → 35.0 us、最多小 7.5%；HTTP 上 `Compress::stream` 的 br
每个 16 事件响应的服务器 CPU 65.2 → 46.3 us（每秒响应数 1.41 倍）。各级别的一次性输出逐位不变。每个流多占 15 KiB。

### 新增：大窗口 brotli、共享 brotli 封装格式、编码器搜索自定义词表（akio-brotli）

ADR-079，RFC 9841 的其余部分；只有新增 API：

- `decompress_large_window(data, limit)`、`Decompressor::large_window(bool)`：大窗口 brotli
  （RFC 9841 第 6 节，Google 的 `BROTLI_DECODER_PARAM_LARGE_WINDOW`），窗口 2^10..2^30，距离最大
  2^31 - 4，解码方式与 Google 解码器相同（包括距离字母表的上限）；`max_window_bits` 现在最大可设 30，
  默认仍为 24。常规解码仍然拒绝这种流。
- `compress_large_window(level, data)`、`Compressor::large_window(bool)`（`window_bits` 最大 30）。
  与 Google 的 `brotli --large_window`（gpu51 上 Docker 中从源码构建的版本，以及 1.2.1）双向核对，
  包括超过 64 MiB 的距离。
- `read_container(data, limit, lookup)`、`ContainerWriter`、`Resource`：共享 brotli 封装格式
  （RFC 9841 第 8 节）：由资源（数据块、延续同一个流的一串部分数据块）、元数据（`id`、`mt`）、按指针
  或按哈希码（由 `lookup` 解析）的字典引用、中央目录和最终尾部组成的容器，检查所有规则。哈希码视为
  不透明值：RFC 规定了 HighwayHash 但没有给出密钥。新错误 `BadContainer`、`MissingDictionary`。
- `compress_with_shared_dictionary` 在级别 10 和 11 搜索序列化字典的自定义词表在各变换下的结果
  （原来只用前缀）：alice29.txt 上 11 级比原来小 7-11%，与 libbrotli 质量 11 的差距在 0.4% 以内；
  libbrotli 能解码。
- 模糊测试：新目标 `brotli_container`；`brotli_shared` 还在级别 10 和 11 对字典的词做往返。
  `tools/interop/brotli-shared/run.sh` 增加与 Google 命令行的大窗口核对，并由 libbrotli 解码我们 11 级
  的输出。

### 新增：mDNS 名字声明、告别、单播跳数限制 255（akio-webrtc、akio、akio-sys、akio-ice）

ADR-078 的 2026-11-22 更新，只有新增：

- `UdpBinding::set_unicast_hops(u32)`：绑定发出的单播数据报的 TTL / 跳数限制（`IP_TTL` /
  `IPV6_UNICAST_HOPS`）；`akio_sys::set_unicast_hops_v6` / `unicast_hops_v6`。`Endpoint::resolve_mdns`
  的 mDNS 套接字按 RFC 6762 §11 以 255 发送单播应答（QU、传统单播），与组播应答相同。
- 被隐藏的名字（`Endpoint::conceal_host_candidates`）按 RFC 6762 §8 声明，不推迟候选：三次探测，间隔
  250 ms，然后两次宣告，间隔 1 s。另一台主机以另一个地址应答该名字，或在同时探测的平局裁决中胜出，
  endpoint 就放弃该名字（不再应答；新 peer 得到新名字）。`Endpoint::close` 为其名字发送告别（TTL 0）。
- akio-ice（内部）：`Message::probe`、`Message::authority`、`Record::tiebreak`。
- `tools/interop/webrtc/mdns6.sh`：avahi 0.8 发布 Endpoint 已声明的名字时报告冲突。

### 新增：由引擎驱动的 TURN TCP 分配与服务器自己的 Connect 超时（akio-turn）

ADR-076 的 2026-11-22 更新，API 只增不改：

- `client::TcpAllocation`（以及 `ServerTransport`、`AllocationEvent`）：由 `akio` 引擎驱动的 RFC 6062 TCP
  分配。`open` 拨出控制连接（TCP 或 TLS）并分配；`connect(peer, acceptor, on_error)` 与
  `accept(id, acceptor, on_error)` 拨出由应用自己的 acceptor 服务的数据连接：ConnectionBind 是位于 handler
  之下（TLS 之上）的传输层，因此 handler 拿到的是普通的 `Conn<H>`，只看到对端的字节。在此之前的失败（Connect
  被拒、拨号、TLS 或绑定失败）交给 `on_error`，只一次。定时器在每个进程共用一个线程；丢弃最后一个句柄即结束分配。
- `TurnConfig::tcp_connect_timeout`（30 秒，RFC 6062 的最小值）及其 builder：Connect 等待对端多久后回 447。
  期限由核心维护；`TurnServer` 现在在接受线程上打开对端连接，因此引擎的 `Config::connect_timeout` 不再起作用。
  行为变化：无应答的 Connect 在 30 秒后失败，而不是引擎默认的 10 秒。
- `ClientError::Io(kind, message)`。
- 修复：TCP 中继的接受循环从不清空事件列表，它随每个事件增长并重放旧事件。
- `Endpoint` 有意不收集中继 TCP 候选（浏览器从不分配它们，而且没有一个它们从不通告的地址就连不上我方的候选）；
  详见 ADR-076。
- `tools/interop/webrtc/turn-tcp.sh` 让引擎客户端经 TCP 与 TLS 对 coturn、pion/turn 与 akio-turn 运行。

### 新增：RTCP XR VoIP 指标中与编解码器相关的字段（akio-rtp、akio-webrtc）

ADR-085（docs/adr/085-rtcp-xr-voip-quality-fields.zh-CN.md），仅新增：

- `EModel` 按 ITU-T G.107 计算，表 3 默认值按公式算出（`Ro` 94.77、`Is` 1.41），并以完整的时延损伤
  `Idte + Idle + Idd` 取代 Cole 与 Rosenbluth 的拟合；`EModel::wideband` 按 G.107.1 的刻度为宽带编解码器
  评分（R 字段与 MOS 用除以 1.29 后的值）；`EModel::is_wideband`。
- `EModel::for_codec(name, plc)`：G.113 中 PCMU / PCMA（有无丢包隐藏）、G729、G723 与 G722（`Ie,wb` 13）
  的规划值，以及 Opus 的一条写入文档的假定值（ITU-T 没有该值）。`Plc::of_codec`：编解码器的解码器总会做的
  丢包隐藏。
- `EModel::estimate_report`（端系统时延取自应用、其抖动缓冲或抖动）、`EModelScore::fill`（保留应用的评分）、
  `VoipMetrics::quality`（把收到的块解码为 `VoipQuality`）。
- akio-webrtc：VoIP 指标按所收编解码器为每个接收音频流评分，并在 RX config 中携带该编解码器的丢包隐藏。
  `Peer::set_voip_quality(mid, VoipQuality, Option<EModel>)` 接收只有应用知道的值：信号与噪声电平、RERL、
  抖动缓冲、端系统时延、外部 R 因子、应用自己的 R / MOS。应用未给出的字段仍以 127 发送。
- API 不变而数值改变的：`EModel::delay_impairment` 与 `EModel::score`（无损伤时 R 为 93.21，原常数为
  93.2）；Opus 与 G.722 流现在按宽带刻度评分。

### 变更：服务端每个 HTTP 请求只剩一次分配（akio-http、akio-h3、akio-core，ADR-081）

ADR-025 之后每请求剩下的分配都已去掉，只剩处理函数自己的响应体
（docs/adr/081-per-thread-head-storage.zh-CN.md）。公开 API 不变。

- **头部存储按线程复用。** 每个线程为请求头和响应头各保留一份备用的 `Headers` 存储（缓冲区不超过
  4 KiB，字段位置不超过 64 个）。HTTP/1.1、HTTP/2 和 HTTP/3 的请求头取用请求备用；处理函数用完一个
  未 detach、未升级的请求后，存储随 target 一起交回。`Response::with_body`（以及 `text`）取用响应
  备用，响应头编码完成后交回。`with_body` 的两个字段位置内联存放，不再为四个字段预留向量。
- **HTTP/1.1 响应头使用 akio-buf 的池。** 连接写出后把缓冲区交回池中。akio-core 还会把 `send_owned`
  立即完整写出的池化缓冲区，以及 TLS 封装过的明文缓冲区交回池中。
- **HTTP/2 请求在栈上的 `Context` 中运行**，不再 `Box<Context>`。连接的 action 向量按线程复用，输出
  缓冲区从池中取，不再每次 flush 后从零增长。
- akio-http 的 `#[doc(hidden)]` transport 钩子新增 `request_headers` 和 `recycle_response_headers`，
  供 akio-h3 使用。akio-http 现在依赖 akio-buf。
- 每请求分配器调用（bpftrace，gpu51，epoll 与 io_uring）：HTTP/1.1 5.0 → 1.0，pipeline 5.0 → 1.0，
  h2c 5.5 → 1.0，`quic-bench h3` 两端 9.0 → 6.0。剩下的一次是处理函数的响应体：
  `ctx.text(200, "...")` 把 `&str` 转成 `String`。
- gpu51 上 `quiet.sh` 下的同轮 A/B（7 轮，中位数）：
  - 服务端每请求用户态周期：HTTP/1.1 0.987 倍，pipeline 0.938 倍，h2c 0.940 倍。
  - 每请求指令：0.937 倍、0.898 倍、0.929 倍。
  - req/s：pipeline 1.031 倍，h2c 1.042 倍，HTTP/3 1.016 倍；普通 HTTP/1.1 不变（受限于客户端）。

### 新增：可扩展（L4S）的 CE 响应、RFC 6679 信令、经 TURN 的 ECN、DTLS 锁定、DTLS-SRTP MKI（akio-rtp、akio-webrtc）

ADR-082（docs/adr/082-webrtc-l4s-rfc6679-dtls-latching-mki.zh-CN.md），纯增量；默认行为不变：

- **对 CE 的可扩展响应。** akio-rtp 新增 `EcnResponse::{Classic, Scalable}`，用
  `BandwidthEstimator::set_ecn_response` 设置。使用可扩展响应时，CE 不再算丢包：
  - CE 比例按往返轮次以 1/16 的增益平滑（`ce_fraction`；轮次来自 `set_rtt`）。
  - 它以 `alpha / 2` 削减第三个速率，每个窗口至多一次。
  - 没有 CE 的一轮让该速率线性增长。
  - 时延过载期间到达的 CE 仍算丢包（经典回退）。
  - `on_ecn_counts` 接收基于计数器的 ECN 反馈。

  akio-webrtc 在标记 ECT(1) 时使用可扩展响应。标记期间，pacing 为估计值的 1.5 倍、突发 1 ms（原为 2.5
  倍与 40 ms）。在模拟的 6 Mbps L4S 队列中，ECT(1) 得到 4.9 Mbps、队列 1.3 ms；ECT(0) 为 1.36 Mbps，
  不用 ECN 时队列为 7.3 ms。
- **RFC 6679 信令。** 开启 ECN 标记时，各段提议并应答：
  - `a=ecn-capable-rtp:rtp mode=setread; ect=N`，
  - `a=rtcp-fb:<pt> nack ecn`，
  - `a=rtcp-xr:ecn-sum`。

  akio-rtp 新增 `EcnFeedback`（RTPFB FMT 8）、`EcnSummary`（XR 块类型 13）、`EcnReceiver`、
  `EcnCounters` 与 `EcnDelta`。

  没有 RFC 8888 时，接收端报告每个源的计数器：收到第一个 ECT 包或 CE 标记时尽早发送，每次报告时发送，并在报告
  块旁附上摘要。发送端根据报告之间的差值验证路径，并把 CE 交给估计器。
- **经 TURN 的 ECN，TCP 路径上关闭。** 经 UDP 分配中继的 RTP 带着码点发往 TURN 服务器，RFC 8656 §12 要求服务器
  复制该码点。来自 UDP 分配的数据报保留其码点。ICE-TCP 候选以及经 TCP / TLS 的分配从不启动 ECN：它们保持关闭，
  而不是失败。
- **在 DTLS-SRTP 密钥存在之前锁定。** 无 ICE 且开启锁定时，来自未知源的 ClientHello 会得到一次无状态的 cookie
  交换。带 cookie 的 ClientHello 把路径对暂时移到该源。握手以 SDP 指纹完成后即锁定；握手失败、被关闭或 4 s
  超时时，路径对移回，peer 继续存活。锁定时把 `actpass` 提议应答为 `passive`。
- **DTLS-SRTP 的 SRTP MKI。** `RtcConfig::set_dtls_srtp_mki_length`：DTLS 客户端在 `use_srtp` 中提议 MKI，
  服务端同意客户端的 MKI，之后 SRTP / SRTCP 携带它。
- **互通与模糊测试。** `webrtc-interop` 新增 `AKIO_INTEROP_SIP=dtls` 与 `AKIO_INTEROP_DTLS_MKI`。
  `tools/interop/webrtc/latch.sh` 新增 DTLS-SRTP 话机用例。`rtp_rtcp` 模糊测试目标对 RFC 6679 格式做往返。

### 新增：RFC 9841 共享字典（akio-brotli）

ADR-069 的 2026-11-22 补记，新增 API：

- `SharedDictionary`（`new` 解析 RFC 9841 的序列化格式，`raw` 包装原始前缀；`prefix`、`is_raw`）、
  `decompress_with_shared_dictionary`、`Decompressor::with_shared_dictionary`、
  `compress_with_shared_dictionary`（只用前缀；字典带自定义词时不使用静态字典词）与 `Error::BadDictionary`。
- 解码支持自定义词表（4 到 31 字节的词）、包含全部 23 种操作（含 `ShiftFirst` / `ShiftAll`）的自定义变换表，
  以及按字面量上下文选择并回退的多个字典，与 Google 的解码器一致。变换按 Google 的字节布局（前缀、操作、
  后缀），RFC 9841 的文字则把操作列在最后。
- 测试：覆盖每种变换、移位、上下文选择与回退的手工构造流；libbrotli 用四种字典的输出（`tests/data/shared`）；
  `tools/interop/brotli-shared/run.sh` 与 libbrotli（`BROTLI_EXPERIMENTAL`）双向核对，包括 20,000 个随机字典；
  新的模糊测试目标 `brotli_shared`。
- 无字典解码速度不变（gpu51 同批 A/B：libbrotli 的流为 main 速度的 0.996，我们自己的流 0.999（几何平均），在噪声之内；docs/BENCHMARKS.zh-CN.md，“brotli 共享字典”）。

### 新增：RTSP 接收者报告、客户端重定向与重连时重新解析；HLS 请求关键帧（akio-media）

ADR-084（docs/adr/084-rtsp-receiver-reports-redirects-lookups.zh-CN.md）：

- `RtspConfig::receiver_report_interval`（新增，默认 5 s）：RECORD 会话在每条轨道的 RTCP 通道或端口上向推流端
  发送 RTCP 接收者报告（RFC 3550 6.4.2）：丢包比例与丢包数、扩展最高序列号、到达间隔抖动、最近一次发送者报告的
  LSR / DLSR，并附 SDES CNAME。`Duration::ZERO` 不发送。
- `RtspClientConfig::receiver_report_interval`（新增，默认 5 s）：拉流向其服务器发送同样的报告。为零时保留原先
  随 UDP 保活发送的空报告。
- RTSP 客户端跟随重定向：PLAY 或 RECORD 得到应答之前收到带 `Location` 的 `300` 至 `303`、`307` 或 `308`，就在
  该处（绝对 `rtsp://` URL 或绝对路径）重新握手，连续至多五次；凭据只带给同一主机与端口；`301` 保留给之后的会话。
  行为变化：这类应答以前会让客户端以 `ClientError::Status` 失败。
- RTSP 客户端为每个会话（每次重连、每次重定向）重新解析主机名，因此能找到以同一名字换了地址的服务器；重连时解析
  失败会重试，而不再结束客户端。
- 修复，HLS：超过 `target_duration` 仍无关键帧的分段会向推流端请求关键帧（`Subscription::request_keyframe`，
  WHIP 入流即 PLI），每个目标时长至多一次。Chrome 的 WebRTC AV1 编码器只按请求发送关键帧，因此 WHIP 流从未
  结束一个分段，`tools/interop/media/browser.sh` 的多码率播放列表应答 503。
- 测试：接收统计（丢包、回绕、重复、跳跃、SSRC 变化、抖动、LSR / DLSR），从经 TCP 与 UDP 的 RECORD 会话以及
  从脚本化服务器拉流读回的接收者报告，重定向（链、循环、凭据、被记住的 `301`），客户端重连期间服务器名字的迁移，
  HLS 的关键帧请求。新增 `tools/interop/media/rtsp-redirect.sh`：mediamtx 1.15.3 的重定向（`source: redirect`）经 TCP 与 UDP 被跟随，UDP 会话靠接收者
  报告保持 75 s，GStreamer 1.24.2 `rtspclientsink` 经 UDP 解析我们的报告（经 TCP 时它丢弃交织数据），Docker 网络中
  服务器名字在两个 mediamtx 容器之间迁移时我们的推流与拉流完成重连（main 的客户端超时）。
- 与 main 在 gpu51 上同轮 A/B（`quiet.sh`，单个固定核心，交替多轮，取中位数，head / base）：RTSP 拉流 1.024、RTSP RECORD 入流 1.087、RTMP 拉流 0.998（`tests/client_bench.rs`，9 轮）；`bench_segmenting`（7 轮）MPEG-TS 0.981、MPEG-TS LL-HLS 0.995、fMP4 1.015、fMP4 LL-HLS 1.013、AES-128 0.998 至 1.001、SAMPLE-AES MPEG-TS 1.002、`cbcs` 1.004（分段超过目标时长后，关键帧请求是每包一次比较）。RECORD 的开销（每个 RTP 包 +18 ns）来自接收者报告所需的到达时间：每次带来 RTP 包的读取读一次时钟，而该基准每次读 255 字节，约每包一次读取；更大的读取让多个包共用一次时钟读取，`receiver_report_interval` 为零时完全跳过。最初每包读一次时钟并用 u128 除法换算的版本为 1.113（拉流）与 1.104（RECORD）。

### 变更：brotli 流式编码器每次写入与每个流的固定开销（akio-brotli）

ADR-074 的 2026-11-22 更新，API 不变：

- 前缀码的构建与写出时间主要与元块用到的符号数成正比（稀疏扫描直方图，Huffman 深度放在栈上，规范码只分配
  给用到的符号，码长的游程编码只准备一次）。一次性输出在每个级别都逐位相同。
- 流式 `Compressor` 的匹配表从几 KiB 起步，随流增长，至多为该级别对一个窗口的大小（之前一开始就按级别、
  按三个窗口确定大小）。流式输出变化 +0.00..0.11%。
- 测量（在 gpu51 上与 main 同批 A/B；docs/BENCHMARKS.zh-CN.md“Brotli 流式编码器：固定开销”）：质量 4、
  窗口 18：每次 87 字节事件的刷新写入 4.03 → 1.96 us，每个流 13.5 → 5.3 us，3 个事件后 641 → 6 KiB，以
  16 KiB 刷新写入的 HTML +8.6%。使用 akio-http 的 `StreamCompress` 默认值时，br 每个 16 事件响应的服务器
  CPU 123.5 → 67.5 us（每秒响应数 1.83 倍），16 x 16 KiB HTML -7%，每个保持打开的流的服务器 RSS 在 3 个
  事件后 424 → 9 KiB。
- `tools/bench/stream-compress.sh` 支持 `VARIANTS` / `MEM_VARIANTS` 与 `base-<编码>` 变体；新示例
  `stream-cost`（akio-brotli）。

### 新增：带 GSS-API 保护的 SOCKS5 UDP ASSOCIATE（akio-socks、akio-ws）

ADR-071 的 2026-11-22 更新，API 没有变化：

- 有 GSS-API 逐消息保护时不再拒绝 `UDP ASSOCIATE`：客户端与转发端之间的每个数据报是一条用控制连接的上下文
  封装的 RFC 1961 封装数据消息（§5），服务端的转发、`SocksClient::udp_associate` 与
  `SocksClient::udp_associate_blocking`（现在接受保护）都如此；无法解封装的数据报被丢弃。
- `GssContext` 文档：`unwrap` 应接受乱序的令牌，因为数据报会丢失和乱序。
- `tools/interop/socks/gssapi.sh` 增加 UDP 用例：独立的 Python 客户端对 Dante 与 akio-socks 服务端，
  akio-socks 的客户端（engine 与阻塞）对两者，级别 0 到 2。共 27/27。

### 新增：压缩流式响应（akio-http、akio-brotli）

ADR-074（docs/adr/074-compressed-streamed-responses.zh-CN.md），只有新增：

- `Compress::stream: Option<StreamCompress>`（默认关闭）：`compress` 中间件也压缩流式响应
  （`Context::stream_response`），编码与缓冲响应一样按 `Accept-Encoding` 协商（br、提供时的 zstd、gzip、
  deflate），条件是状态码 200、可压缩的类型、没有 `Content-Encoding`；去掉 `Content-Length`，设置
  `Vary: Accept-Encoding`。每个流一个编码器，适用于 HTTP/1.1、HTTP/1.0、HTTP/2 和 HTTP/3。
- 每次 `BodyStream::write` 都编码并刷新（deflate 同步刷新，zstd 与 brotli 的 `Flush::Flush`），所以每个
  server-sent event 到达即可解码；`finish` 结束编码。默认值很小（`StreamCompress`）：gzip / deflate 1，
  zstd 1 配 `zstd_window_log` 17，brotli 4 配 `brotli_window_bits` 18：每个打开的流约 0.3、0.5 和 1.3 MiB。
- akio-brotli 的流式 `Compressor` 在缓冲区积累两个窗口时滑动（原来要等一个窗口加一个 1 MiB 的元块），
  小窗口的流因此保持小：质量 4、窗口位数 18 时每个流从 2.0 MiB 降到 1.3 MiB。输出不变。
- 修复：`etag()` 给流式 200 响应打上空消息体的 ETag。
- 测量（在 gpu51 上与 main 同批 A/B。未设置 `stream` 时流式响应的速度与 main 相同（每响应 16 个
  小事件 0.999 倍，16 x 16 KiB 1.011 倍）；压缩时服务器 CPU 是瓶颈：gzip / zstd / br 每个 16 事件的响应
  多花 6 / 27 / 110 us（不压缩 17 us），每核 HTML 0.93 / 0.54 / 0.16 GB/s，事件字节压到 35% / 34% /
  26%，HTML 压到 18% / 6.1% / 5.4%。每个保持打开的流的服务器 RSS（1,000 个流）在 3 个事件后为 148 / 112 /
  424 KiB，6,000 个事件后为 268 / 324 / 1,106 KiB，不压缩时为 1.2-2.6 KiB；docs/BENCHMARKS.zh-CN.md）。

### 新增：以跳数限制 255 发送、可用于纯 IPv6 链路的 IPv6 mDNS（akio-sys、akio、akio-webrtc）

ADR-078（docs/adr/078-mdns-ipv6-hop-limit-ipv6-only.zh-CN.md），只有新增：

- `akio_sys::set_multicast_hops_v6` / `multicast_hops_v6`（`IPV6_MULTICAST_HOPS`，std 没有）。带 IPv6
  组的 `Engine::bind_udp_multicast_on` 现在以跳数限制 255 发送并打开组播回环，与 IPv4 路径以 TTL 255
  发送一致（RFC 6762 §11；设置 `check-response-ttl=yes` 的 avahi 会忽略以默认跳数限制 1 发出的 IPv6
  应答）。
- IPv4 或 IPv6 的 mDNS 套接字持有共享端口时，`Endpoint::conceal_host_candidates` 即可用：在纯 IPv6
  链路上（`224.0.0.251` 无路由）名字经 `ff02::fb` 应答，而不是调用失败。
- `tools/interop/webrtc/mdns6.sh`：纯 IPv6 容器（veth，链路本地与 ULA 地址）中在 epoll 与 io_uring 上
  运行 mDNS 测试，avahi 0.8 解析我方被隐藏的名字，并发布一个由我方解析并连通的名字；`browser.sh` 检查
  Chrome 157 与唯一主机候选为被隐藏 IPv6 地址的端点互通。`webrtc-interop` 新增 `mdns-conceal` 与
  `mdns-resolve` 模式。

### 新增：TURN TCP 分配，RFC 6062（akio-turn）

ADR-076（docs/adr/076-turn-tcp-allocations.zh-CN.md）：

- 服务器：TCP 与 TLS 客户端可以请求 `REQUESTED-TRANSPORT` TCP。中继地址是一个监听中的 TCP socket（每个服务器
  一个接受线程轮询全部监听 socket，把连接交给引擎）；Connect 从中继地址向对端打开连接（446、447）；持有权限的
  对端连入时以 ConnectionAttempt 通告；在新的客户端连接上发送 ConnectionBind（同一凭据，接受控制连接的
  nonce）后，它变成通向对端的原始管道。已绑定的连接绕过分配分片；背压双向联动（`hold_reads` / `on_drain`），
  绑定前对端的字节最多保留到同一水位。未绑定的连接 30 秒后关闭；关闭任一侧即关闭另一侧；分配结束时全部关闭。
- `TurnConfig::{tcp_relays（true）, max_tcp_connections（64）, tcp_relay_buffer（64 KiB）}`、
  `TurnStats::tcp_connections`；`TurnEnv` 新增用于 TCP 中继与连接的带默认实现的方法，`TurnCore` 新增
  `tcp_connected`、`tcp_incoming`、`tcp_closed`。
- 客户端：`ClientConfig::tcp_allocation`、`Client::{connect, create_permission, data_connection}`、
  `ClientEvent::{Connected, ConnectFailed, ConnectionAttempt}`、`client::{DataConnection, DataState}`
  （sans-io 的 ConnectionBind，交回对端的首批字节）。
- STUN：`Method::{CONNECT, CONNECTION_BIND, CONNECTION_ATTEMPT}`、`attr::CONNECTION_ID`。
- 变更：经 UDP 或 DTLS 的 TCP Allocate 现在回 400（RFC 6062 第 5.1 节）而不是 442；UDP 与 TCP 之外的传输仍回 442。
- fuzz 目标 `turn_tcp`；`tools/interop/webrtc/turn-tcp.sh`：coturn 的 `turnutils_uclient -T` 对 akio-turn，
  akio_turn 客户端对 coturn、pion/turn 与 akio-turn，pion/turn 的 TCP 分配客户端对 akio-turn 与 coturn，经 TCP
  与 TLS。
- UDP 中继路径不变：gpu51 上与 main 同轮 A/B，`turn-relay-bench 8 6 4`（8 对，双向 100 字节数据报），quiet.sh 下交替 6 轮：平均总量 30.86 万 vs 26.80 万数据报/秒（1.15 倍；各轮波动约 ±20%，应理解为无回退而非提升）。

### 新增：ECN 可用的 RTP、无 ICE 媒体的锁定、无 BUNDLE 时的拥塞控制（akio-webrtc、akio-core、akio-sys）

ADR-077（docs/adr/077-webrtc-ecn-latching-unbundled-cc.zh-CN.md），只有新增：

- ECN 可用的 RTP（`RtcConfig::set_ecn_marking(EcnMarking::{Ect0, Ect1})`，默认关闭）：在使用 RFC 8888
  反馈且带宽估计器运行时标记 RTP（从不标记 RTCP、STUN、DTLS 或 SCTP），先每四个包标记一个，直到有十个
  已标记包被报告带着标记到达，之后全部标记；标记被清除或改写，或已标记包丢失而未标记包没有丢失，都会
  停止该路径上的标记（RFC 6679 §7.2-7.4）；CE 对估计器按丢包计。按传输分别进行，换新路径重新开始。
  Chrome 157 接收 ECT(1) 并使路径通过验证（`tools/interop/webrtc/ecn.sh`）。
- 无 ICE 媒体的锁定（`RtcConfig::set_latching(Latching::{Once, Rebind(quiet)})`，默认关闭）：在传输的
  SRTP 密钥下通过认证（且通过重放检查）的 RTP / RTCP 包把该组件的地址对移到其来源；端点把来自未知来源的
  数据报交给正在锁定的 peer，只用于这一检查。`tools/interop/webrtc/latch.sh`：位于 iptables NAT 之后的
  SIP 风格话机，含重新绑定。
- 不做 BUNDLE 的会话重新协商 transport-cc 与 RFC 8888，并以一个估计器和一个 pacer 处理所有传输的反馈：
  RFC 8888 按传输进行；传输级序号跟随远端的编号方式（一个空间，如 libwebrtc / Chrome；或在远端表现出
  按传输编号后每个传输一个空间），按传输的结果经对齐和排序后交给估计器；排队的包、填充和探测都从各自的
  传输发出。
- `PeerStats` 新增 `ecn_marked_sent`、`ecn_failures`、`ecn_state`、`latched`、`twcc_spaces`。akio-core：
  `UdpBinding::send_to_ecn`（文档隐藏）；akio-sys：Linux 上的 `send_to_ecn`。
- 行为变化：不做 BUNDLE 的会话的 offer 与 answer 带有 transport-cc / `ack ccfb`（ADR-072 曾去掉它们）。
- 工具：`webrtc-bench` 示例（两个回环 `Endpoint` 之间的媒体 / 数据通道吞吐）；`webrtc-interop` 新增
  `sip-gateway`、`client … sip`、fec-server 的 `direct` 以及 `AKIO_INTEROP_{ECN,LATCH,SIP,BWE}`。

### 新增：AES-128 的 I 帧播放列表、RTSP RECORD 会话的 RTCP 同步、rendition report 的查询串（akio-media）

ADR-075（docs/adr/075-media-aes-iframes-record-sync-report-queries.zh-CN.md）：

- AES-128 下的 HLS I 帧播放列表（此前 `HlsConfig::iframe_playlist` 在此被忽略）：每个 I 帧是
  独立资源 `/<path>/iframe-<n>.ts`（`.m4s`），即 ADR-070 的范围所指字节，用其分片的密钥整体
  加密，IV 为它在 I 帧播放列表中的媒体序列号；列表中不带 `EXT-X-BYTERANGE`，位于其分片的
  `EXT-X-KEY` 之后。随分片保存并计入 `max_bytes`。播放器无法解密 AES-128 分片中间的字节范围
  （分片中间没有 PKCS #7 填充）。明文 I 帧播放列表不再以 `EXT-X-KEY:METHOD=NONE` 开头。
- `RtspConfig::rtcp_sync`（新增，默认开启）：RECORD 会话按推流端的 RTCP 发送者报告对齐轨道，
  与客户端拉流相同（ADR-070）：交织 RTCP 通道、复用在 RTP 通道上的 RTCP、UDP 的 RTP 与 RTCP
  端口。`false` 保持之前按到达计时。
- 行为变更，hub：时间早于订阅者收到的第一个包的音频（任何非视频包）在音频达到该时间之前被
  丢弃，而不再交给会把它钳成同一时间戳的 sink（同步后的流与 AAC 预滚可能早于 GOP 的关键帧；
  ffmpeg 经 RTSP 播放时报告 DTS 非单调）。
- LL-HLS 的 `EXT-X-RENDITION-REPORT` URI 带上请求的查询串（去掉 `_HLS_` 指令），令牌因此能
  到达另一 rendition 的阻塞重载。
- 测试：AES-128 I 帧解密后等于未加密的范围（两种格式、分段、密钥轮换）；ffmpeg 把每个 AES-128
  I 帧解码为一帧源画面并能播放 I 帧播放列表；经 TCP、RTP 复用 RTCP 与 UDP 的 RECORD 会话收到
  偏斜的发送者报告（500 ms，早到与迟到；60 s 被忽略；关闭同步）。
  `tools/interop/media/hls-iframes.sh`：无头 Chrome 中的 hls.js 与 Shaka Player（fMP4 上的
  trick play）。`tests/client_bench.rs` 新增基准 `rtsp-record`。
- 与 main 在 gpu51 上同轮 A/B（`quiet.sh`，单个固定核心，交替 7 轮，取中位数，head / base）：hub 扇出 1.005 / 0.994 / 0.996（1 / 16 / 256 个订阅者；最初逐订阅者逐包检查新下限的版本在 256 时为 1.043，现在仅当有订阅者尚未越过下限时循环才检查）；RTSP RECORD 入流（新增 `rtsp-record`）1.007、RTSP 拉流 1.003、RTMP 拉流 0.996；`bench_segmenting` MPEG-TS 1.065、MPEG-TS LL-HLS 0.981、fMP4 0.961、fMP4 LL-HLS 1.020、AES-128 0.995 至 0.998、SAMPLE-AES MPEG-TS 1.015、`cbcs` 1.002。分片的逐包路径没有改动（独立加密的 I 帧、查询串与新路由都是按分片或按请求，且不在此基准中）；普通 MPEG-TS 与 fMP4 反向变化，`cbcs` 在仅 hub.rs 不同的两轮之间从 1.055 变为 1.002：属于代码布局。macOS aarch64 上同样的比较全部在 0.97 至 1.03 之间。

### 变更：brotli 块分割（akio-brotli）

ADR-069 的 2026-11-22 补记，API 不变；从 4 级起输出有变化：

- 字面量、插入-复制符号与距离被分成块类型并写出块切换命令。10–11 级：Google 的迭代块分割器与直方图聚类，
  字面量与距离的上下文映射覆盖块类型与上下文，最多为窗口两倍的 meta-block（一次性压缩），11 级第二遍解析
  按块类型为字面量定价。4–9 级：对 64 KiB 及以上的 meta-block 使用 Google 一遍完成的贪心分割器，只有省下
  meta-block 的 1% 时才保留。
- 11 级在 Silesia 前 20 MB 上从比 libbrotli 1.2.1 大 4.7% 变为小 4.5%，10 级从 +7.6% 变为 +0.8%；
  HTTP 负载上 11 级为 +0.9–1.3%（之前 +0.9–2.6%），证书链不变；4–9 级在 Silesia 上小 0.2–0.75%，在混合
  数据上小 3–4.4%，HTTP 负载逐字节相同（docs/BENCHMARKS.zh-CN.md，“brotli 块分割”）。
- 10–11 级在 Silesia 上慢约 30%（文本与证书链上不变），4 级在 Silesia 上慢 12%，在 64 KiB 以上最终未分割
  的负载上慢 1–6%；1 级不变。解码器不变；带块类型的流与 libbrotli 的流一样解码。
- 测试：4–11 级找到并写出块类型，CLI 互通测试加入交错语料，`brotli_roundtrip` 加入产生多块类型流的种子。

### 新增：机制由应用提供的 SOCKS5 GSS-API 认证（akio-socks、akio-ws）

ADR-071（docs/adr/071-socks-gssapi-pluggable-mechanism.zh-CN.md），只有新增：

- 服务端（`Socks::gssapi(factory, levels)`）与客户端（`SocksClient::gssapi(factory, level)`）实现
  RFC 1961（方法 1）：上下文建立、保护级别协商，以及在 `Protection::Integrity` /
  `Protection::Confidentiality` 下对请求、应答与整个隧道的封装（`Protection::None`：只认证）。GSS-API
  机制由应用通过 `akio_socks::gssapi::GssContext`（`step`、`wrap`、`unwrap`、`peer_name`）提供；workspace
  不链接任何 GSS-API 库。
- 建立步骤从不在 I/O 线程上执行：服务端在逻辑池中执行，客户端在辅助线程中执行并通过 `TransportWaker`
  恢复。服务端的访问钩子通过 `Request::user()` 看到 GSS-API 对端。GSS-API 服务端关闭 SOCKS4 与“无认证”。
- 有保护时拒绝：`UDP ASSOCIATE`（服务端回复 7；客户端拒绝经 GSS-API 的 UDP；此后已取消，见上一条）、
  客户端的阻塞辅助函数（代理
  授予的级别高于请求时也拒绝）、`sockmap` 拼接、放在 `Tls::server` 里的服务端。
- `tools/interop/socks/gssapi.sh`：Docker 中的 MIT Kerberos KDC、akio-socks 客户端与服务端（经仅用于测试
  的 `python3-gssapi` 垫片）、重新编译并启用 GSS-API 的 Dante，以及一个独立的 RFC 1961 客户端：所有级别
  15/15。

### 新增：protobuf `utf8_validation = NONE`（akio-protobuf、akio-protobuf-build）

只有新增：

- 带 `features.utf8_validation = NONE` 的 `string` 字段生成为 `akio_protobuf::ProtoString`（字节，解码时
  不检查 UTF-8：`to_str`、`to_string_lossy`、`as_bytes`；编解码器 `encoding::ProtoStringCodec`），各种形态
  （单个、repeated、map 的键与值、oneof、extension）都是如此；其 getter 返回 `&[u8]`。
  `Config::proto2_unchecked_strings(true)` 对 proto2 字符串（其旧有的 NONE）同样处理；默认情况下 proto2
  字符串仍是 `String` 并照旧检查。
- 动态消息遵循描述符：不要求 UTF-8 的 `string` 字段（`NONE` 以及 proto2）把不是 UTF-8 的内容保存为
  `Value::Bytes`（`DynamicMessage::set` 在这类字段上接受它）；JSON 输出时有损替换，文本格式输出时转义并能
  解析回来。行为变化：动态解码不是 UTF-8 的 proto2 字符串现在会成功（之前失败）。
- 描述符：map 字段的 features 会复制到其 entry 的 key 与 value 上，与 protoc 一致。
- 不含 `NONE` 的文件生成的代码逐字节不变；一致性运行器 v35.1 依旧通过 5627 + 909 项 / 失败 0 项。

### 变更：musl 布局测试（akio-sys）

- `akio_sys::ffi` 的布局与常量现在也在 `aarch64-unknown-linux-musl` 与 `x86_64-unknown-linux-musl`
  （Alpine）上与 `libc` crate 对比。musl 的 `struct cmsghdr` 按 4 字节对齐，内核与我们的按 8 字节对齐
  （大小与偏移一致）；其余没有差别。docs/api-stability.zh-CN.md 把使用 musl 的 Linux 列为第 2 级。

### 新增：基准测试脚本加入 monoio，与 quiche 互通（工具）

- `tools/bench-ref/monoio-ref`：monoio 0.2 参照服务端（每核一线程，每个线程一个运行时和一个
  `SO_REUSEPORT` listener；TCP echo，HTTP/1.1 `/plaintext` 与 `/json`，支持流水线），由 `tools/bench`
  以 `monoio-uring` 和 `monoio-epoll`（它的 io_uring driver 与 legacy driver）运行；`http.sh` 对没有
  HTTP/2 的服务端跳过 h2c 用例（`has_h2`）。结果与方法见 docs/BENCHMARKS.zh-CN.md。
- `tools/interop/quic/quiche.sh`：quiche 0.30.1（在 Docker 中按发布标签构建）与 `akio-h3` / `akio-quic`
  双向互通：quiche-client 对 HTTP/3 服务端（版本协商、单连接 50 个请求、300 KB POST、流式响应、
  0-RTT、客户端迁移），并以 HTTP/0.9（`hq-interop`）对 `akio-quic`；`H3Client` 与 akio-quic 客户端对
  quiche-server，有无 Retry 各一遍（3 MiB 上传时对方 STOP_SENDING 后回 405、超过其 100 流上限的并发
  请求、暂停后恢复的流式响应）。`quic-interop` 示例新增 `hq` 模式（服务端与客户端），`h3-interop`
  新增 `client-quiche` 模式。双方均未发现缺陷。

### 新增：用户态协议栈的 IPv6 自动配置、Accurate ECN 与 AF_XDP 共享 UMEM / 巨帧（akio-dpdk、akio-ebpf）

ADR-068（docs/adr/068-userspace-stack-slaac-accecn-af-xdp-multibuffer.zh-CN.md），仅新增（默认全部关闭）：

- `DpdkConfig::ipv6_slaac`：发送路由器请求，并从路由器通告中为每个 /64 前缀生成全局地址
  （EUI-64），取得默认路由器、链路上前缀、MTU 与跳数限制，按 RFC 4862 生存期维护。即使没有
  `address6` 也会打开 IPv6。`akio_dpdk::ipv6_addresses(&Device)` 报告可用地址。
- `DpdkConfig::ipv6_dad`：地址使用前做重复地址检测（RFC 4862 5.4，带 RFC 7527 nonce）；链路本地
  地址重复则关闭 IPv6。
- `DpdkConfig::tcp_accecn`：用户态 TCP 的 Accurate ECN（RFC 9768），可回退到 RFC 3168 ECN 或不用
  ECN；与 Linux 6.18+（`net.ipv4.tcp_ecn = 3`）互通。
- `AfXdpConfig::shared_umem`（`XDP_SHARED_UMEM`：所有队列共用一个 UMEM，`frames` 为总数）与
  `AfXdpConfig::multi_buffer`（`XDP_USE_SG`：一帧跨多个 chunk，AF_XDP 上 `DpdkConfig::mtu` 可达
  9000）；底层为 `akio_ebpf::xsk::XskConfig::shared_umem` / `multi_buffer` 与 `XskSocket::send_frags`。
- 多队列设备上，路由器通告与邻居发现一样复制到每个队列；新增 `#[doc(hidden)] akio_dpdk::tcp_ecn_stats`。

修复：多队列设备上，拨出连接的 ICMP / ICMPv6 差错（目的不可达、包过大）与该连接的其他包一样交给
拥有它的队列。RSS 只按地址对这类差错做哈希，它可能落到别的队列而丢失（拨向关闭端口的 UDP 连接因此
超时，而不是以“不可达”失败）。

### 新增：自动重连的 RTMP / RTSP 客户端、RTCP 音视频同步、HLS I 帧播放列表、rendition report、会话密钥、H.265 `cbcs`（akio-media）

ADR-070（docs/adr/070-media-reconnect-av-sync-iframes-hevc-cbcs.zh-CN.md），均为新增：

- **自动重连**：`akio_media::Reconnect`（`initial_delay` 500 ms、`max_delay` 30 s、
  `max_attempts` `None`；`Reconnect::new(&Arc<Engine>)` 弱引用持有引擎），用于新增的
  `RtmpClientConfig::reconnect` 与 `RtspClientConfig::reconnect`（默认 `None`）。再试一次可能好转
  的错误会在逐次翻倍、有上限的退避后重连，会话进入直播后重置；URL 错误、hub 错误与凭据被拒仍为
  终止性错误。拉流保留其 hub 路径与订阅者，并重新发布新会话的轨道（对 sink 而言是时间线重启）；
  推流从缓存的 GOP 重新订阅（RTSP 会重新 ANNOUNCE 流当前的轨道）。RTMP：
  `ClientState::Reconnecting`、`RtmpClient::reconnects()`，第一次连接也会重试。RTSP：在短命线程上
  尝试，`RtspClient::{reconnects, is_live}`；第一个会话必须成功。
- **RTSP 音视频同步**：`RtspClientConfig::rtcp_sync`（默认 `true`）：拉流依据服务器的 RTCP 发送端
  报告把各轨 RTP 时间戳映射到服务器的 NTP 时钟，相对于第一个完成同步的轨；修正只让时间向前，报告
  早到时在流进入直播前生效。
- **HLS I 帧播放列表**：`HlsConfig::iframe_playlist`（默认 `false`）：`/<path>/iframes.m3u8`
  （`EXT-X-I-FRAMES-ONLY`、`EXT-X-BYTERANGE`；MPEG-TS 范围为 PAT、PMT 与关键帧 PES，fMP4 中每个
  关键帧一个分片），多码率播放列表中的 `EXT-X-I-FRAME-STREAM-INF`；AES-128 下不提供。分段、分片与
  init 的响应支持单个字节范围（206 / 416，`Accept-Ranges: bytes`）。
- **rendition report**：多码率组中的 LL-HLS 媒体播放列表为其余码率写
  `EXT-X-RENDITION-REPORT`（`LAST-MSN`、`LAST-PART`）。
- **`EXT-X-SESSION-KEY`**：多码率播放列表中写出每个加密码率的当前密钥。
- **fMP4 中 H.265 的 SAMPLE-AES `cbcs`**：H.265 SPS / PPS / slice segment 头解析器让每个 slice 头
  保持明文（在 200 个 slice 上与 ffmpeg 的 `trace_headers` 一致）。
- 顺带修复：RTSP 客户端在 `is_closed()` 为真时其 hub 路径已释放（与 RTMP 相同）。
- 模糊测试目标 `h265_sample_encryption`；`tests/client_bench.rs` 测量 RTMP 与 RTSP 拉流的接入开销。
- 性能（gpu51，`quiet.sh`，固定一个核，7 轮交替，取中位数，新 / 旧）：
  HLS 切片（`bench_segmenting`，每包纳秒）MPEG-TS 0.939、MPEG-TS LL-HLS 0.996、fMP4 0.950、
  fMP4 LL-HLS 0.921（正在写入的分段现在原地借用，不再每个包都从流状态中移出再放回；I 帧状态装箱），
  AES-128 0.987 至 0.996，SAMPLE-AES MPEG-TS 0.997，`cbcs` fMP4 1.019（每个 NAL 单元按 H.264 /
  H.265 分派）；RTMP 拉流接入 1.013，RTSP 拉流接入 1.015（每条消息 / 每个 RTP 包 246 与 269 ns，
  `tests/client_bench.rs`）。

### 新增：发送节拍器（pacer）、libwebrtc 的 FEC 掩码与保护策略、RFC 8888 中的 ECN、网络状态估计与调高上限时的探测（akio-webrtc、akio-rtp）

ADR-073（docs/adr/073-webrtc-pacer-fec-policy-ecn.zh-CN.md）：

- **Pacer**（akio-webrtc）：带宽估计器打开时，视频、FEC 与重传经一个队列发出，排空速率为估计值的
  2.5 倍，突发额度 40 ms（重传优先；队列上限 8192 个包 / 8 MB；最老的包将等待 2 s 时加速排空）；音频从不
  延迟；transport-wide 序号与 abs-send-time 在包离开时写入；队列中的媒体填充探测时隙；可选填充
  （`RtcConfig::set_padding_rate`）。`RtcConfig::enable_pacing(false)` 关闭；没有估计器时不排队。
- **探测**（akio-rtp `BandwidthEstimator`）：运行时 `set_bounds` 在调高上限时探测（akio-webrtc：
  `RtcConfig::set_bwe_bounds`、`Peer::set_bitrate_bounds`）；`set_network_state_estimate` 把探测限制在
  外部链路容量估计以内并向其探测（每 5 s；延迟控制把估计值压在其 70 % 以下时每 3 s）；估计器自己的链路
  容量估计（`link_capacity`）驱动 3 s 探测。
- **FEC**（akio-rtp `fec`）：最多 12 个包的组使用 libwebrtc 的 random / bursty 掩码表（`packet_masks`、
  `FecMaskType`），跨帧分组规则与关键帧因子（`FecProtection`、`FecEncoder::{set_protection, push_frame}`），
  以及其保护策略（`ProtectionPolicy`、`protection_factors`：按丢包率与每帧比特数查码率表，RTT 感知的
  NACK/FEC 混合）。akio-webrtc 为每个发送流使用它们；`set_fec_protection` 限定因子；
  `RtcConfig::set_fec_mask(FecMask::{Random, Bursty})`。
- **RFC 8888 报告中的 ECN**：endpoint 把每个数据报的 ECN 码点（UDP 后端本已读取）交给 peer，RFC 8888
  反馈报告它，估计器把标记 CE 的包按丢失计（`PacketResult::ecn`、`BandwidthEstimator::ecn_counts`）。
- **simulcast 线路上的 FlexFEC**（每个编码一个不声明的 FlexFEC 流，以 MID 与所修复的 RID 标识）；
  **PCMU、PCMA 与 G.722 的 RED**（`RtcConfig::enable_audio_red`，`red/8000`）；**不带 FEC 的视频 RED**
  （`FecMechanism::Red`；接受只有 `red` 没有 `ulpfec` 的对端）。
- **部分重建的 ULPFEC 包**交给 depacketizer（`FecDecoder::take_partials`、`FrameAssembler::push_partial`、
  `Frame::partial`；这样的帧不是 `contiguous`）。
- akio-webrtc 的 RTCP XR VoIP 指标携带由 E-model 计算的 **R 因子与 MOS**（ITU-T G.107：`EModel`、
  `mos_from_r`、`BurstLossModel::{loss_fraction, burst_ratio}`）。
- 统计（`PeerStats` 事件）：`fec_partial`、`paced_dropped`、`ecn_ect_received`、`ecn_ce_received`、
  `ecn_ce_reported`。
- 行为变化：估计器运行时媒体按节拍发送；FEC 保护遵循 libwebrtc 的策略，不再是三倍丢包率（有 NACK 且
  RTT 低于 20 ms 时 delta 帧不加 FEC）；simulcast 线路提供 FlexFEC；VoIP 指标携带 R 与 MOS。akio-rtp
  （内部层）：`PacketResult` 新增字段 `ecn`，`Frame` 新增字段 `partial`。
- 测试：模拟时间（1 Mbps 估计值下关键帧摊开到 156 ms，同时音频立即发出；重传顺序；队列上限；调高上限
  时的探测；经 RFC 8888 的 ECN；10 % 丢包下 PCMU RED 收到 300 帧中的 297-298 帧，无 RED 263-268 帧；部分帧；
  simulcast FlexFEC）；libwebrtc 表值与策略值；估计器模拟链路（调高的上限 0.15 s 达到；网络状态估计限制
  探测；20 % CE 与 20 % 丢包一样压低估计值）。互通：`tools/interop/webrtc/pacing.sh` 对 Chrome 157（发往
  Chrome 的最大突发 pacing 时 4 个包、不 pacing 时 7 个；6 个以上的突发 0 次对 15 次；Chrome 解码 300 帧中的
  299-300 帧），`fec.sh` 结果不变（5 % 丢包、无 NACK 时 ULPFEC 381/400、FlexFEC 391/400 帧）；真实丢包（`tests/netem.rs`，
  Docker 中 `tc netem loss 5%`，去掉 NACK）：300 帧完整收到无 FEC 251 帧，ULPFEC 300，FlexFEC 299，
  pacing 下 FlexFEC 300。
- 基准（gpu51，同轮 A/B）：与分支点 57696b6b 在 gpu51 上的同轮 A/B（`quiet.sh`，CPU 2-9，交替 7 轮，取中位数），两个回环
  `Endpoint` 之间单向 VP8：默认配置（无估计器，因此无 pacer）0.999x（142.7 对 142.8 MB/s）；FEC 固定在
  64/256 时 ULPFEC 0.993x（120.2 对 121.1 MB/s）、FlexFEC 0.994x（122.2 对 122.9 MB/s），差距来自
  libwebrtc 的掩码：其每个 FEC 包覆盖的媒体包比原来的交织掩码多（最初每帧都重新计算策略的版本测得
  0.988x / 0.981x）。

### 新增：无 BUNDLE 或无 ICE 的 WebRTC 传输、SDES 的 MKI 与数据通道、通道优先级、TURN DTLS 连接 ID（akio-webrtc、akio-turn、akio-ice）

ADR-072（docs/adr/072-webrtc-transports-sdes-priorities-turn-cids.zh-CN.md），只有新增：

- 数据通道优先级（`ChannelConfig` 中的 `ChannelPriority`，随 DCEP 发送并读取对端的值；
  `Peer::channel_priority` / `set_channel_priority`）与 SCTP 流调度器（`ChannelScheduler`、
  `RtcConfig::set_sctp_scheduler`；默认加权公平排队）。
- 无 BUNDLE 的会话：`RtcConfig::set_bundle_policy(BundlePolicy::Disabled)`、不带 `a=group:BUNDLE` 的
  远端 offer、拒绝我方 BUNDLE 的应答，都使每个段拥有自己的 ICE 代理、DTLS 关联与 SRTP 密钥（与
  `bundlePolicy: "max-compat"` 的 Chrome 双向可用）；`Endpoint::bind_transport_socket` 为传输提供各自的
  套接字；`Peer::add_remote_candidate_in` 把 trickle 候选交给其段。不带 rtcp-mux 的此类会话现在可以有
  多个段和数据通道。不做 BUNDLE 的会话不协商传输级拥塞控制。
- 组件 2 上的 RTCP：`gather_srflx` / `gather_relay(_via)` 从 RTCP 套接字收集服务器反射与中继候选；
  `RtcServer::rtcp_candidates` 与 `RtcServer::rtcp()`（`RtcRtcp`）用于 ICE-lite 服务器的 RTCP 监听器。
- 无 ICE 的 SDES-SRTP（`RtcConfig::enable_ice(false)`，或不带 ICE 的远端 SDP：普通 `c=` / `m=` 端口
  媒体与 `a=rtcp`）、带 MKI 与多个主密钥（我方 offer 用 `RtcConfig::set_sdes_mki_length`）、与数据通道
  并存（应用段中运行 DTLS）。
- akio-turn：基于 DTLS 的 TURN 监听器协商 8 字节连接 ID；客户端路径跟随来自新地址且通过认证的记录，
  分配保持不变（`TurnServer::dtls_with_connection_ids` 设置其他长度或关闭）。akio-webrtc 的 DTLS 中继
  客户端发送服务器的 CID。
- akio-ice：`mdns::MULTICAST_V6`、`mdns::multicast_v6_on`、`Candidate::with_scope_id`、
  `IceAgent::set_fixed_pair` / `is_fixed`（无 ICE 的路径）。

### 变更：不带 BUNDLE 的远端 offer（akio-webrtc）

不带 `a=group:BUNDLE` 的多段远端 offer 现在以每段一个传输应答（此前的应答带一个 offer 未要求的
BUNDLE 组，无法连通）。

### 新增：akio-brotli 与 akio-zstd 的流式 API、字典与更好的最高级别压缩率

ADR-069（docs/adr/069-brotli-zstd-streaming-dictionaries-ratios.zh-CN.md），增量 API：

- 两个 crate 都有流式 API，形状同 akio-deflate：`Compressor::compress(input, &mut out, Flush)`
  （`Flush::{None, Flush, Finish}`、窗口设置、`reset`）以及 `Decompressor::decompress_vec` /
  `decompress`，返回 `Progress { consumed, produced, done }`；无论输入如何内存都有界：zstd 解码器至多
  收集一个块，持有帧的窗口（`max_window`，默认 8 MiB）；brotli 解码器从最后一条完整命令或头部单元处
  继续，因此在任何位置切分输入（包括逐字节）代价都与整体输入相差无几，且至多比交付提前解码 1 MiB
  （`max_window_bits`）。zstd 的 `Flush` 把待压缩输入写成一个块，brotli 的则以空元数据块结束 meta-block。
- zstd 字典：`Dictionary`（原始内容，或 `zstd --train` 的训练格式，带 Dictionary_ID、码表与重复偏移）、
  `compress_with_dictionary`、`decompress_with_dictionary`、流式类型上的 `with_dictionary`；新错误
  `WrongDictionary`、`BadDictionary`。brotli 原始（LZ77 前缀）字典，用法同 `brotli -D` 与 Google 的
  `BROTLI_SHARED_DICTIONARY_RAW`：`compress_with_dictionary`、`decompress_with_dictionary`、
  `with_dictionary`；新错误 `WindowTooLarge`。两者都与命令行工具双向核对。
- 压缩率：zstd 16..=22 级做最优解析（libzstd 的 `btopt` / `btultra`：二叉树匹配查找、按在块之间沿用的
  符号统计定价的最短路径、1–3 遍），各级别都可复用上一个块的码表；brotli 10..=11 级使用静态字典词。在
  基准语料上 zstd 19 现在比 libzstd 大 0.3–1.4%（之前 1.3–7.6%），级别 16 在 Silesia 与 JSON 上更小，brotli 11 比 libbrotli 大 0.9–4.7%（之前 3.5–11.4%；
  块分割随后完成，见上文“brotli 块分割”）。
- 这些级别的压缩变慢，与参考编码器一样：zstd 19 为 3.5–10.9 MB/s（libzstd 3.9–12），brotli 10–11 在
  文本上约为之前速度的一半（docs/BENCHMARKS.zh-CN.md）。
- 解码速度基本不变（安静主机上与 main 同批 A/B：每格 −2.2..+4.9%；小证书链至多慢 2%，约 0.15 µs；
  docs/BENCHMARKS.zh-CN.md）。
- 模糊测试目标 `zstd_stream`、`zstd_stream_roundtrip`、`brotli_stream`、`brotli_stream_roundtrip`。
- akio-http 不变：流式响应仍不压缩（ADR-069 第 4 节；此后已压缩，ADR-074）。

### 新增：引擎连接的内核 TLS，硬件优先（akio-tls、akio-core、akio-sys、akio）

ADR-067（docs/adr/067-kernel-tls-engine-offload.zh-CN.md），只有新增（默认关闭）：

- `ServerConfigBuilder::ktls` / `ClientConfigBuilder::ktls` 与 `akio_tls::Ktls`：握手完成后，epoll 或
  io_uring 上的 `Tls` 连接把记录层交给 Linux。`Ktls::Hardware` 只卸载支持 TLS 卸载的网卡自己完成的部分
  （本地地址所在接口的 `tls-hw-tx-offload` / `tls-hw-rx-offload`；AES-GCM），用内核的 `TlsTxDevice` /
  `TlsRxDevice` 计数器确认，并不再提供驱动拒绝过的组合；在没有这类网卡的主机上什么都不改变。
  `Ktls::Software` / `Ktls::SoftwareTx` 使用软件 kTLS（双向 / 只发送方向）。
  `ktls_zerocopy_sendfile(true)` 为网卡卸载的连接设置 `TLS_TX_ZEROCOPY_RO`。
- 发送方向在内核中时，应用数据不再在用户态加密，`send_file` 与静态文件经 `sendfile(2)` 发出；控制记录
  与密钥更新按顺序排队。接收方向在内核中时，`on_data` 直接拿到解密后的数据，控制记录（告警、KeyUpdate、
  close_notify）用 `recvmsg` 读取。io_uring 先让 multishot recv 停在记录边界，再移交接收方向。
- `TlsInfo::ktls_tx` / `ktls_rx`（`KtlsPath::Software` / `Hardware`）、`TlsCounts::ktls_*` 与指标
  `akio_tls_ktls_total{side, dir, path}`。
- akio-core：`Transport::{wants_offload, offload, kernel_send, take_ops, kernel_record}`（默认方法）、
  `Offloaded`、`SocketOp`（Linux）。
- akio-sys：`netdev_tls_offload`、`netdev_features`、`interface_addrs`、`tls_stat`、
  `ktls_tx_zerocopy_ro`、`ktls_rx_expect_no_pad`、`kernel_at_least`（隐藏模块）。
- Feature：`akio-tls/ktls` 与 `akio/ktls`；`experimental-ktls` 保留为别名。
- 基准服务器支持 `AKIO_KTLS=off|hardware|software|software-tx`；`tools/bench/ktls-engine.sh` 运行引擎
  A/B。
- 性能（docs/BENCHMARKS.zh-CN.md，“引擎中的内核 TLS”）：默认构建，以及在没有 TLS 卸载网卡的主机上的
  `Ktls::Hardware`，与 main 相比没有变化（epoll 与 io_uring 上每秒握手数与 HTTPS 请求数都在 0.5% 以内）。
  软件 kTLS 在这颗 CPU 上仍然更慢（HTTPS 为 0.77 倍），与之前的评估一致。硬件路径未测量（测试主机没有这类
  网卡）。
- 测试：`crates/akio/tests/ktls.rs`（epoll 与 io_uring）、curl / `openssl s_client` 对启用 kTLS 的
  `http-bench`（10/10）、`AKIO_INTEROP_KTLS=require` 下的 `tools/interop/tls/run.sh`（175/175）。

### 新增：静态文件缓存的变更通知（akio-http、akio-sys）

ADR-066（docs/adr/066-static-files-change-notifications.zh-CN.md），只有新增（默认关闭）：

- `Files::watch(true)`：缓存经 inotify（Linux）或 kqueue `EVFILT_VNODE`（macOS）跟随磁盘变化，不再每个
  `check_interval` 重查。路径上的目录（自根目录起）、文件及其压缩同名文件都有监视的缓存项，在变化把它
  丢弃之前不访问磁盘：写入或属性变化，文件、同名文件或路径上目录的重命名或删除，或事件丢失（溢出）。
  每个 `Files` 一个 `akio-files-watch` 线程，`Files` 丢弃后退出。
- 通知无法担保的缓存项仍按间隔规则：Linux 上的符号链接与有多个硬链接的文件；在变化正被报告时读入的
  缓存项；超过 `Files::max_watches(n)`（默认 1024：目录监视数，macOS 上另加每个缓存文件一个文件描述符）
  的缓存项；通知无法建立或出错时的全部缓存项。不适用于网络文件系统与 FUSE，其他机器的修改不产生通知。
- akio-sys：`FsWatcher`（`watch_dir`、`watch_file`、`unwatch`、`wait`、`wake`）、`FsEvent`、`WatchId`。
- I/O 线程上的命中路径多读一个 relaxed 原子量；不打开 `watch` 时其余一切不变。

### 新增：无连接的 UDP listener，`DatagramsHandler`（akio、akio-core、akio-epoll、akio-uring）

ADR-065（docs/adr/065-connectionless-datagrams.zh-CN.md），只有新增（每对端连接的 UDP listener
不变）：

- `Listener::udp(addr).serve_datagrams(factory)`：每个 I/O 线程一个 `DatagramsHandler`，而不是每个
  对端一个 `Conn`。`on_datagrams(&Datagrams, &mut Replies)` 以 `(peer, &[u8])` 对的形式拿到每个
  接收批次；在 `Replies` 上排队的、发往任意地址的回复在它返回时一起发出（Linux 上用 `sendmmsg`，
  发往同一地址、长度相同的连续数据报合并为 UDP GSO）。没有对端表、空闲超时和 `on_open` /
  `on_close`：内存不随对端数量增长；`on_shutdown` 可发出最后的数据报。
- `DatagramSender`（`Send + Sync + Clone`；来自工厂函数、`Replies::sender` 或
  `Engine::datagram_sender`）可在任意线程向任意地址发送。
- 有上限：回复队列计入 `Config::max_queued_bytes`（超出时 `send_to` 返回 `WouldBlock`）；有数据报
  等待 socket 空间时，该线程暂停读取。
- 支持 epoll、kqueue 和 io_uring（每个 socket 一个 ring poll，走同一条 `recvmmsg` / `sendmmsg`
  路径；`AKIO_DEFAULT_BACKEND=uring` 生效）；不支持 DPDK（`Unsupported`）。与每对端 UDP listener
  一样，`Engine::set_threads` 会被拒绝。
- 示例 `udp-dns`（DNS 风格应答器）；`bench-server udp-dgram`。gpu51 上 64 B echo A/B：
  每对端 UDP 不变（req/s 1.02 倍，每请求 CPU 1.00 倍）；`serve_datagrams` 的 req/s 为 1.08 倍（epoll）/
  1.09 倍（io_uring），每请求服务端 CPU 少 7–8%。

### 新增：客户端的 cookie 容器、Happy Eyeballs、DNS 缓存与 `https://` 代理；SOCKS 分片与 TLS；macOS 信任设置（akio、akio-http、akio-ws、akio-socks、akio-tls）

ADR-059（docs/adr/059-client-cookies-happy-eyeballs-proxy-tls.zh-CN.md），只有新增：

- `akio_http::cookie::CookieJar` 与 `Client::with_cookies`：RFC 6265 cookie，采用 RFC 6265bis 规则
  （Domain 与公共后缀：单标签与 IP 总是算，完整列表经 `CookieJar::public_suffixes` 接入；Path；
  Secure、`__Secure-` / `__Host-`；HttpOnly；离开第一个站点的重定向链上的 SameSite；Max-Age /
  Expires，最多 400 天），有上限（`CookieLimits`：4096 字节、每个域 50 个、总共 3000 个，最久未用的
  先淘汰），对重定向链的每一跳生效。不挂容器时不生效。
- `akio::dns`：有上限的应答缓存（`CacheConfig`：`getaddrinfo` 不给 TTL，因此用固定的 30 秒，1024 个
  名字，默认不缓存失败；`set_cache`、`clear_cache`）与共享的进行中查询；Happy Eyeballs v2
  （`HappyEyeballs`，RFC 8305：协议族交替，每 250 毫秒或失败后立即发起一次尝试，落败的连接在发送前
  关闭），在一个有上限的竞速线程上进行，胜者交给 engine。HTTP/1 客户端（`ClientOptions::happy_eyeballs`）、
  WebSocket 客户端（`DialOptions::happy_eyeballs`）与新增的 `H2Client::connect(engine, host, port, ...)`
  都这样竞速。
- HTTP 与 WebSocket 客户端及 `Proxy::from_env` 支持 `https://` 代理 URL（到代理的 TLS，按名字校验其
  证书；`https://` / `wss://` 目标为 TLS 套 TLS）。
- akio-socks：`SocksClient::tls`（engine 方法经 TLS 连接代理），分片发送 UDP 数据报
  （`UdpAssociation::send_fragmented`、`BlockingUdp::send_fragmented`，以及服务端需显式开启的
  `Socks::udp_fragment_size`）；客户端的 UDP 关联在代理某个地址不可达时改试下一个地址。
- macOS 上的 `RootCerts::system()` 应用用户、管理员与系统的信任设置（`security
  trust-settings-export`）：被标记为不信任的 CA 被去掉，在 System 或登录钥匙串中被标记为信任的 CA
  成为根证书，System 钥匙串中未被信任的证书不再算根证书。
- fuzz 目标 `cookie_parse` 与 `tls_trust_plist`。未做：PAC、Windows 证书库、GSSAPI。

### 新增：完整的 QPACK 编码器与 HTTP/3 客户端流式响应（akio-h3、akio-quic）

ADR-061（docs/adr/061-qpack-encoder-h3-streamed-responses.zh-CN.md），只有新增（默认值不变：编码器
仍关闭，`qpack_encoder_capacity: 0`）：

- QPACK 编码器（RFC 9204），设置 `qpack_encoder_capacity` 后：插入使用静态或动态名称引用或字面名称，
  只插入出现过两次的字段（从不插入路径、日期、长度、校验器、范围、凭据或 cookie）；对即将被驱逐且被引用
  的条目使用 Duplicate；字面字段行使用动态名称引用；用 post-base 索引引用同一段插入的条目；引用未确认
  条目的段只在对端 `SETTINGS_QPACK_BLOCKED_STREAMS`（现从其 SETTINGS 读取，最多 64）之内；只驱逐已确认
  且未被引用的条目；Section Acknowledgement、Stream Cancellation 与 Insert Count Increment 处理同前。
- `H3Client::open(method, path, headers, on_event) -> H3Upload`：流式响应在连接的 I/O 线程上以
  `H3Event::{Head, Data, Trailers, End, Error}` 报告（不缓冲，不受 `max_body_bytes` 限制），请求体通过
  返回的 `H3Upload` 写入（上传与下载可同时进行）。`H3Upload::hold_reads(bool)` 暂停与恢复读取响应，
  由 QUIC 流量控制让服务器停下；`H3Upload::cancel()` 放弃请求。`request_timeout` 只作用到响应头。
- `akio_quic::Connection::hold_reads(id, bool)`：暂停交付一个流的数据；暂停期间数据留在接收缓冲区，
  恢复前不扩大该流的窗口。
- 服务器推送仍不做（浏览器已放弃，见 ADR-061）。
- 测试：针对每条编码器规则的单元测试；新 fuzz 目标 `qpack_encoder`（我方编码器对我方解码器，链路延迟并
  拆分编码器流、延迟确认、取消流）；`tools/interop/h3/nghttp3-qpack.py`（libnghttp3 的 QPACK 解码器，即
  curl 所用的那个，通过新的 `qpack-pipe` 示例检验我方编码器：线上的 curl、quic-go 与 fib 都通告解码器表
  为 0）；流式响应的端到端测试。
- `quic-bench h3`（gpu51，对 main b22519ae 两次同轮 A/B，各 7 轮交替）：默认配置（编码器关闭）持平，两次分别为 0.997 倍和 1.001 倍（14 轮合计 0.999 倍，86.39 万 vs 86.48 万请求/秒；客户端请求路径只多了一次流式响应检查）；两端编码器都开启时为旧编码器同样开启时的 0.991 倍（72.21 万 vs 72.89 万），即默认配置的 0.833 倍（旧编码器为 0.839 倍），因此编码器默认仍关闭。

### 新增：异步 0-RTT 防重放存储、可轮换的会话票据密钥、BoGo（akio-tls、akio-core、akio-quic）

ADR-062（docs/adr/062-tls-async-anti-replay-ticket-rotation-bogo.zh-CN.md），只有新增（默认配置行为不变）：

- `AsyncAntiReplayStore` / `ReplayCheck` 与 `ServerConfigBuilder::async_anti_replay_store`：远程存储（Redis
  之类）的应答不再阻塞 I/O 线程。需要检查的 0-RTT ClientHello 挂起其握手（其间到达的字节暂存，有上限），
  存储在任意线程调用 `ReplayCheck::complete` 后在其 I/O 线程上继续；`ServerConfigBuilder::anti_replay_timeout`
  （1 秒）超时未应答则拒绝早期数据（失败即关闭，握手以 1-RTT 恢复继续）。TCP 与 QUIC 均支持。
- akio-core：`Transport::set_waker`（带默认实现）与 `TransportWaker`，让等待对端以外事件的传输层可以请其 I/O
  线程再次轮询。
- `TicketKeys` 与 `ServerConfigBuilder::session_ticket_keys`：可轮换的会话票据密钥，一把负责封装，此前最多三把
  （`MAX_TICKET_KEYS`）仍能解开各自的票据；由应用轮换（`rotate`、`set`），或按周期从服务器共享的密钥派生
  （`TicketKeys::derived`：共享票据的服务器同步轮换），或按周期随机生成（`TicketKeys::random`）。定时密钥把
  票据声明的有效期限制在一个周期内。
- `status_request_v2`（RFC 6961）：从不发送，收到时忽略（决定与理由见 ADR）。OCSP 验证此前已完成（ADR-038、
  ADR-049）；已更正 DEV-PLAN。
- BoGo：shim（`crates/akio-tls/examples/bogo-shim.rs`）与 `tools/interop/tls/bogo.sh` 以固定提交运行 BoringSSL 的测试运行器，配置为 `tools/interop/tls/bogo_config.json`（禁用的领域与已知失败，逐条写明原因）：8,110 个测试中 882 个通过，没有意外失败，1,122 个未实现，6,106 个被禁用。

### 修复（akio-media）

- RTMP 拉流：`RtmpClient::is_closed` 为真之后（或 `close`、丢弃句柄返回之后），hub 路径即已释放；此前已连接的拉流要等连接关闭完成才释放，立即再拉同一路径可能得到 `HubError::StreamBusy`。会话现在通过 `Arc` 共享 publisher；gpu51 上同一轮 A/B（`quiet.sh`，固定单核，向拉流会话灌入示例 FLV 的 282,001 条消息）为 47.17 ms，修改前 47.24 ms（0.999 倍）。

### 修复（akio-tls）

- 由 BoGo 发现：不支持 TLS 1.3 的服务端不再拒绝 TLS_FALLBACK_SCSV（RFC 7507）；带 supported_groups 而没有 key_share 的 ClientHello 得到 `missing_extension` 而不是 HelloRetryRequest（RFC 8446 §9.2）；TLS 1.2 服务端确认 server_name（RFC 6066 §3）；超过 2^14 + 1 字节的 TLS 1.3 带填充明文以 `record_overflow` 拒绝（RFC 8446 §5.4）；TLS 1.2 客户端拒绝非空的 server_name 确认，未请求的 TLS 1.3 server_name 确认为 `unsupported_extension`；对端叶证书的 keyUsage 不含 digitalSignature 时为 `bad_certificate`（RFC 8446 §4.4.2.2）；未请求的 CertificateEntry 扩展为 `unsupported_extension`（RFC 8446 §4.4.2）；格式错误的 TLS 1.3 pre_shared_key 不再导致 TLS 1.2 握手失败；不向不支持 psk_dhe_ke 的客户端发送票据（RFC 8446 §4.2.9）；我方下一次发送应用数据之前的多个 update_requested KeyUpdate 只回应一次（RFC 8446 §4.6.3）。

### 新增：跨进程 BPF 分流、prefork 重载时的 listener 迁移与 AF_XDP（akio-ebpf、akio-prefork、akio-dpdk）

ADR-063（docs/adr/063-shared-steering-migration-af-xdp.zh-CN.md），只有新增（不显式开启则一切不变）：

- `akio_ebpf::SharedSteering`：一个固定在 bpffs 中、由多个进程的 `SO_REUSEPORT` socket 共用的
  `SK_REUSEPORT` 程序、socket 数组与 Maglev 表。接口有 `create`（所有者，drop 时删除 pin）、`open`、
  `at(first, count)` 和 `join(fds)`，`join` 填入本进程的槽位。支持按 CPU 或哈希分流，哈希与表都和
  `attach_reuseport` 相同。在 Linux 5.14+ 上程序以 `BPF_SK_REUSEPORT_SELECT_OR_MIGRATE` 加载
  （`migrates()`）：无论 `net.ipv4.tcp_migrate_req` 如何设置，关闭中的 listener 的 accept 队列与半连接
  都会迁移到其槽位当前的 socket。另有 `SteerInfo::{shared, migrate}`、
  `Probe::{reuseport_migrate, af_xdp}` 和门面中的 `EbpfConfig::shared`。
- `Prefork::bpf_steering(BpfSteering { steering, threads, dir, strict })`（`ListenMode::ReusePort`，
  Linux）：supervisor 为每个地址固定一组（`workers * threads` 个槽位），每个 worker 的 `listener(i)`
  加入自己的槽位。重启或重载后的 worker 接管自己的槽位，因此重载时新 worker 一构建完成就接过旧 worker
  的那份流量，旧 listener 关闭时仍在排队的连接会迁移过去。没有特权或 bpffs 时 worker 照旧使用内核哈希
  （设置 `strict` 则失败）。无法迁移的 `ReusePort` 重载会记录警告。另有 `Supervisor::bpf_steering`、
  `DEFAULT_BPF_DIR`。
- `akio_dpdk::Device::AfXdp(AfXdpConfig)`：AF_XDP socket 作为用户态协议栈的一种链路，与 TAP、
  AF_PACKET 并列，不需要 DPDK。每个队列一个 socket 和一个 I/O 线程，每个 socket 一块 UMEM，四个环由该
  线程轮询，另有一个手工汇编的 XDP 程序把每个队列重定向到对应的 socket。驱动支持时零拷贝，否则拷贝
  模式（`ZeroCopy`）；先 native，否则 generic XDP（`XdpMode`，重新导出）。默认 MAC 取接口自己的。
- 测试只使用 veth 对与网络命名空间：共享槽位、accept 队列与半连接的迁移、多进程分流，以及在持续建连
  下的重载与先停止后杀死的 worker（没有丢失，accept 计数吻合），外加 AF_XDP 的内核对端测试（native、
  generic、IPv6、两个队列）。降级路径在去掉 capability 后测试。`tools/bench/afxdp.sh` 与示例
  `link-bench` 对比 AF_XDP 与 AF_PACKET（docs/BENCHMARKS.zh-CN.md）。

### 新增：HTTP/2 上的 WebSocket（RFC 8441，akio-http）

ADR-060（docs/adr/060-h2-websocket.zh-CN.md），仅新增：

- 服务端：HTTP/2 服务端宣告 `SETTINGS_ENABLE_CONNECT_PROTOCOL` 并接受 extended CONNECT（`:protocol`，
  同时带 `:scheme`、`:path` 和 `:authority`；畸形请求以 `PROTOCOL_ERROR` 重置）。
  `Context::upgrade_websocket` 在 HTTP/2 上像在 HTTP/3 上一样接受 `:protocol websocket`（版本 13、
  origin 策略、子协议、`permessage-deflate`，应答 `200`），由 `Router` 的 GET 路由应答，所以一个
  `.get("/ws", ...)` 同时服务 HTTP/1.1、HTTP/2 和 HTTP/3 上的 WebSocket。
  `H2Config::enable_connect_protocol`（默认开启）可将其关闭。
- 客户端：`H2Client::websocket(url, &H2WsOptions, handler, done)` 与 `websocket_blocking` 在客户端
  连接的一条流上打开 WebSocket，与其请求并存；它们会先等待服务端的 SETTINGS。新增 `H2WsOptions`（config、
  deflate 提议、子协议、origin、额外头、关闭超时、`timeout` 10 秒、`max_queued_bytes` 8 MiB），以及表示
  被拒绝的 `ClientError::Status(u16)`。
- 每个 WebSocket 受其流和连接的流量控制约束；超过 `max_pending_bytes`（服务端每流；每连接为
  `max_conn_pending_bytes`）或 `max_queued_bytes`（客户端）后发送返回 `Overloaded`。close 帧结束我方
  这一半流，对端的 END_STREAM 结束它那一半；`RST_STREAM` 和连接丢失是无握手关闭（1006）；优雅关闭以
  1001 关闭 WebSocket。对端在我方结束后 5 秒内不结束它那一半，或在客户端关闭超时内不应答客户端的关闭，
  流被重置（`CANCEL`）。
- 与 Go 的 HTTP/2 在 h2c 和 TLS 上双向互通（`tools/interop/h2ws/run.sh`：net/http 服务端，
  golang.org/x/net/http2 客户端），并与无头 Chrome 互通：它在所加载页面的 HTTP/2 连接上打开 WebSocket。新增 fuzz 目标 `h2_websocket`；`h2_server` 增加 extended CONNECT 种子。
- 性能：不带 `:protocol` 的请求走与之前相同的分支。gpu51 上对 `b22519ae` 的同轮 A/B（`quiet.sh` 下
  交错 7 轮，epoll）：h2c 64 × 16 逐轮比值中位数 0.991，h2c 16 × 128 为 1.004，都在各轮波动
  （±10–36%）之内；见 docs/BENCHMARKS.zh-CN.md。gpu51 上 fuzz：`h2_server` 480 万次、
  `h2_websocket` 230 万次（各 10 分钟），无崩溃。

### 新增：gRPC 与 TLS 上的 OTLP、OTLP 日志、span 事件与链接、exemplar、导出重试（akio-export、akio-log、akio-core、akio-http）

ADR-064（docs/adr/064-otlp-grpc-tls-logs-events-exemplars.zh-CN.md），API 只有新增：

- akio-export：`ExporterBuilder::otlp_grpc` / `otlp_grpc_with(endpoint, metadata)` 用 akio-grpc 的客户端经
  OTLP/gRPC 导出（私有 engine，一个客户端 I/O 线程，首次推送时启动）。gRPC 和 HTTP 的 `https://` 端点经 akio-tls
  连接：系统根证书或 `tls_roots(RootCerts)`，`tls_client_cert(chain, key)` 用于双向 TLS，`tls_server_name`。
- akio-export：`logs(level)` 安装一个 akio-log logger，记录作为 OTLP `LogRecord` 发出（`/v1/logs` 或
  `LogsService/Export`）：body、严重级别、键值、`code.file.path` / `code.line.number`，以及记录所在处当前 span 的
  trace id 和 span id。`forward_logs(logger, level)` 继续供给另一个 logger；`log_queue(max, batch)` 限定队列
  （默认 4096 / 512）；导出器自身线程上的记录不导出。
- akio-log：span 事件与链接：`SpanEvent`、`SpanLink`、`Span::add_event` / `push_event` / `add_link`、
  `SpanBuilder::link`，每个 span 各最多 `MAX_EVENTS` / `MAX_LINKS`（128）个，超出计入
  `SpanData::dropped_events` / `dropped_links`；经 OTLP 导出。
- akio-core：exemplar：`Exemplar`、`ExemplarReservoir`、`ExemplarHistogram`、
  `Registry::histogram_with_exemplars`、`HistogramSnapshot::exemplars` / `with_exemplars`。akio-http：
  `HttpMetrics::with_exemplars()` 在延迟直方图上保留请求 span 的 id。经 OTLP 导出（Prometheus 文本格式中没有）。
- akio-export：`ExportStats` 新增 `otlp_logs_ok` / `otlp_logs_failed`、`otlp_retried`、`metric_points_rejected`、
  `spans_rejected`、`logs_exported` / `logs_dropped` / `logs_rejected` / `logs_queued`；统计收集器新增相应的
  `akio_export_*` 序列。

### 变更：akio-export 重试失败的推送

- 可重试的失败（连不上、超时、HTTP 429 / 502 / 503 / 504、gRPC `UNAVAILABLE` 及其他可重试状态码）让 collector 进入
  退避（`retry(initial, max, max_elapsed)`，默认 1 秒到 30 秒并带抖动，或按 `Retry-After`），并保留每种信号失败的那
  一批直到它存在了 `max_elapsed`（默认 5 分钟），不再直接丢弃；退避结束时用新快照推送指标。
  `retry(.., .., Duration::ZERO)` 恢复以前的丢弃行为。其他失败仍丢弃这一批。partial success 会被计数。
- `flush()` 遇到第一个可重试的失败即停止（剩下的留在队列中）；`spans_queued` 包含等待重试的那一批。
- 接受 `https://` 端点（以前报错）。

### 新增：WebRTC 对端中 RTCP 走独立 ICE 组件、XR 接收块与 ULPFEC 保护级别（akio-webrtc）

ADR-058（docs/adr/058-webrtc-rtcp-components-xr-ulpfec-levels.zh-CN.md），只有新增（默认对端的 SDP
与行为不变）：

- 不复用 RTCP 的流（RFC 5761，使用 ADR-055 的 ICE 组件）：`Endpoint::bind_rtcp` 绑定第二个套接字，
  其主机候选是 ICE 组件 2（`Endpoint::rtcp_addr`）。之后不带 `a=rtcp-mux` 的 offer（SIP 终端、较老的
  RTP 栈）以 `a=rtcp` 应答，RTCP 走组件 2；带它的 offer（浏览器、pion）照旧。
  `RtcConfig::set_rtcp_mux_policy`（默认 `RtcpMuxPolicy::Require`，另有 `Negotiate`、`Off`）决定我方
  offer 的写法。DTLS-SRTP 每个组件各握手一次（RFC 5764 §4.1：SRTCP 用组件 2 的密钥），SDES-SRTP 两个
  组件都用 SDP 中的密钥；两个组件都就绪才算连接。这种会话只有一个媒体段、没有数据通道（无 rtcp-mux 就
  没有 BUNDLE）；组件 2 只有主机与 peer-reflexive 候选；`RtcServer` 没有组件 2。
- `RtcConfig::enable_rtcp_xr_blocks(XrBlocks)`：关于接收流的 RTCP XR 丢包 RLE、重复 RLE、包接收时间
  与 VoIP 指标（RFC 3611，`a=rtcp-xr:pkt-loss-rle pkt-dup-rle pkt-rcpt-times voip-metrics`，双方都
  列出才发送；VoIP 指标仅音频），每秒由接收日志生成一次，抽稀到一个数据报内；收到的块产生
  `XrReceipts` / `VoipMetrics` 事件并累计到统计中。
- `RtcConfig::set_ulpfec_level0(Some(l0))`：发送视频时使用带保护级别的 ULPFEC（RFC 5109 §5），只用于能
  读级别的接收方（本栈；Chrome 只读级别 0）。默认关闭。
- CNAME 改为 RFC 7022 的随机 CNAME（`akio_rtp::random_cname`），每个对端连接新生成；收到的 SDES 项以
  类型化形式报告（`SourceDescription` 事件）；`PeerStats` 指明 RTCP 是否复用。
- 模糊测试：`webrtc_sdp` 还会以带组件 2 候选、全部 XR 块与 ULPFEC 级别的配置运行；新增两个不复用 RTCP
  的种子。互通：pion 既没有非复用策略也没有 ICE 多组件，因此不复用 RTCP 的检查在 `Endpoint` 之间进行；
  浏览器与 pion 脚本看到的 SDP 不变。

### 新增：每个 ICE 数据流支持多个组件（akio-ice）

ADR-055（docs/adr/055-ice-components.zh-CN.md），只有新增（单组件代理的行为不变）：

- `IceConfig::components`（默认 1）：代理（full 或 lite）可处理多组件数据流（RFC 8445），例如不使用
  rtcp-mux、各用各的端口的 RTP（组件 1）与 RTCP（组件 2）。`Candidate::with_component(n)` 生成组件
  `n` 的本地候选（优先级随之改变，foundation 不变）；远端候选照旧带着自己的组件号。
- 所有组件共用一个检查列表，采用 RFC 8445 §6.1.2.6 的初始状态（每个 foundation 中组件号最小的候选对
  为 Waiting、其余为 Frozen；候选以其他顺序 trickle 进来时也如此）并跨组件解冻；提名（常规、激进、
  重新提名）、选定、同意新鲜度以及 lite 代理的状态都按组件进行；ICE 重启覆盖所有组件，每个组件在
  新一代为它提名之前保留原选定候选对。每个组件都有选定候选对后状态才为 `Connected` / `Completed`，
  任一组件同意失效时为 `Disconnected`，某个组件再也无法选定时为 `Failed`。
- `IceEvent::ComponentSelectedPair { component, local, remote }`、
  `IceAgent::{components, selected_pair_of, send_pair_of}`；`SelectedPair`、`selected_pair()` 与
  `send_pair()` 仍是组件 1 的。
- 互通：`tests/libnice.rs` 与 `tools/interop/ice/run.sh` 用两个组件与 libnice 0.1.21 互通五种组合
  （libnice 控制方分别用激进提名与常规提名、受控、lite；akio-ice lite）。`ice_stun` 模糊测试目标也
  驱动双组件代理。akio-webrtc 仍在组件 1 上复用 RTP 与 RTCP；在那里支持不带 rtcp-mux 的数据流是后续
  工作。

### 新增：ULPFEC 保护级别、由收包生成 XR 块、类型化 SDES 项（akio-rtp）

ADR-053（docs/adr/053-ulpfec-levels-xr-receipts-sdes-items.zh-CN.md）：

- **ULPFEC 级别**（RFC 5109 §7.4，任意多个）：`FecHeader::ulp_levels` / `write_level`；
  `FecEncoder::encode_ulp` 按显式级别构造 FEC 包并检查 §7.4 的规则；`FecEncoder::set_ulp_level0(Some(l0))`
  用交织的 FEC 包保护每个包的前 `l0` 字节、全组其余部分保护一次（每组丢一个包时仍能完整恢复，修复字节
  约为 `m * l0 + longest - l0` 而不是 `m * longest`）。解码器以任意顺序逐个区间重建包，完整后才返回
  （`FecDecoder::partially_recovered` 统计其余的包）。与 RFC 5109 §10.2 示例逐字节一致（M 恢复位按
  勘误 3461）。
- **由收包生成 XR 块**（RFC 3611 §4.1-4.3）：`ReceiptLog` 生成丢包 RLE、重复 RLE 与包接收时间块（支持
  稀疏化；接收时间采用 RTP 时钟），`RecvStream::{enable_receipt_log, receipt_blocks}` 用流的收包喂给它；
  `RleReport::{encode, decode, reported_seqs}` 复现 §4.1 的示例。与 pion/rtcp v1.2.20 逐字节一致（其写出器
  在块数为奇数时漏掉空块，我们会补上）。
- **VoIP 指标**（§4.7）：`BurstLossModel::report` 配合 `VoipQuality`（往返与端系统时延、信号 / 噪声电平、
  RERL、应用提供的 R 因子与 MOS，未提供或超出范围时发送 127、PLC、抖动缓冲）；`pcm_level_dbm0`。
- **SDES 项**：`SdesItem`（文本项，为每个已注册类型 CNAME .. MID 提供常量；带前缀与值的 PRIV）转换
  `Rtcp::SourceDescription` 中的二元组；`random_cname`（RFC 7022）。大于 127 的 PRIV 前缀长度现在能在
  解析后保留（以前变成 U+FFFD）；文本与 BYE 原因在字符边界处截断到 255 字节。与 pion/rtcp v1.2.20 逐字节
  一致。
- API 均为新增，只有 `FecHeader` 的新公有字段 `ulp_levels` 除外（akio-rtp 属内部层级）。`rtp_rtcp` 与
  `rtp_fec` 模糊测试目标覆盖以上全部（gpu51 上各 16 分钟：`rtp_rtcp` 290 万次、`rtp_fec` 159 万次，代码中没有发现问题；更早的一次 `rtp_rtcp` 运行发现的是目标自身过严的检查（RLE 块在块的区间结束前就结束），已作为回归输入保留）。
- 未做：接入 akio-webrtc（XR 接收 / VoIP 块、ULPFEC 级别、随机 CNAME）；不交出部分恢复的包；不估算 R 因子
  / MOS。

### 新增：DTLS 上的 TURN、IPv6 上的 mDNS 与 SDES-SRTP（akio-turn、akio-webrtc、akio）

ADR-054（docs/adr/054-turn-dtls-mdns-ipv6-sdes.zh-CN.md）：

- `TurnServer::dtls(&tls::ServerConfig)`：UDP 监听器上的 DTLS TURN（RFC 7350），使用 TLS 监听器的证书：
  无状态 cookie，DTLS 1.3 可回退到 DTLS 1.2，每条记录一条 STUN / ChannelData 消息，分配随 DTLS 关联存在
  （close_notify、致命告警、空闲超时或同一地址的新握手都会释放它）；`TurnServer::dtls_relay_of`。
  akio-turn 现在依赖 akio-dtls。
- `RelayServer::dtls` 与 `turns:host[:port]?transport=udp` URL（不再报错）：`Endpoint` 在自己 UDP 套接字
  上的 DTLS 关联中分配，服务器证书按 TLS 客户端配置的根证书校验；得到 UDP relay 候选及 server-reflexive
  候选；关联丢失后重新分配。
- IPv6 上的 mDNS：`Endpoint::resolve_mdns` 增加一个 `[::]:5353` 套接字，在每个有链路本地地址的接口上加入
  `ff02::fb`，按接口查询，在查询所来的链路上应答；远端链路本地地址保留其接口（SDP 不携带作用域 ID）。
  IPv4 行为不变；没有 IPv6 的主机只跑 IPv4。
- `akio`：`Engine::bind_udp_multicast_on(group, interfaces, acceptor)` 在列出的每个接口索引上加入 IPv6
  组播组（0 为默认接口；拒绝加入的接口被跳过）。IPv4 组只接受 `&[0]`（否则 `InvalidInput`）。
  `bind_udp_multicast` 即 `bind_udp_multicast_on(group, &[0], ..)`，行为不变。
- `RtcConfig::enable_sdes_srtp`（默认关闭）：面向 SIP 网关的 SDES-SRTP（RFC 4568）：offer 为 `RTP/SAVPF`，
  每个套件一行 `a=crypto`（AEAD-AES-256/128-GCM、AES-256/128-CM-HMAC-SHA1-80、AES-128-CM-HMAC-SHA1-32），
  并应答 SDES offer；SRTP 密钥取自 SDP，没有 DTLS，没有数据通道；不支持 MKI 与会话参数。DTLS-SRTP offer
  仍以 DTLS-SRTP 应答：浏览器永远看不到 `a=crypto`。
- 模糊测试：新目标 `turn_dtls`；`webrtc_sdp` 试用 SDES 配置。
- 互通：`tools/interop/webrtc/turn-dtls.sh`（Docker 中的 coturn 4.6）：`turnutils_uclient -S` 对 akio-turn
  的 DTLS 监听器，akio_turn 客户端与两个经中继的 `Endpoint` 对 coturn 的 DTLS 监听器（协商为 DTLS 1.2）。

### 新增：SRTP 的 AES-f8 与 SEED（akio-srtp），akio-crypto 的 SEED

ADR-052（docs/adr/052-srtp-f8-seed.zh-CN.md），仅新增：

- **akio-crypto**：`seed` 模块，包含 `Seed`（RFC 4269：分组加解密、CTR）、`SeedGcm`（SP 800-38D，
  完整或截短的标签）与 `SeedCcm`（RFC 3610）。常数时间且不查表：S 盒由固定切片 AES 的 Boyar-Peralta
  求逆电路经域同构再加仿射变换得到（对每个输入都与 RFC 4269 的表比对），G 函数在 16 个字上位切片
  （ECB / CTR / GCM 同时处理 16 个分组），单个分组与 CCM 的 CBC-MAC 走单字路径；没有硬件路径。
  ct-dudect 新增目标 `seed-key` 与 `seed-block`。
- **akio-srtp**：`Profile::{AesF8HmacSha1_80, AesF8HmacSha1_32}`（AES-f8，RFC 3711 §4.1.2；SDES 名称
  `F8_128_HMAC_SHA1_80/32`）与 `Profile::{SeedCtrHmacSha1_80, SeedCcm80, SeedGcm96}`（RFC 5669，
  SEED-CTR PRF；`SEED_CTR_128_HMAC_SHA1_80`、`SEED_128_CCM_80`、`SEED_128_GCM_96`），与其他配置一样
  支持 MKI、密钥派生率、RFC 6904 头部扩展加密与 cryptex。`Profile::ALL` 列出 15 种；`is_aead` 对
  SEED-CCM / SEED-GCM 为真；新增 `Profile::session_salt_len`（AEAD 为 12；SEED AEAD 的主盐仍为 14
  字节）。它们没有 DTLS-SRTP 编号，因此 `akio-webrtc` 不协商它们（那里没有实现 SDES）。
- 验证：RFC 3711 B.1、RFC 4269 附录 B、RFC 5669 A.1-A.3（A.1 的标签是对不含 ROC 的明文计算的 HMAC，
  因此只使用其密钥流）、RFC 3610（用 AES 验证 CCM 构造）、OpenSSL `seed-ecb`，以及一个独立的 Python
  实现（基于 pyca/cryptography 的 `testdata/f8_seed.py`）：libsrtp 交叉验证的 25 组用例 / 115 个包在
  五种配置下双向逐字节一致。
- 基准（gpu51，`quiet.sh`，CPU 2，1200 字节载荷，protect）：AES-f8 2.26 µs（AES-128-CM 1.18 µs）、
  SEED-CTR 18.3 µs（66 MB/s）、SEED-GCM 20.4 µs、SEED-CCM 98 µs（12 MB/s）；160 字节：354 ns、3.6、
  3.9 与 16.1 µs。原有配置对比 main aca9e988（三轮交替）：AES-CM 与 160 字节 AES-GCM 在 ±1.6% 以内，
  1200 字节 AES-GCM 单独测量时持平（在完整用例序列中 protect +1.5-2.2%）；A/B 途中发现的两处 AES-GCM
  回退（+3% 与 +2.4%）已消除（ADR-052）。

### 变更：更快的 brotli 解码（akio-brotli）

公共 API 不变，输出不变（见 docs/BENCHMARKS.zh-CN.md 的 “Brotli 与 Zstandard”）。在
`tools/codec-bench brotli` 的 HTTP 负载上解码用时为 libbrotli 1.2.1 的 1.08–1.34 倍（之前 1.42–1.73
倍），在 Silesia 上为 1.04–1.32 倍（之前 1.13–1.56 倍）。

- 命令循环的状态（位读取器、输出、输出位置、最近的距离）放在局部变量里，元块末尾、输出上限与窗口
  余量合并为每次写入一次比较；距离上下文与短距离码查表得到，根表大小固定。
- 前缀码表在读码长时就收集信息再构建，不再遍历没有码的符号，码长码改用 32 项的表：解码一条
  2.7 KB 证书链时建表曾占 40%。
- 周期小于 16、不超过 32 字节的复制以 8 字节为块进行。
- 输出只提前清零到元块末尾，因此在很大的上限下解码小输出时不再先清零 128 KiB（2.7 KB 证书链、
  16 MiB 上限：266 → 370 MB/s）。
- `tools/codec-bench`：`BENCH_BR_LIMIT=N` 以 `N` 而非精确大小作为输出上限解码。

### 新增：WebRTC peer 默认 DTLS 1.3、cryptex、加密头部扩展、Opus RED 与 simulcast 线路上的 FEC（akio-webrtc）

ADR-048（docs/adr/048-webrtc-dtls13-cryptex-opus-red-simulcast-fec.zh-CN.md）：

- **变更**：peer 默认提供 DTLS 1.3（RFC 9147）并可回退到 DTLS 1.2（`RtcConfig::enable_dtls13`，设为
  `false` 则只用 DTLS 1.2）。SDP 不变。Chrome 157 在两种 DTLS 角色下都协商 DTLS 1.3；对 pion 等 DTLS
  1.2 对端以 DTLS 1.2 应答（两种角色均已验证）。
- `RtcConfig::enable_cryptex`：提供并接受 `a=cryptex`（RFC 9335）；双方都声明后，发送的 RTP 的头部扩展
  与 CSRC 被加密。已与 Chrome 157 的 `rtpHeaderEncryptionPolicy: "require"`（需要
  `--enable-experimental-web-platform-features`）双向验证。
- `RtcConfig::enable_encrypted_header_extensions`：为音频电平、MID、RID、修复 RID、视频方向与播放延迟
  在空闲的单字节 ID 上提供 RFC 6904 加密扩展变体（`urn:ietf:params:rtp-hdrext:encrypt`），并在 answer
  中采用。没有浏览器提供它们。SRTP MKI 不进入 WebRTC：DTLS-SRTP 没有对应的 SDP，浏览器也不使用。
- `RtcConfig::enable_opus_red(Option<u8>)`：Opus RED（`red/48000/2`，负载类型 63）排在 Opus 之前，
  这正是让 libwebrtc 发送它的条件；收到的冗余代替丢失的包（重复的丢弃），发送的 Opus 携带至多两个先前
  的包。双向 10 % 丢包下 Chrome 157 隐藏的音频从 20 % 降到 2-3 %。
- simulcast 线路上的 ULPFEC（`FecMechanism::Ulpfec`）：每个编码有自己的 FEC 编码器、丢包估计与速率，
  RED 与 ULPFEC 在该编码的 SSRC 上并带其 RID，与 Chrome 的发送方式一致；收到的 simulcast 按层修复（每个
  peer 至多 8 个 FEC 解码器）。simulcast 线路不使用 FlexFEC（基于 RID 的 simulcast 不声明 FEC 流）。
- 统计事件报告 DTLS 版本、以 cryptex 收到的包数与由 RED 恢复的包数。
- 互通：`tools/interop/webrtc/browser.sh`（两种角色的 DTLS 1.3、双向 cryptex、我方带按编码 ULPFEC 的
  simulcast 线路经过 5 % 丢包且无 NACK：Chrome 全部解码，没有 FEC 时几乎解不出）、`fec.sh`（丢包下的
  Opus RED、Chrome 的按层 ULPFEC）、`run.sh`（pion 回退到 DTLS 1.2）、Firefox 158 下的 DTLS 1.3
  （两种 DTLS 角色）。`webrtc-interop` 示例新增 `AKIO_INTEROP_*` 开关，并可让 SFU 经过有损代理。
- 基准（gpu51 与 main 436b47e7 同轮 A/B，`quiet.sh`，CPU 2-9，进程内 peer，双方均为 DTLS 1.2，取六组安静轮次的中位数：每秒建立的 peer 连接 0.990x，4000 字节 VP8 帧媒体 0.995x（752 对 756 MB/s），120 字节帧 0.993x：无回退。新默认的 DTLS 1.3 握手比 DTLS 1.2 多约 5 % CPU；媒体吞吐不变，开启 cryptex 时也一样）。

### 新增：P-521、RSA-PSS 密钥与 TLS 1.3 客户端的 OCSP 响应（akio-crypto、akio-x509、akio-tls）

ADR-049（docs/adr/049-p521-rsa-pss-keys-client-ocsp.zh-CN.md），只增不改：

- **akio-crypto**：`p521`（NIST P-521 上的 ECDH 与 ECDSA，API 同 `p256` / `p384`，标量 66 字节，默认
  SHA-512，RFC 6979 nonce；基于独立的 `2⁵²¹ - 1` 域与完备公式的可移植常量时间代码；ct-dudect 目标
  `p521-ecdh`、`p521-keygen`、`p521-sign`）；`pkey::PublicKey::{P521, RsaPss}`、
  `pkey::PrivateKey::{P521, RsaPss}` 与 `pkey::PssParams`，用于带或不带参数的 `id-RSASSA-PSS` 密钥
  （RFC 4055），它们只在参数范围内做 RSA-PSS 签名与验签；`der::oid::SECP521R1`。Wycheproof P-521
  ECDSA / ECDH 与 RFC 6979 A.2.7 向量，OpenSSL 生成的 PSS 密钥。
- **akio-x509**：P-521 与 RSA-PSS 密钥的证书可以解析、验证与签发（`tests/data/pss-p521` 中为 OpenSSL
  生成的证书链）。
- **akio-tls**：组 secp521r1（排在最后）、`ecdsa_secp521r1_sha512` 与 `rsa_pss_pss_sha256/384/512`
  （服务端与客户端证书，TLS 1.3 与 1.2）；`ServerConfigBuilder::client_ocsp_policy` 要求 TLS 1.3 客户端
  随证书发送 OCSP 响应并校验（ADR-038 的策略；硬失败时拒绝 TLS 1.2 客户端证书），
  `ClientConfigBuilder::client_cert_ocsp_response` 在被要求时发送，服务端的 `TlsInfo::ocsp_response`
  保存它。与 OpenSSL、Go 互通（`tools/interop/tls/run.sh`）。`status_request_v2` 仍不实现（仅限
  TLS 1.2，已过时）。
- 默认 ClientHello 列出 secp521r1（多 2 字节）；默认握手的其他部分不变。

### 新增：估计器中的带宽探测（akio-rtp、akio-webrtc）

ADR-050（docs/adr/050-bwe-probing.zh-CN.md）。`akio_rtp::BandwidthEstimator` 像 libwebrtc 一样
探测路径，视频的爬升从数十秒缩短到不到一秒：

- **akio-rtp**：以起始速率的 3 倍和 6 倍发送探测簇（至少 15 ms / 5 个包，按目标速率控制节奏），
  结果跟得上时翻倍继续；受应用限制时（`application_limited()`）每 5 s 一次；估计值大幅下降之后；
  `on_network_change(now)` 之后从头开始。`poll_probe(now)` / `probe_timeout()` / `on_probe_sent`
  / `cancel_probes` 驱动发送，`TwccSender::on_sent_probe` 与 `CcfbSender::on_sent_probe` 标记探测包，
  `PacketResult::probe` 带回簇 id，测得的送达速率提升基于时延与丢包的速率。`SendStream::padding`
  构造探测包（最近媒体的 RTX 副本或填充包）。默认开启；`with_probing(false)` 保持以前的行为。
  **破坏性变更**（内部层级）：`PacketResult` 新增公开字段 `probe`。
- **akio-webrtc**：开启 `enable_bwe` 后，探测包作为发送最多的流最近包的 RTX 副本发出，节奏由
  `poll_output` 的超时控制；ICE 选中新的候选对时重新开始估计。公开 API 不变。
- 模拟链路、起始 300 kbps：0.5 / 2 / 10 Mbps 的 90 % 在 0.15 / 0.25 / 0.35 s 达到（以前 5.4 / 23 /
  44 s），峰值至多为容量的 1.12 倍。以 Chrome 157 为接收方（新增 `tools/interop/webrtc/bwe.sh`）：
  连接后 0.2 s 达到 10 Mbps（以前估计值停在起始的 1 Mbps）。

### 变更：更快的 Zstandard 解码，第二轮（akio-zstd）

公共 API 不变（docs/BENCHMARKS.zh-CN.md，“zstd 解码第二轮”“zstd 字面量”与“zstd 双符号 Huffman 表”；
安静的 gpu51，在
`tools/codec-bench zstd` 中与 libzstd 1.5.7 对比）：

- 解压在 HTTP 负载上用时为 libzstd 的 1.16–1.39 倍（之前 1.46–1.64 倍）：JavaScript 1.38–1.39 倍
  （之前 1.59–1.61 倍），证书链 1.16–1.27 倍（之前 1.49–1.64 倍），JSON 1.37–1.38 倍，HTML
  1.31–1.33 倍；Silesia 级别 1 与 3 为 1.22–1.24 倍、级别 19 为 1.39 倍（之前 1.32–1.33 倍与
  1.57 倍）。解码器按线程在调用之间保留其表与字面量缓冲区，如同 libzstd 复用的上下文（约 20 KB，
  另加至多 32 KiB 字面量），序列以 64 个为一批先解码再执行（附加位允许时每个序列只读一次位），四个
  Huffman 流采用 libzstd 的快速循环解码。仍为 `#![forbid(unsafe_code)]`，无 BMI2 路径。每个 fuzz
  目标 16 分钟（`zstd_decompress`、`zstd_roundtrip`）。
- 较大的 Huffman 编码字面量段（按 libzstd 的 `HUF_selectDecoder` 规则）改用双符号表解码，每次查表
  一个或两个符号：字面量解码在 Zen 4 上快 13–21%，在 Apple M 系列上快 35–37%（JavaScript 字面量，16–60 KB）；端到端 JSON、JavaScript
  与 HTML 快 1.6–3%，Silesia −0.8…+1.4%。按线程保留的解码器保留该表（多 16 KB）。
- 压缩输出改变：编码器只在 Huffman 编码节省超过 2 字节加字面量的 1/64 时才使用它，不足 64 个字面量时
  保留为 raw，与 libzstd 相同（`ZSTD_minGain`）。我们自己的证书链帧解码快 2.3–3.2 倍（之前不到
  libzstd 帧速度的一半），大 4–17 字节；JSON、HTML 与 JavaScript 逐字节相同，Silesia 大 0.004%。
- `tools/codec-bench`：`BENCH_OWN=0` 跳过各库解码自身输出，`BENCH_DUMP=DIR` 写出被计时的 zstd 帧。

### 变更：更快的 brotli 与 Zstandard 解码和编码（akio-brotli、akio-zstd）

公共 API 不变（见 docs/BENCHMARKS.zh-CN.md 的 “Brotli 与 Zstandard”；在 `tools/codec-bench` 中与
libbrotli 1.2.1、libzstd 1.5.7 对比，该工具新增 `brotli` / `zstd` 模式与语料脚本）。

- **解码器**（输出不变）：解压用时为 libzstd 的 1.3–1.7 倍（之前 1.7–2.4 倍）、libbrotli 的 1.1–1.7 倍
  （之前 1.4–3.1 倍）；在 Silesia 上 zstd 级别 1 解码 849 MB/s（之前 541，libzstd 1,120），brotli 级别 5
  解码 467 MB/s（之前 333，libbrotli 716）。输出同时作为提前清零的窗口（从不超过上限），字面量与匹配以 16 字节为块复制；位读取无分支
  且保留在寄存器中；zstd 的四个 Huffman 流交错同步解码，预定义序列表不再每块复制；brotli 每次补充
  解码三个字面量，经每个块类型的 “上下文 → 树” 表查找。边界不变：内存仍不超过上限，截断的 brotli
  输入改为每条命令检查一次（而非每个字面量），代价仍以输出为界。
- **zstd 编码器**（输出改变）：级别 1–2 改用 libzstd 的 `fast` 匹配查找，3–4 改用 `double_fast`，
  不再是惰性哈希链；Huffman 码构造与位写入也更快：快 2.1–3.2 倍；大小与 libzstd 相差 −3…+2%
  （级别 3 在小的 HTTP 负载上比之前大 1–7%，原来的惰性搜索在那里胜过 libzstd 的级别 3）。
- **brotli 编码器**（输出改变）：0–6 级用每个哈希值一个桶代替哈希链（5–6 级用 5 字节哈希），2–4 级
  采用 Google 的候选数（4 级：4 个而非 16 个），像 Google 一样跳过不可压缩数据，10 级以下的上下文
  聚类更便宜：Silesia 上 q4 快 3.4 倍、q5 快 2.4 倍、q6 快 2.6 倍；q5–q6 大小变化 −1.2…+0.8%
  （证书链上大 2–3%，akio-tls 对证书链使用 11 级），q4 大 1–9%，但不再以四倍于 libbrotli 的搜索量
  换取比其 q4 更小的输出。brotli 10–11 级与 zstd 5–22 级速度不变，输出除上下文聚类与 Huffman 码构造带来的
  细微差别外也不变。

### 变更：路由约束改用 `akio-regex`（akio-http、akio-regex）

ADR-051（docs/adr/051-router-on-akio-regex.zh-CN.md）。路由器的正则参数（`/users/{id:[0-9]+}`，部分段中的
也一样）现在由 `akio-regex` 匹配，即 akio-log 消息过滤背后的引擎；路由器自己的引擎（`akio_http::re`，
`#[doc(hidden)]`，不是公共 API）已从普通构建中移除。

- **匹配结果不变。** 约束仍然匹配整段，`\d \w \s` 仍只认 ASCII。旧引擎接受的每个模式匹配的段完全相同：
  差分测试（仓库中所有正则路由、旧引擎的测试模式、3 000 个各带约 30 个主体的生成模式、20 000 个随机语法
  片段）与 `regex_match` 模糊测试目标对两者进行比较，旧引擎冻结保留为仅供测试的参照。
- **更多语法**：标志 `(?i)`（Unicode 大小写折叠）、`(?m)`、`(?s)`、`(?U)`，可取反、可限定范围；`\A \z`；
  `\b \B`（ASCII 单词边界）；Unicode 与含点号的组名；最多 20 000 条指令的程序。**唯一的收紧**：同一约束中
  两个同名分组现在会在注册时 panic，与 `regex` crate 一致（组名从来不会被捕获）。
- **更快**：每次约束检查耗时减少约三分之一（7 位数字上的 `[0-9]+` 8.5 → 5.7 ns，`\d{4}-\d{2}-\d{2}`
  11.9 → 7.6 ns）；router-bench 的多样正则表每次查找 46.0 → 42.0 ns，`[0-9]+` 表保持 28.1 ns。编译约束会
  构建 DFA：注册时 7–13 µs，原先 2.1 µs。
- **akio-regex**（内部层级）：`RegexBuilder`，带 `whole_text`（匹配整段文本，相当于 `\A(?:...)\z`）与
  `ascii_classes`（ASCII 的 `\d \w \s` 与 `\b`）；`Regex` 的相等比较包含选项。`Regex::is_match` 先在紧凑
  循环中运行预先构建的 DFA，akio-log 的消息过滤也因此快了几个百分点。

### 性能：VAES-AVX2 内核处理整条 AES-GCM 消息；aarch64 上 P-256 的 divsteps（akio-crypto）

无 API 变化。

- **VAES-AVX2 AES-GCM 内核**（有 VAES 而无 AVX-512 的 CPU：Zen 3、Alder Lake / Raptor Lake）：与 AVX-512 内核
  一样，一次调用完成整条消息：`E(J0)`、AAD（至多 256 字节）、256 字节组、其后的尾部与长度块。AVX2 没有字节
  掩码，所以尾部经补零的栈缓冲区处理（4 或 8 个 ymm 向量，密钥流由常量表掩码）。此前除完整的 256 字节组外
  全部走 128 位内核。在 Zen 4 上强制使用 AVX2 内核测得，相对同一次运行中的 128 位内核：200 B 1.00 倍 →
  1.84–1.90 倍，1 KiB 1.47–1.75 倍 → 1.81–2.12 倍，1400 B 1.50–1.70 倍 → 1.82–2.09 倍，64 B 0.91–1.01 倍 →
  1.12–1.20 倍；相对 ring，1 KiB 0.88–1.00 倍 → 1.03–1.13 倍。没有可用的 Zen 3 或 Alder Lake 机器。
- **aarch64 上的 P-256**：safegcd 的 divsteps 改为汇编（Apple M4 Pro 上求逆 1.66 → 1.26 µs），孪生曲线的加法
  改用 OpenSSL 的公式。签名 +9%（ring 的 1.15 倍 → 1.25 倍），密钥生成 +3.5%，ECDH 为 ring 的 0.98 倍 → 1.00
  倍。首次测量 aarch64 汇编：P-256 验签为 ring 的 1.04 倍，X25519 1.04 倍（docs/BENCHMARKS.zh-CN.md）。

### 新增：mDNS ICE 候选、激进提名与重新提名、同时打开的 ICE-TCP（akio-ice、akio-webrtc、akio）

ADR-044（docs/adr/044-ice-mdns-renomination-tcp-so.zh-CN.md），仅新增（不使用就没有任何变化）：

- **akio-webrtc**：`Endpoint::resolve_mdns(&engine, timeout)` 解析浏览器发来的 `<uuid>.local`
  主机候选（描述中的与 trickle 的；经共享的 5353 端口和 `224.0.0.251` 发送一次性 mDNS 查询，缓存
  应答，从不阻塞 I/O 线程），使 `Endpoint` 能以主机对主机的方式连到浏览器；
  `Endpoint::conceal_host_candidates()` 把我方主机候选写成 mDNS 名字并应答对它们的查询。已与开启
  mDNS 隐藏的无头 Chrome 157 测试（双方互相解析对方的名字）。`RtcConfig::enable_ice_renomination`
  （`a=ice-options:renomination`）与 `RtcConfig::enable_ice_aggressive_nomination`。
  `Endpoint::listen_tcp_so(&engine, addr)`：同时打开的 ICE-TCP 候选（RFC 6544 `tcptype so`）。端点
  解析名字时，`Peer::add_remote_candidate` 接受 mDNS 候选行。
- **akio-ice**：`mdns` 模块（RFC 6762 编解码）、`Candidate::{parse_resolved, with_hostname,
  hostname, with_related}`、`IceConfig::{aggressive_nomination, renomination}`、
  `IceAgent::set_remote_renomination`（NOMINATION 属性；提名后发现的更好候选对会被采用）。受控代理
  现在选择最大的 NOMINATION 值，没有该属性时选择优先级最高的被提名候选对，而不是最后一次提名。
  模糊测试目标 `ice_mdns`。
- **akio**：`Engine::bind_udp_multicast(group, acceptor)`（与其他成员共享组播组端口）与
  `Engine::dial_from(local, addr, acceptor, on_error)`（从已绑定的共享本地端口发起连接）；akio-sys
  的 `connect_nonblocking_from`。

### 新增：DTLS 1.3 连接 ID 更新、握手后客户端认证与早期数据（akio-dtls）

ADR-045（docs/adr/045-dtls13-cid-updates-pha-early-data.zh-CN.md），均为新增且默认关闭：

- **连接 ID 更新**（RFC 9147 §9）：`Connection::new_connection_ids(count, immediate)`
  （NewConnectionId）、`request_connection_ids(n)`（RequestConnectionId，对端自动答复）、
  `rotate_connection_id()`、`spare_connection_ids()`、`local_connection_ids()`、
  `peer_connection_id()`；最多 8 个有效 CID，对端改用更新的 CID 后旧 CID 退役，
  `Event::LocalConnectionIds` 报告监听方应路由的集合。`AlertDescription::TooManyCidsRequested`。
- **握手后客户端认证**（RFC 8446 §4.6.2）：`Config::with_post_handshake_auth`（客户端）、
  `Connection::request_client_certificate` 与 `Event::ClientCertificate`（服务端）。
- **早期数据（0-RTT）**，基于票据：`Config::with_early_data(max)`、`Config::with_anti_replay`、
  `AntiReplayStore` / `MemoryAntiReplay`（记录 binder 并检查票据年龄新鲜度）、
  `Connection::send_early_data`、`Session::max_early_data`、`Event::EarlyData`、
  `HandshakeInfo::early_data`。早期数据被接受的 ClientHello 跳过 HelloRetryRequest cookie 交换。
- `Error::NotAvailable`：连接未协商或尚不具备条件的操作。
- 握手后 flight（NewSessionTicket、KeyUpdate 与新消息）共用一个队列。
- 测试 `tests/dtls13_post.rs`；fuzz 目标 `dtls_post_handshake`；与 wolfSSL 5.8.4 互通（双向早期数据
  与握手后认证；互通镜像现以 `--enable-earlydata --enable-postauth` 构建 wolfSSL，镜像名由
  `DTLS_INTEROP_IMAGE` 指定）；示例 `dtls-hs-bench`（每秒握手数、DTLS 1.3 记录）。非 ECDHE 密钥交换与
  CBC 套件有意不做（README、ADR-045）。

### 新增：证书策略、间接 CRL、Ed448、X448 与 DSA 验签（akio-x509、akio-crypto、akio-tls）

ADR-046（docs/adr/046-x509-policies-indirect-crls-ed448-dsa.zh-CN.md）：

- **akio-x509**：证书策略处理（基于 RFC 9618 策略图的 RFC 5280 §6.1）：
  `Verifier::policies(PolicyOptions)`（初始策略集、显式策略、禁止策略映射 / anyPolicy）、
  `Verifier::verify_path` → `VerifiedPath { chain, policies: ValidPolicies }`、
  `Error::PolicyViolation`；`Certificate::{certificate_policies, policy_mappings,
  policy_constraints, inhibit_any_policy, is_self_issued}`、`PolicyConstraints`、
  `ext::{ANY_POLICY, POLICY_MAPPINGS, POLICY_CONSTRAINTS, INHIBIT_ANY_POLICY}`。间接 CRL 与由 CA
  另一把密钥签发的 CRL（签名者路径须验证到同一个根，并检查其吊销）：`Verifier::crl_signers`、
  `Crl::find_for`、`RevokedCertificate::certificate_issuer`、`DistributionPoint::relative_name`、
  `IssuingDistributionPoint::relative_name`（新增公开字段）；CRL 的适用范围现在按证书的分发点及其
  原因判断。rfc822Name 与 URI 名称约束（以及主题中的 emailAddress），自签发中间证书不受名称约束、
  不计入 pathLen，`Verifier::allow_ca_end_entity`，`attr::EMAIL_ADDRESS`；Ed448 与 DSA 证书和
  CRL。NIST PKITS 测试（`tests/pkits.rs`、`tools/pkits/prepare.sh`）：248 次运行中 242 次符合预期。
- **akio-crypto**：`hash::{Shake128, Shake256}`、`ed448`、`x448`、`dsa`（仅验签）、
  `rsa::HashAlg::Sha224`、`pkey::SignatureAlgorithm::{Ed448, DsaSha1, DsaSha224, DsaSha256}`、
  `pkey::{PublicKey, PrivateKey}::Ed448`、`pkey::PublicKey::Dsa`、`der::oid::{ED448, X448, DSA,
  DSA_WITH_SHA1, DSA_WITH_SHA224, DSA_WITH_SHA256}`；`pk_bench 448`；ct-dudect 目标 `x448`、
  `ed448-keygen`、`ed448-sign`。
- **akio-tls**：组 x448（0x001e，排在最后）与签名方案 ed448（0x0808），TLS 1.3 与 1.2；
  `tools/interop/tls/run.sh` 中与 OpenSSL 的互通用例。
- 模糊测试目标 `x509_policy` 与 `crypto_ed448_dsa`；`x509_parse` 与 `x509_crl` 覆盖新的扩展与间接
  CRL 条目。

### 变更：路径验证细节（akio-x509）

- 配置了 CRL 时，吊销在候选路径到达根证书后自顶向下检查，而不是在建链过程中检查。policyConstraints
  要求显式策略而路径上没有时现在会失败（`Error::PolicyViolation`），策略扩展格式错误的证书不再能
  解析。CRL 序列号按有符号 INTEGER 比较（−1 的 CRL 条目不再匹配序列号 255），`CrlParams` 与 OCSP
  CertID 按原样写出序列号。

### 新增：WebRTC 对端中的 FEC、RTCP XR、TMMBR 与 RFC 8888 反馈（akio-webrtc、akio-rtp）

ADR-039（docs/adr/039-webrtc-fec-xr-tmmbr-ccfb.zh-CN.md），仅新增且默认关闭（默认对端的 SDP 不变）：

- **akio-webrtc**：`RtcConfig::enable_fec(Option<FecMechanism>)`（`FecMechanism::FlexFec`：带
  `a=ssrc-group:FEC-FR` 流的 `flexfec-03`；`FecMechanism::Ulpfec`：`red` + RTX + `ulpfec`），用于非
  simulcast 的视频行：收到的 FEC 在帧组装器和 NACK 之前修复包，发送的视频按修复前丢包率的三倍保护，
  并限制在 `RtcConfig::set_fec_protection(min, max)` 内（每 256 个媒体包，默认 0..=128）。
  `RtcConfig::enable_ccfb` 协商 RFC 8888（`ack ccfb`；answer 去掉 transport-cc），之后在确认与带宽估计
  两方面都取代传输层反馈。`RtcConfig::enable_rtcp_xr`（`a=rtcp-xr:rcvr-rtt=all`、`rrtr`）：接收方参考
  时间与 DLRR 为接收行提供 RTT；收到的 RRTR 总会应答。`RtcConfig::enable_tmmbr`（`ccm tmmbr`）与
  `Peer::request_max_bitrate(mid, Option<u64>)`；收到的 TMMBR 以 TMMBN 应答，并与 REMB 一起限制估计值。
  RTCP 的 NTP 时间改为跟随对端的单调时钟。
- **akio-rtp**：`RecvStream::receive_recovered`（由 FEC 重建的包：不 NACK，也不计为已收到）与
  `FrameAssembler::skip`（不承载媒体的序号，如 ULPFEC 或填充包，不算缺口）。
- 互通：`tools/interop/webrtc/fec.sh` 对照无头 Chrome 157（丢包下双向 FlexFEC 与 ULPFEC、双向 RFC 8888、
  XR DLRR RTT、TMMBR）；`webrtc-interop` 示例的 `fec-server` 模式在服务端前放一个有损 UDP 代理。

### 新增：SRTP 的 MKI 与换钥、密钥派生率、AES-192/256-CM 与 NULL、RFC 6904 头部扩展加密、cryptex（akio-srtp）；DTLS-SRTP MKI（akio-dtls）

ADR-040（docs/adr/040-srtp-mki-cryptex.zh-CN.md）：

- **保护配置**：`Profile::Aes192CmHmacSha1_80/32`、`Aes256CmHmacSha1_80/32`（RFC 6188）与
  `NullHmacSha1_80/32`（RFC 5764；SRTCP 发送时 E 标志为 0）。新增 `Profile::sdes_name` /
  `from_sdes_name`、`Profile::encrypts`。
- **MKI 与换钥**：`Context::new_with_mki`、`add_master_key`、`set_send_mki`、`remove_master_key`、
  `send_mki`、`mki_len`（最多 16 个主密钥，MKI 长 1-255 字节；按包中的 MKI 选择密钥，否则为
  `Error::UnknownMki`；滚动计数器与重放窗口在密钥之间按 SSRC 保持）。
- **密钥派生率**：`Context::with_key_derivation_rate`（0 或不超过 2^24 的 2 的幂，RFC 3711
  §4.3.1），每个主密钥按流缓存最近一次 `r` 的会话密钥。
- **头部加密**：`Context::with_encrypted_header_extensions`（RFC 6904；AEAD 也用 AES-CM 密钥流，
  RFC 7714 §8.3）与 `Context::with_cryptex`（RFC 9335：CSRC 与整个扩展体，`0xC0DE` / `0xC2DE`，
  只有 CSRC 时补空扩展；仍接受未使用 cryptex 的包）。
- **无分配的变体**：`protect_rtp_into`、`unprotect_rtp_into`、`protect_rtcp_into`、
  `unprotect_rtcp_into`。
- **akio-dtls**：`Config::with_srtp_mki`（客户端提供）、`Config::with_srtp_accept_mki`（服务端回显，
  默认关闭）、`HandshakeInfo::srtp_mki`；服务端返回不同的非空 MKI 时握手失败（RFC 5764 §4.1.3），
  DTLS 1.2 与 1.3 均如此。
- 测试：RFC 6188、RFC 6904 与 RFC 9335 向量；与 libsrtp main 逐字节交叉验证 230 个包
  （`tools/interop/srtp`，每种配置、MKI、RFC 6904、cryptex）；新 fuzz 目标 `srtp_features`。libsrtp
  遇到扩展元素之间的填充不推进密钥流，RFC 6904 在这一点上遵循 RFC。
- 基准（gpu51，`examples/srtp_bench.rs`，每包纳秒，基线 -> 本变更）：已有配置不变（在噪声内）或更快：unprotect 全部快 0-5 %（AES-128-CM 160 B 255.2 -> 243.0，AES-128-GCM 1200 B 178.3 -> 176.3），AES-CM protect 在 ±1.3 % 内，AEAD protect 1200 B 在 ±0.3 % 内，160 B 慢 1-2 %（AES-128-GCM 86.8 -> 88.6）。每个包对 SSRC 状态的查找由两次减为一次。新功能在 1200 B、带一个 CSRC 与三个扩展元素时的 AES-128-GCM protect / unprotect：普通 542.7 / 175.9，MKI 547.6 / 179.3，cryptex 555.7 / 187.1，RFC 6904 626.4 / 252.7。
- `akio-webrtc` 尚未协商（SDP `a=cryptex`、加密 extmap、DTLS-SRTP MKI）。

### 变更：`akio_srtp::Profile`（破坏性，内部层级）

`Profile` 改为 `#[non_exhaustive]`，`Profile::ALL` 有十项，`Profile::id` 返回 `Option<u16>`
（RFC 6188 的配置没有 DTLS-SRTP 编号）。新增 `Error::Config`、`Error::UnknownMki`、
`Error::Unsupported`。

### 新增：SCTP HEARTBEAT、对端重启、零校验和与入向重置请求（akio-sctp）

ADR-042（docs/adr/042-sctp-heartbeat-restart-zero-checksum.zh-CN.md）；akio-sctp 属于 Internal 层级：

- **HEARTBEAT**（RFC 9260 §8.3，`Config::heartbeat_interval`，默认 30 s）：空闲关联测量 RTT
  （`Association::rtt`）并能发现已消失的对端：未获应答的 HEARTBEAT 计入 `max_retransmissions`
  （单路径时即 Path.Max.Retrans），之后关联失败，即最后一次交互后 60-150 s。此前只应答。
- **对端重启**（RFC 9260 §5.2.2、§5.2.4）：已建立关联收到 INIT 时回复带新 tag 和 Tie-Tags 的
  INIT ACK；重启后对端的 COOKIE ECHO 关闭所有通道、丢弃排队数据并重新开始，发出新的
  `Event::Restarted`。重复的回复 COOKIE ACK，其他组合丢弃，关闭过程中拒绝重启。此前直接忽略。
- **零校验和**（RFC 9653，`Config::zero_checksum`，默认开启）：INIT / INIT ACK 中声明 "SCTP over
  DTLS"；接受零校验和，对端也声明时握手之后发送零校验和（`Association::zero_checksum`）：数据路径两端
  都不再计算 CRC-32C。内存中的 SCTP 快 1.20-1.31 倍（`examples/sctp_bench.rs`，gpu51 上与 46f25f81
  同轮 A/B，7 轮中位数）；两个回环 `Endpoint` 之间含 DTLS 的数据通道 1.003 倍。Firefox 158 与
  Chrome 157 不提供，pion/sctp 提供。
- **Incoming SSN Reset** 与 **SSN/TSN Reset** 请求（RFC 6525 §5.2.3-4）改为执行而非拒绝：前者以我们的
  Outgoing SSN Reset Request 作答（通道随之关闭），后者在我们没有在途数据时执行（双向新 TSN，SSN 归零）。
- `Event` 现为 `#[non_exhaustive]`。
- 互通：经 akio-webrtc 与 Firefox 158（usrsctp）两个 offer 方向互通，含 150 s 空闲（新增
  `tools/interop/webrtc/firefox.sh`，WebDriver BiDi；`webrtc-interop` 示例支持 `AKIO_INTEROP_BIND`）；
  与 pion/sctp 使用零校验和互通（`tools/interop/sctp/run.sh`）；Chrome 157 照常通过。模糊测试
  `sctp_packet` 新增种子，gpu51 上 11 分钟，无崩溃。
- 未实现（WebRTC 均不使用）：多宿主、AUTH、ASCONF、ECN。

### 新增：SRT rendezvous、MPEG-TS 中的 AV1、录制为 MPEG-TS、HLS SAMPLE-AES（akio-media）

ADR-043（docs/adr/043-media-srt-rendezvous-av1-ts-sample-aes.zh-CN.md），均为新增：

- **SRT rendezvous**（HSv5）：`srt::Conn::rendezvous` / `Conn::is_rendezvous`，以及在绑定于 `local` 的 UDP
  socket 上运行的 `srt::{rendezvous, push_rendezvous, pull_rendezvous}(engine, local, remote, ..)`。双方挥手，
  与 libsrt 相同的 cookie 竞争选出发起方（HSREQ，带其密钥的 KMREQ），应答方回复 HSRSP / KMRSP，收到 AGREEMENT
  （或发起方的下一个包）后连接。等待 `handshake_timeout` 的十倍。已与 libsrt 1.5.4（`srt-live-transmit`）
  测试推流与拉流，明文与加密。
- **MPEG-TS 中的 AV1**（AOM "Carriage of AV1 in MPEG-2 TS"）：流类型 0x06，带 `AV01` 注册描述符与 AV1 视频
  描述符，OBU 位于起始码之后并加防竞争字节，每个 PES 一个时间分隔符；解封装器也读取 GStreamer 的 `AV1G`。AV1 现可
  经 SRT、HLS MPEG-TS 与 MPEG-TS 录制传输。VP8 / VP9 没有 MPEG-TS 映射（写入文档）。
- **录制为 MPEG-TS**：`RecordFormat::MpegTs`（`.ts`），每个视频关键帧前重复 PAT / PMT。
- **HLS SAMPLE-AES**：`hls::EncryptionMethod::{Aes128, SampleAes}`、`HlsEncryption::method`（字段与构造方法）。
  MPEG-TS：Apple 的样本加密（流类型 0xdb / 0xcf，`zavc` / `aacd` / `apad`；H.264 slice 前 32 字节明文后 1:9，
  AAC 帧），每个密钥一个随机 IV 写入 `IV` 属性。fMP4：`cbcs`（带 `sinf` / `tenc` 与常量 IV 的 `encv` / `enca`，
  `senc` / `saiz` / `saio`；解析 H.264 slice 头并保持明文）。只承载 H.264 与 AAC 轨道（其它轨道不进入分段）。
  ffmpeg 能逐帧正确解码两者。
- 模糊测试目标 `srt_rendezvous` 与 `h264_sample_encryption`；`mpegts_demux` 增加 AV1 种子。

### 新增：自研 brotli 与 Zstandard（akio-brotli、akio-zstd），用于证书压缩（akio-tls）和 HTTP（akio-http）

ADR-041（docs/adr/041-brotli-zstd.zh-CN.md），新增 API：

- **`akio-brotli`**（新的内部 crate，RFC 7932）与 **`akio-zstd`**（新的内部 crate，RFC 8878）：纯安全
  Rust、无依赖，一次性的 `decompress(data, limit)` 和 `compress(Level, data)`。解码器覆盖完整格式（brotli：
  所有窗口大小、元数据与未压缩 meta-block、块切换、上下文模式与映射、静态字典及其 121 种变换；zstd：拼接帧与
  可跳过帧、Huffman 与 treeless 字面量、predefined / RLE / FSE / repeat 表、重复偏移、内容大小与 XXH64 校验和），
  接受与拒绝的输入与参考解码器一致；输出和内存止于 `limit`（`Error::TooLarge`），解压炸弹的代价不超过它。
  编码器（基于哈希链的 LZ77、Huffman / FSE 编码）对证书链的压缩率不差于 zlib 9 级。`akio_zstd::xxh64` 公开。
  测试：官方测试向量（brotli `testdata` 的全部 44 个流；zstd 的 golden 解压、错误与压缩文件，1000 个
  `decodecorpus` 帧）、`brotli` 与 `zstd` 命令行双向互通，以及对照 Google brotli 解码器（`brotli-decompressor`）
  和 libzstd 的差分模糊测试目标（`brotli_decompress`、`brotli_roundtrip`、`zstd_decompress`、`zstd_roundtrip`）。
- **akio-tls**：证书压缩（RFC 8879）在 zlib 之外支持 brotli 和 zstd。客户端提供 brotli、zstd、zlib；服务器在
  客户端提供的算法中发送最小的结果（每张证书每种算法只压缩一次并缓存），客户端证书同理。新增
  `CertCompression { Zlib, Brotli, Zstd }` 与两个 builder 上的 `certificate_compression_algorithms(&[CertCompression])`；
  `certificate_compression(true)` 现在表示三种全开（默认值不变：服务器开、客户端关）。与以 brotli、zstd、zlib
  构建的 OpenSSL 3.5 双向互通（`tools/interop/tls/certcomp.Dockerfile`、`tools/interop/tls/run.sh`；
  `tls-interop --cert-comp`）。
- **akio-http**：`Compress::brotli` 与 `Compress::zstd`（级别，默认 `None`）让 `middleware::compress` 对接受它们的
  客户端回应 `br` / `zstd`（优先顺序 br、zstd、gzip、deflate）；`Files` 也服务 `.zst` 副本（`Content-Encoding: zstd`）。

### 新增：HLS 加密与录制（akio-media），AES-CBC（akio-crypto）

ADR-034（docs/adr/034-media-hls-encryption-recording.zh-CN.md），均为新增：

- **HLS AES-128**：`HlsConfig::encryption`（`HlsEncryption { keys, rotate_every }`）用
  AES-128-CBC + PKCS #7 加密每个分片和 LL-HLS part（MPEG-TS 与 fMP4），IV 为媒体序列号（part
  单独加密，使用其分片的 IV），每个密钥的第一条媒体之前写 `#EXT-X-KEY:METHOD=AES-128`；fMP4 初始化
  分片保持明文（出现在密钥之后的 map 前写 `METHOD=NONE`）。`KeyProvider`（`key(path, n) -> HlsKey`、
  `authorize(path, n, &Context)`）发放密钥并决定 `/<path>/key-<n>.key` 请求（拒绝时 403）；
  `HlsKey::with_uri` 指向外部密钥服务器；`RandomKeys` 发放随机密钥。密钥每 `rotate_every` 个分片
  轮换，只在仍有保留的分片使用它时提供。`MediaHttp` 把 `.key` 交给 `Hls`。用 ffmpeg 播放加密的
  直播播放列表测试。
- **录制**：`akio_media::record::{Recorder, RecordConfig, RecordFormat, RecordHooks,
  RecordFile, NoHooks}` 把 Hub 中的流录制为 fMP4 或 FLV 文件，按 `segment_duration` /
  `segment_bytes` 在关键帧处切换文件，重新推流时也切换，用 `max_files` 轮换，提供 `file_name`、
  `on_start`、`on_stop`（在 `sync_all` 之后）与 `on_remove` 钩子。文件由录制器自己的写线程写入，
  从不在 I/O 线程上；队列受 `max_queued_bytes`（32 MiB）约束，超过时关闭当前文件并丢包直到下一个
  关键帧（`Recorder::dropped`）。录制的文件用 ffprobe / ffmpeg 检查。
- **akio-crypto**：`Aes::{encrypt_cbc, decrypt_cbc, encrypt_cbc_padded, decrypt_cbc_padded}`
  （SP 800-38A 向量，PKCS #7 与 OpenSSL 对照）。

### 新增：macOS 上与 akio-dpdk UDP 上的 ECN（akio-sys、akio-quic、akio-dpdk）

ADR-035（docs/adr/035-ecn-macos-and-userspace-udp.zh-CN.md）。QUIC 连接现在在 macOS 上和用户态
协议栈上也会标记 ECT(0)、读取收到的码点并校验 ECN，不再只限于 Linux。akio-sys 仅在 macOS 上新增
`enable_ecn`、`ecn_available`、`recv_from_ecn` 与 `send_to_ecn`（每个数据报一次 `sendmsg` /
`recvmsg`，带 `IP_TOS` / `IPV6_TCLASS` 控制消息；`AKIO_UDP_ECN=0` 可关闭），供 kqueue UDP 循环与
akio-core 在 macOS 上写数据报使用。akio-dpdk 的 UDP 把码点写入 IP 头，并报告收到的码点
（`Conn::rx_ecn`）；akio-core 对虚拟数据报套接字也保留码点（隐藏的 `ConnInner::drain_output_ecn`）。
`quic_conn` 模糊测试目标现在会选择路径如何对待 ECN（保留、清除、CE、ECT(1)）；此前它的数据报从不
带标记。与 quic-go 的互通脚本在 macOS 上也检查 ECN 校验。akio-quic 的 README 不再把兼容版本协商列为缺失（已在 ADR-013 与 ADR-014 中完成）。Linux 的
API 快照无变化；unsafe 清单：akio-sys 91 → 97 个块。

### 新增：RTCP XR、TMMBR / TMMBN、RFC 8888 反馈与 FEC（akio-rtp）

ADR-036（docs/adr/036-rtp-xr-tmmbr-ccfb-fec.zh-CN.md）。`akio-rtp` 属于 Internal 层级；`Rtcp` 新增四个
变体（PT 207 与 RTPFB 3 / 4 / 11 不再解析为 `Rtcp::Unknown`），其余均为新增：

- **RTCP XR**（RFC 3611）：`Rtcp::ExtendedReport`，`XrBlock` 覆盖全部报告块（丢包 / 重复 RLE、接收
  时间、RRTR、DLRR、统计摘要、VoIP 指标、未知块）。`RrtrResponder` 用 DLRR 应答 RRTR；`rtt_from_dlrr`
  与 `RecvStream::{handle_dlrr, rtt}` 让不发送 SR 的接收方得到 RTT；`RecvStream::{statistics_summary,
  duplicates}`；用于 VoIP 指标的 `BurstLossModel`（附录 A.2，复现 §4.7.2 示例）。
- **TMMBR / TMMBN**（RFC 5104）：`Rtcp::{Tmmbr, Tmmbn}` 与 `TmmbItem`；`bounding_set`、
  `bounded_bitrate`、`TmmbrHandler`（按请求者保存请求，25 s 超时，生成 TMMBN）。
- **RFC 8888**：`Rtcp::CongestionControl(CcfbFeedback)`（`CcfbStream`、`CcfbMetric`、ATO 常量）；
  `CcfbReceiver` 按媒体 SSRC 生成带 ECN 的反馈（50 ms / 100 个包）；`CcfbSender` 把它映射为供
  `BandwidthEstimator` 使用的 `PacketResult`。
- **FEC**（`akio_rtp::fec`）：用于 ULPFEC（RFC 5109）、libwebrtc `flexfec-03` 与 RFC 8627 两种 FlexFEC
  的 `FecEncoder` / `FecDecoder` / `FecHeader`；按帧交织掩码，迭代且逐字节一致的恢复；`fec::red`
  （RFC 2198 解析 / 写出 / 封装 / 解封装）。
- 测试对照 libwebrtc 单元测试向量、RFC 3611 示例与模拟丢包；新增 fuzz 目标 `rtp_fec`，扩充
  `rtp_rtcp`。尚未接入 `akio-webrtc`。

### 新增：SCTP 消息交错（I-DATA）与流调度器（akio-sctp）

ADR-037（docs/adr/037-sctp-idata-schedulers.zh-CN.md），仅新增（akio-sctp 属于 Internal 层级）：

- **I-DATA / I-FORWARD-TSN（RFC 8260 §2）**，默认提供（`Config::message_interleaving`），对端也提供时
  使用（`Association::message_interleaving`）：不同通道上消息的分片交错发送，大消息不再阻塞其他通道上的
  小消息（在另一通道上排在 200 kB 消息之后的 4 字节消息，现在在第一个往返内到达，而不是在它之后）。
  否则照旧使用 DATA 与 FORWARD TSN；收到未协商的那种数据 chunk 时中止关联（protocol violation）。
- **流调度器（RFC 8260 §3）**：`Config::scheduler`，可选 `Scheduler::{FirstComeFirstServed,
  RoundRobin, RoundRobinPerPacket, Priority, FairCapacity, WeightedFairQueueing}`（默认加权公平排队），
  依据通道优先级：`ChannelOptions::with_priority`、对端 DATA_CHANNEL_OPEN 中的值、
  `Association::set_channel_priority`（RFC 8832 语义，越大越重要；0 按 256 处理）。此前消息按先到先服务
  发送。
- 发送端按流排队，分片在获得 TSN 时从每条消息的一块共享缓冲区切出；使用 I-DATA 时，只有在已开始的
  消息不超过对端窗口一半时才开始新消息，因此同时发送许多大消息不会让对端窗口被不完整消息占满；单 chunk 消息跳过重组，按序到达的
  I-DATA 分片直接追加。gpu51 上与 59d41cc2 同轮 A/B（`quiet.sh`，CPU 2-9，7 轮交替，取中位数）：内存中的 SCTP（`examples/sctp_bench.rs`）1 KiB 消息 1.19 倍（DATA 回退 1.21 倍）、64 KiB 1.33 倍（1.14 倍）、16 KiB 无序 1.12 倍（1.08 倍）、四个通道 1.20 倍（1.07 倍）；两个回环 `Endpoint` 之间含 DTLS 的数据通道吞吐 0.986 倍（189.0 对 191.7 MB/s；此前一次为 1.009 倍，各轮相差 ±5%）：无回退。
- 互通：经 UDP 与 pion/sctp v1.12.0（新增 `tools/interop/sctp/run.sh`：两种角色，pion 的交错开与关，
  有无丢包）；pion WebRTC 协商 I-DATA；无头 Chrome 157 双向，默认走 DATA，也走 I-DATA（`browser.sh`
  新增的 `CHROME_ARGS` 打开其 `WebRTC-DataChannelMessageInterleaving` field trial）。fuzz 目标
  `sctp_packet` 驱动一对 I-DATA 关联和一对 DATA 关联。akio-webrtc 不改 API，沿用新的默认值。

### 新增：证书吊销：CRL、OCSP、装订响应校验（akio-x509、akio-tls）

ADR-038（docs/adr/038-x509-revocation.zh-CN.md），均为新增。库内不访问网络：CRL 与 OCSP 响应由应用获取。

- **akio-tls**：`RevocationPolicy::{Off, SoftFail, HardFail}`（默认关闭，关闭时无开销）；
  `ClientConfigBuilder::ocsp_policy` 在 TLS 1.3 与 1.2 中校验服务器为叶证书装订的 OCSP 响应（由签发者或带
  id-kp-OCSPSigning 的委托响应者签名、针对该叶证书、在 5 分钟偏差内有效）并自动请求装订：软失败只拒绝有效的
  “revoked”（`certificate_revoked`），硬失败要求有效的“good”（否则 `bad_certificate_status_response`）。
  `Crls` 配合 `ClientConfigBuilder::crls` 与 `ServerConfigBuilder::client_crls` 检查对端证书链中根以下的每张
  证书。
- **akio-x509**（内部 crate）：`Crl`、`CrlSet`（完整与 delta CRL、原因码、issuingDistributionPoint 范围、
  removeFromCRL）、`Verifier::{crls, revocation_mode, clock_skew}`、`RevocationMode`、`OcspResponse` /
  `OcspValidation` / `OcspRequest`（RFC 6960、nonce、SHA-1/256/384/512 的 CertID）、
  `Certificate::{crl_distribution_points, ocsp_urls, ca_issuer_urls}`、生成器 `CrlParams` 与
  `OcspResponseParams`、新的 `Error` 变体。
- 测试使用 OpenSSL 生成的 CRL 与 OCSP 响应（`tests/data/revocation/gen.sh`），内存中的 TLS 覆盖每种策略，与
  `openssl s_server -status_file` 及 OpenSSL CRL 互通；新的模糊测试目标 `x509_crl` 与 `x509_ocsp`。

### 新增：protobuf 文本格式（akio-protobuf）

ADR-030（docs/adr/030-protobuf-text-format.zh-CN.md），均为新增：`akio_protobuf::text` 为生成消息
（`to_string`、`to_string_with`、`from_str`、`from_str_with`）和 `DynamicMessage`（`parse_dynamic`、
`to_text`、`from_text`）解析和输出文本格式，带 `PrintOptions`（`single_line`、
`print_unknown_fields`、`type_pool`）、`ParseOptions`（`allow_unknown_fields`、`type_pool`）和
`TextError`（行号与列号）。支持标量、按名字或数值的枚举、带全部转义的 string 与 bytes、`{ }` 或
`< >` 中的消息、两种写法的 repeated 字段、map、oneof、group、扩展（`[pkg.ext]`）、`Any` 展开
（`[type.googleapis.com/...]`）、注释、分隔符、十六进制 / 八进制整数、`inf` / `nan`。protobuf
一致性运行器 v35.1：文本格式通过 909 项、失败 0 项（此前跳过 909 项）；二进制 + JSON 仍为通过
5627 项。新增 fuzz 目标 `protobuf_text`（解析 → 输出 → 再解析）。

### 新增：BitTorrent 快速续传

`akio-bittorrent`（ADR-033，docs/adr/033-bittorrent-fast-resume.zh-CN.md），增量：

- **`ClientConfig::resume_dir`**（默认无）与 **`resume_interval`**（30 秒）：每个种子的状态保存为
  `<info hash 十六进制>.resume`，有改动时定时保存、暂停后不久保存、`Client::close` 时（最后一次写入
  之后）保存，均为原子写入（临时文件、fsync、rename）；`Client::remove` 删除它。再次添加的种子从中
  恢复，不对数据做哈希检查。
- **格式**：带版本、以 SHA-256 校验和收尾的 bencode：已有分片位图、info 字典、v2 分片层、每个文件
  的大小与修改时间、对等方、tracker、web seed、跨会话的上传/下载累计与做种时间、速率与做种限制。
  损坏、截断、属于其他种子或更高版本的数据会被拒绝（`TorrentEvent::ResumeRejected`，随后完整检查）；
  绝不会 panic（fuzz 目标 `bt_resume`）。
- **校验**：大小或修改时间变化的文件，其分片重新检查（`TorrentEvent::ResumeAccepted { pieces,
  rechecking }`、`TorrentStats::pieces_checked`）。崩溃后，客户端仍在下载的文件按大小信任（客户端
  自己之后的写入让它们更新）；最后一个保存间隔内的分片会重新下载。
- **字节形式**：`Torrent::resume_data`、`AddOptions::resume_data`、`Client::add_resume`（仅凭续传
  数据添加种子；`AddError::Resume`、`ResumeError`）、`Torrent::save_resume_data`。自定义存储通过
  `Storage::file_stamps`（`FileStamp`）报告文件。
- `TorrentStats` 新增 `total_uploaded` 与 `total_downloaded`；续传时 `seeding_time` 与做种限制跨会话
  累计。
- 测试：`close` 后与下载中途 `SIGKILL` 后重启且没有分片被重新哈希、改动的文件单独重新检查、v1/v2/
  混合种子、恢复 v2 磁力链接的分片层。gpu51 上 bt-bench 512 MiB TCP 为改动前的 1.01 倍（噪声）。fuzz `bt_resume` 11 分钟无问题。

### 新增：`Endpoint` 经 TCP 与 TLS 使用 TURN、主动及服务器端 ICE-TCP、与 Chrome 的 simulcast

新增 API（ADR-032，docs/adr/032-webrtc-turn-streams-ice-tcp-simulcast.zh-CN.md）：

- **经 TCP 与 TLS 分配的中继候选**：`Endpoint::gather_relay_via(&engine, &server, timeout)`，参数为
  `RelayServer`（`udp`、`tcp`、`tls(addr, server_name, tls_config, ..)`，或
  `from_url("turn:host?transport=tcp" | "turns:host")`，`turns:` 还需 `tls_config`）。分配依附于 engine
  的一条连接；其候选优先级低于经 UDP 分配的候选，且不带来 server-reflexive 候选；排队超过 256 KiB 时丢弃
  中继数据。
- **丢失的分配会重新建立**（连接关闭、刷新失败），1 秒后开始，等待时间加倍至最多一分钟，`gather_relay`
  也是如此：新的中继候选为新 peer 替换旧候选，并加入已打开的 peer；对端可从中继到达时这些 peer 继续工作。
- **主动 ICE-TCP**：`Endpoint::dial_tcp(&engine)` 增加一个主动 TCP 候选（端口 9），在每个候选对发出第一次
  检查时为它拨一条连接；主动与被动连接共用 256 的上限。
- **`RtcServer` 上的被动 ICE-TCP**：`RtcServer::tcp_candidates(addrs)` 与 `RtcServer::tcp()`（engine TCP
  监听器的 `RtcTcp` acceptor）；连接数最多为 `max_peers` 的两倍。
- **`Endpoint::candidate_filter(f)`**：新 peer 使用并发出的本地候选（只用中继或只用 TCP 的策略）；
  `Candidate::kind()` 与 `Candidate::transport()`。
- **`Peer::request_layer_keyframe(mid, rid, kind)`**：只向接收到的某一 simulcast 层发 PLI 或 FIR（SFU
  切换观众所看的层）。已用无头 Chrome 双向验证 simulcast：Chrome 发出三层 VP8，Chrome 解码所选的层，我方的
  simulcast 回退为第一层（Chrome 不接收 simulcast）。
- `akio-ice`（内部层级）：`Candidate::relayed_over_stream`。新 fuzz 目标 `webrtc_turn_url`。互通：pion（在
  akio-turn 与 pion/turn 上经 TCP/TLS 的中继，双向 ICE-TCP），coturn（经 TCP/TLS 的中继），Chrome（只用
  ICE-TCP，只用经 UDP/TCP/TLS 的中继，simulcast 与层选择）。

### 新增：akio-media 的 VP8、VP9 与 AV1，多码率 HLS 播放列表

新增（ADR-031，docs/adr/031-media-vp8-vp9-av1-multivariant-hls.zh-CN.md）：

- **hub 中的 VP8、VP9 与 AV1**：`Codec::{Vp8, Vp9, Av1}`，有规范形式（`vpcC` / `av1C` 配置记录、帧、由带长度
  OBU 组成的 AV1 temporal unit），关键帧由码流判定，因此 GOP 缓存、HLS 切片与慢播放器丢包对它们同样有效。
  承载于 Enhanced RTMP / FLV（`vp09`、`av01`、`vp08`）、RTSP（经 akio-rtp 的 RFC 7741 / RFC 9628 / AV1 RTP，
  录制与播放）、fMP4 HLS（`vp08` / `vp09` + `vpcC`，`av01` + `av1C`）以及 WHIP / WHEP（`webrtc::rtc_config`
  启用它们）。MPEG-TS 不承载。新模块 `codec::vp8`、`codec::vp9`、`codec::av1`；`Track::video_from_keyframe`、
  `Track::codec_string`（RFC 6381）；`rtp::Depacketizer::picture_size`。
- **多码率 HLS**：`Hls::add_multivariant(name, Multivariant)` 在 `/<name>.m3u8` 提供由分别发布的多路流组成的
  播放列表（`Variant`：路径、配置或由分段测得的码率、音频组；`AudioRendition`：组、名称、语言、默认），带
  `BANDWIDTH`、`AVERAGE-BANDWIDTH`、`CODECS`、`RESOLUTION`、`AUDIO` 与 `EXT-X-MEDIA` 音频组，适用于 MPEG-TS 与
  fMP4，并支持 LL-HLS；`Hls::remove_multivariant`。
- 变更：`webrtc::rtc_config` 现在接受 VP8、VP9 与 AV1，只含这些编码的 WHIP offer 会被发布，不再被拒绝（406）。
  修复：`flv::parse_video` 会丢掉 `avc1` / `hvc1` 以外 FourCC 的 coded frames 的前 3 个字节。视频无法被分段格式
  承载的流（MPEG-TS 中的 VP9 或 AV1）在 HLS 中不再卡住，而是按纯音频流切片。修复：直播播放列表的
  `EXT-X-TARGETDURATION` 可能在刷新之间变化（出现 1.007 s 的分段后由 1 变为 2），Chrome 自带的 HLS 播放器
  会拒绝；现在按 RFC 8216 四舍五入取整，且永不减小。修复：RTP 的 AAC 解包（RTSP 录制）在 AU-headers-length 为 1 到 8
  位时会 panic（由 fuzz 发现）。
- 热路径，在 gpu51 上与之前的 main 同轮 A/B（交替 5 轮取中位数，head/base）：hub 扇出到 1 / 16 / 256 个订阅者
  1.008 / 1.009 / 1.011；HLS 切片 TS 0.976、TS + part 1.016、fMP4 1.005、fMP4 + part 1.011；FLV 解码 H.264 0.976、
  H.265 0.993。退休指令数相同或更少；单项 1–3% 的波动会随无关的代码改动变化（代码布局）。
- 互通：ffmpeg / ffprobe 验证 Enhanced RTMP 与 fMP4 HLS 上的 VP9 与 AV1、RTSP 上的 VP8 / VP9 / AV1（录制与播放，
  TCP 与 UDP）、两种格式的多码率播放列表；headless Chrome 通过 WHIP 推 VP8、VP9、AV1 与 H.264，通过 WHEP 解码，
  并播放多码率 fMP4 LL-HLS 播放列表（`tools/interop/media/browser.sh`）。

### 新增：akio-log 的 `/regex` 消息过滤，基于新的内部 crate akio-regex

增量（ADR-047，docs/adr/047-log-regex-filters.zh-CN.md）：

- **akio-log**：`AKIO_LOG=info,akio_http=debug/connection (reset|refused)` 只保留格式化后的消息与模式匹配的记录，与 env_logger 相同（第一个 `/` 之后的全部内容都是模式；空模式不过滤）。新增 `Filter::message_regex`、`Filter::message_pattern` 与 `Filter::matches(&Record)`（级别加消息；消息逐段送入匹配器，不拼接字符串）；`Filter` 的 `Display` 会写回模式。`FmtLogger` 直接匹配它已经为这一行格式化好的消息。没有模式的过滤器不增加任何开销。`"info/x".parse::<Filter>()` 以前报错，现在成功；无效模式产生指明 `/pattern` 及出错字节位置的 `ParseFilterError`。
- **akio-regex**（新的内部 crate，无依赖，`#![forbid(unsafe_code)]`）：`Regex::new`、`is_match(&str)`、`is_match_fmt(fmt::Arguments)`（不分配内存）。语法为去掉捕获、环视与 Unicode 类的 `regex` crate 语法：支持 Unicode 的 `\d \w \s`、字符类、贪婪与惰性重复、分支、分组、`^ $ \A \z \b \B`、标志 `i` `m` `s` `U`。Thompson NFA，编译时在字符类（ASCII 查表，其余用区间）上构建 DFA，并以 Pike VM 回退：任何模式都是线性时间，约每字符 1 ns。Unicode 表由 `tools/regex-tables` 从 regex-syntax 生成；差分模糊测试目标 `regex_search` 与 `regex` crate 对比；`tools/codec-bench logregex` 比较两者性能。

### 变更：P-256 生成密钥、签名与 ECDH 更快；无 IFMA 时 RSA 平方用 Karatsuba

akio-crypto 在带 BMI2 + ADX 与 AVX2 的 x86_64 上：P-256 固定基梳形表与 ECDH 乘法在整个标量乘法中把累加点留在同一个汇编帧里。Zen 4 上对比 ring：生成密钥 1.40 倍 → 1.57 倍，签名 1.38 倍 → 1.49 倍，ECDH 1.12 倍 → 1.15 倍，secp256r1 TLS 握手为 rustls+ring 的 1.07 倍 → 1.08 倍。在没有 AVX-512 IFMA 的 x86_64 CPU 上，3072 与 4096 位 RSA 的平方改为一层 Karatsuba：验签 +5% / +9%。常数时间性质不变（`tools/ct-dudect`：无泄漏）。无公开 API 变更（docs/BENCHMARKS.zh-CN.md）。

### 新增：SOCKS 客户端、HTTP/WebSocket 客户端的 SOCKS 代理、UDP 分片重组、SOCKS4 BIND

增量（ADR-019，docs/adr/019-socks-client-fragments-socks4-bind.zh-CN.md）：

- **`akio_socks::SocksClient`**：SOCKS5 `CONNECT`、`BIND` 与 `UDP ASSOCIATE`（无认证或用户名/
  密码），SOCKS4 与 SOCKS4a `CONNECT` 与 `BIND`。在 engine 上：`dial`（一个 acceptor；若是 `Tls`
  acceptor 则在隧道内运行 TLS）、`bind`（`on_bound` 得到代理的监听地址）、`udp_associate`（一个
  `UdpAssociation`：`send_to`、`close`；数据报交给 `on_datagram`）；隧道打开前的所有失败（代理不可达、
  拒绝、乱码、超时）都交给 `on_error`。阻塞方式：`dial_blocking`（一个 `TcpStream`）、`bind_blocking`
  （`BlockingBind::accept`）、`udp_associate_blocking`（`BlockingUdp`）。
  `from_url("socks5h://user:pass@host")`、`handshake_timeout`（10 秒）、`bind_timeout`（60 秒）、
  `Version`、`impl From<SocketAddr> for Dest`，并重新导出 `ProxyRefused`。
- **`akio_http::client::Client` 与 `akio_ws::client::dial` 支持 SOCKS 代理**：`Proxy` 接受
  `socks5://`、`socks5h://`、`socks4://` 与 `socks4a://` URL（默认端口 1080，URL 凭据作为 RFC 1929
  凭据或 SOCKS4 user id）；所有请求（包括 `http://`）都走隧道；`socks5`/`socks4` 先解析目标（优先
  IPv4），`socks5h`/`socks4a` 由代理解析。拒绝是 `ProxyRefused`，带最接近的 HTTP 状态码以及新增的
  `ProxyRefused::socks_reply()`。
- **UDP 分片重组**（RFC 1928 `FRAG`），用于 SOCKS5 服务端中继和客户端关联：按序的序列，最多
  65,507 字节，每个关联一个，5 秒计时。
- 服务端支持 **SOCKS4 `BIND`**，与 SOCKS5 共用 `Socks::bind(true)` 开关和 `allow` 钩子。
- 行为变化：`Proxy::from_env` 也读取 `all_proxy` / `ALL_PROXY`；原来丢弃分片数据报的中继现在会重组；
  设置 `bind(true)` 时会处理 SOCKS4 `BIND` 请求。
- 互通（`tools/interop/socks/run.sh`，15/15）：我们的客户端对 Dante 和 akio-socks，curl/PySocks/
  手写客户端对服务端（分片、SOCKS4 BIND）。新增模糊测试目标 `socks_client`（客户端握手、隧道
  transport、重组）。

### 新增：arpc 中间件、coder 与客户端连接池（akio-arpc）

均为新增（ADR-023，docs/adr/023-arpc-middleware-coders-pools.zh-CN.md）：

- **中间件**：`Routes::middleware`（所有请求和通知）与 `Routes::method_middleware(method, ..)`
  接受 `Fn(&mut Context, Next)`；`next.run(ctx)` 执行调用链的其余部分（其后的代码在 handler 之后
  执行），不调用它直接返回即中止。顺序固定（全局、方法、handler），与注册先后无关。新增
  `Context::values` / `values_mut` / `responded`。没有中间件的路由直接调用 handler。
- **Coder**（`akio_arpc::coder`）：作用于整帧的 `Coder` trait，`Routes::coder`，按添加顺序编码、
  逆序解码，与 Go 的 `MessageCoder` 相同。`Gzip::new(threshold)`（保留位第 7 位，解压量受
  `max_body_bytes` 限制）与 `Appender::new(name, bit)`（tracing 用第 0 位）与
  `arpcex/extension/middleware/coder` 线路兼容。`Values` 通过 `Peer::call_with` /
  `call_async_with` / `notify_with` 携带，应答用请求的值编码。已与 fib 的 Go arpc 双向验证
  （`tools/interop/arpc/run.sh`）；新增模糊测试目标 `arpc_coders`。
- **连接池**：`Pool::builder()`（`size`、`balance`：`Balance::RoundRobin` / `LeastPending`、
  `heartbeat`、`reconnect_interval`、`connect_timeout`）`.dial(..)`；调用发往在线的连接，心跳会
  关闭并替换沉默的连接。
- **等待应答的调用有上限**：`Routes::max_pending_calls`（默认每连接
  `DEFAULT_MAX_PENDING_CALLS` = 65536）；超出时调用以新增的 `CallError::Overloaded` 失败。新增
  `Peer::pending_calls`、`Peer::ping`。
- 实测（gpu51，同轮 A/B，10 轮中位数）：无中间件的调用为之前的 0.98 倍，一个中间件为无中间件的
  1.00 倍，均在约 4% 的噪声内；每次调用的用户态指令 +1.5%，周期数不变。

### 新增：BitTorrent v2 与混合种子、web seed、LSD、IPv6 DHT、速率与做种限制

`akio-bittorrent`（ADR-018，docs/adr/018-bittorrent-v2-webseeds-lsd-ipv6-limits.zh-CN.md）：

- **BEP 52 v2 与混合种子。** 新模块 `merkle`（SHA-256 默克尔树、分片层、按 libtorrent 方式生成的
  哈希请求证明）。`metainfo`：`InfoHashV2`、`TorrentVersion`、`FileEntry::pieces_root`、
  `PieceLayers`、`MetaInfo::{info_hash_v2, piece_layers, verify_piece}`、
  `Info::{verify_piece_with, piece_file, file_pieces, ...}`、`Builder::version`。v2 文件按分片
  边界排布（纯 v2 种子由解析器合成填充文件），三种种子共用一个分片空间。`MetaInfo::info_hash` 为
  对等方使用的哈希（纯 v2 种子为截断的 SHA-256）。磁力链接 `urn:btmh:`。peer wire：v2 握手位，
  hash request / hashes / hash reject（`Handshake::with_v2`；客户端只为 v2 与混合种子设置该位）。客户端以两个哈希公告并接受混合种子，为磁力链接用哈希请求
  获取缺失的分片层，并应答对方的哈希请求。解析时拒绝与根不符的分片层，以及两部分不一致的混合种子。
- **Web seed（BEP 19）**，经 akio-http 客户端：`ClientConfig::web_seeds`（默认开启）、
  `AddOptions::web_seeds`、`Torrent::add_web_seed`、`TorrentEvent::WebSeedError`；每个范围请求
  最多 4 MiB，每个 web seed 同时一个分片，退避最长 10 分钟。
- **本地服务发现（BEP 14）**：模块 `lsd`，`ClientConfig::lsd`（默认开启；私有种子从不使用），在
  独立线程上运行，每秒最多处理 50 条公告。
- **IPv6**：监听 `[::]:port` 的客户端为双栈（IPv4 对等方保持普通地址）；DHT 维护 IPv6 路由表
  （BEP 32：`nodes6`、`want`、`Node::set_ipv6`、`compact_nodes6`、`Client::dht_nodes6`）。
- **速率限制**（`RateLimits`；`ClientConfig::rate_limits`、`Client::set_rate_limits`、
  `AddOptions::rate_limits`、`Torrent::set_rate_limits`）与**做种限制**（`SeedLimits` 分享率与
  时间；`TorrentEvent::SeedLimitReached` 并暂停种子）。`TorrentStats` 新增 `seeding_time` 与
  `web_seeds_active`。
- 互操作：与 libtorrent 2.0 双向互通 v2 与混合种子（.torrent 与磁力链接），与 aria2 1.37 互通混合
  种子，从 nginx 获取 web seed，Docker 网络上的 LSD。新增模糊测试目标 `bt_lsd` 与 `bt_merkle`；
  扩展 `bt_bencode`、`bt_peer_wire`、`bt_krpc`。
- 有意不实现 BEP 44（ADR-018）。

### 新增：protobuf 的 group、extension、edition、JSON 与反射；gRPC 服务端反射

ADR-022（docs/adr/022-protobuf-gaps.zh-CN.md）：

- **akio-protobuf-build**：proto2 `group` 字段、`extend` 块（带类型的 `Extension` /
  `RepeatedExtension` 常量）、扩展范围、MessageSet；edition 2023 与 2024 及特性解析（字段存在性、
  封闭枚举、packed / expanded、`DELIMITED`、命名风格、`export` / `local`）；自定义 option 与文本格式
  聚合值；与 protoc 一致的描述符，按包内嵌（`FILE_DESCRIPTOR_SET`、`descriptor_pool()`），
  `Config::descriptors`、`Config::file_descriptor_set_path`；内置 `descriptor.proto`、`type.proto`、
  `api.proto`、`source_context.proto`。
- **akio-protobuf**：`ExtensionSet`、`Extendable`、`Extension`、`RepeatedExtension`；
  `encoding::GroupCodec`、封闭枚举解码函数；`Enumeration::is_known`；`reflect`（`DescriptorPool`、
  各描述符、`DynamicMessage`、`Value`、`ReflectMessage`）；`json`（标准 proto3 JSON、well-known
  类型、`ignore_unknown_fields`）；`well_known` 中的描述符类型。
- **akio-grpc**：`reflection::register`（gRPC 服务端反射 v1 与 v1alpha，供 grpcurl / grpcui
  使用），反射消息位于 `reflection::v1` / `v1alpha`；现在依赖 akio-protobuf。
- 验证：protobuf 一致性运行器 v35.1，二进制 + JSON 通过 5627 项、失败 0 项
  （`tools/protobuf-test/conformance/run.sh`）；描述符集与 protoc 一致；grpcurl
  （`tools/interop/grpc/grpcurl.sh`）；fuzz 目标 `protobuf_json`、`protobuf_descriptor`。

行为变化：proto2（封闭）枚举字段遇到未知数值时放入未知字段，不再存入字段；proto2 消息的扩展字段现在
位于 `extensions`，不再在 `unknown_fields` 中；超过 5 字节的 tag 被拒绝（与 C++ 一致）。编解码开销不变：在 gpu51 上与上一提交同轮 A/B
（交替 5 轮取中位数，prost 作对照）：Point 12/18 ns → 12/18 ns，Feature 19/47 ns → 18/45 ns，
AllTypes 编码 309 → 312 ns（+1%，prost 509 → 505），解码 1629 → 1448 ns（−11%，prost 1788 → 1749）。

### 新增：akio-dtls 的 DTLS 1.3、连接 ID、PSK 与会话恢复

除注明外均为新增（ADR-021，docs/adr/021-dtls13-cid-resumption.zh-CN.md；akio-dtls 属 Internal 层）：

- **DTLS 1.3**（RFC 9147），沿用同一个 sans-io `Connection`：带记录号加密的统一记录头，随 KeyUpdate
  递增的 epoch（`Connection::update_keys`，密钥接近使用上限前自动更新），ACK 且只重传未确认的分片，
  无状态的 HelloRetryRequest cookie（`HelloVerifier::check` 对 DTLS 1.3 ClientHello 回以 HRR），
  `use_srtp`，TLS 1.3 导出器。用 `Config::with_versions` 开启（默认只有 DTLS 1.2，`Config::webrtc`
  也一样）；同时启用两个版本时，遇到只支持 1.2 的对端回退到 DTLS 1.2，并做 RFC 8446 降级检查。新增
  `Version`、`Connection::version`、`HandshakeInfo::version`、`CipherSuite::TLS13` 与
  `CipherSuite::is_tls13`。
- **连接 ID**：DTLS 1.2 的 RFC 9146 `tls12_cid` 记录与 DTLS 1.3 CID，配合
  `Config::with_connection_id`、`Connection::local_connection_id`、
  `HandshakeInfo::{local_connection_id, peer_connection_id}` 以及按 CID 分发数据报的
  `akio_dtls::connection_id`。
- **会话恢复**：DTLS 1.2 会话 ID（上限 1024 条的缓存）与 RFC 5077 票据，DTLS 1.3 NewSessionTicket
  （`psk_dhe_ke`），配合 `Config::with_session_resumption`、`with_ticket_key`（`TicketKey`）、
  `with_ticket_lifetime`（默认 2 小时，最长 7 天）、`Event::NewSession(Box<Session>)`、
  `Connection::client_resume` 与 `HandshakeInfo::resumed`。
- **外部 PSK**：`Psk`、`Config::with_psks`、DTLS 1.2 的 PSK / ECDHE-PSK AEAD 套件（`CipherSuite::PSK`、
  `is_psk`）以及 DTLS 1.3 外部 PSK；只做 PSK 的服务端无需证书。`HandshakeInfo::psk_identity`；告警
  `MissingExtension`、`UnknownPskIdentity`。
- 变更：`Config` 默认套件列表以 DTLS 1.3 与 PSK 套件开头（只在对应版本或配置了 PSK 时使用，只用
  DTLS 1.2 的配置行为不变）；DTLS 1.3 握手后 `Connection::poll_timeout` 也可能返回时间（最后一轮待
  确认、票据、KeyUpdate）。
- 测试：MTU 256 下模拟丢包、乱序、重复链路上的 DTLS 1.3（含 KeyUpdate 与 CID），部分重传，最后一轮与
  ACK 丢失，cookie，会话恢复，PSK，版本协商；密钥计划对照 RFC 8448。互通（`tools/interop/dtls/run.sh`，
  新增 `Dockerfile` 与 `dtls13.sh`）：OpenSSL 4.1 与 wolfSSL 5.8.4（DTLS 1.3 双向、HRR、MTU 300、
  KeyUpdate、会话恢复、PSK、版本协商、与 wolfSSL 的 CID），pion/dtls v3（CID、PSK 套件）。fuzz 目标
  `dtls_record` 与 `dtls_handshake` 覆盖 CID 与统一头记录以及 DTLS 1.3 状态机。DTLS 1.2 记录层在 gpu51 上
  同轮 A/B（新增 `dtls-bench` 示例）：64 字节记录为原来的 0.97-1.01，1 KiB 为 1.00-1.02。

### 新增：TCP 与 TLS 上的 TURN、TURN 客户端、ICE-TCP 与 simulcast 发送

新增（ADR-017，docs/adr/017-webrtc-turn-gaps.zh-CN.md）：

- **TCP 与 TLS 上的 TURN**（`akio-turn`）：`TurnServer::stream()` 返回用于 TCP 监听器的 `TurnStream`
  acceptor，用 `akio::tls::Tls` 包装后用于 TLS 监听器（`turns:`），与 UDP 监听器共享分配、配额与凭据。经
  连接建立的分配随连接结束（`TurnCore::remove_client`）；新增 `TurnConfig::stream_allocate_timeout`（30 秒：
  未分配的连接被关闭）与 `max_stream_queue`（256 KiB：排队超过该值的连接，发给它的中继数据被丢弃）。
  `TurnServer::stream_relay_of`。STUN 与 ChannelData 分帧在 `akio_turn::framing`（`FrameReader`、
  `frame_len`、`MAX_FRAME`）；`TurnEnv` 新增带默认实现的方法 `pads_channel_data`。不实现 RFC 6062 TCP
  中继（`442`）。
- **TURN 客户端** `akio_turn::client::{Client, ClientConfig, ClientEvent, ClientState, ClientError}`：
  sans-io，在 UDP 或流上维护一个分配；长期凭据、过期 nonce、刷新、channel 及权限回退、对端使用期间的绑定
  刷新、UDP 重传；默认最多 64 个对端、等待绑定的数据 64 KiB。
- **`Endpoint` 的 relay 候选**：`Endpoint::gather_relay(server, username, password, timeout)` 通过
  endpoint 的 UDP socket 分配，加入 relay 候选（以及服务器看到的 server-reflexive 地址）；该分配由
  endpoint 的 peer 共享，在 WebRTC 定时器线程上刷新，由 `Endpoint::close` 删除。每个 endpoint 最多 4 个。
  新增 `Error::Turn`。
- **ICE-TCP**（RFC 6544）：`Endpoint::listen_tcp(&engine, addr)` 在独立端口上加入被动 TCP host 候选；连接
  由专用线程接受（最多 256 条），须在 10 秒内发来指向该 endpoint 某个 peer 的检查，并承载 RFC 4571 帧。
  TCP 候选优先级低于 UDP。`akio-ice`（内部层级）新增 `TcpType`、`Candidate::host_tcp`、
  `Candidate::tcp_type` 与 `akio_ice::tcp`；`ParseError::Tcp` 删除。
- **simulcast 发送**（RFC 8853）：`SdpChanges::add_simulcast_media(kind, dir, rids, ..)` 与
  `Peer::write_simulcast(mid, rid, ..)`：每个 RID 一条 RTP 流与 RTX 流，SDP 中的 `a=rid` / `a=simulcast`，
  MID 与 RID 头扩展（重传带 repaired RID），按编码的发送者报告、NACK 与 PLI/FIR（`KeyframeRequest::rid`）；
  由 answer 的 `a=simulcast:recv` 选择发送的编码。作为应答方，本栈接受 simulcast offer（answer 中带
  `a=simulcast:recv`，RTX 按 repaired RID 映射）。
- 互通（`tools/interop/webrtc/run.sh`，新增在 Linux 容器中运行全部检查的 `linux.sh`）：pion/turn 与 coturn
  客户端经 UDP、TCP、TLS 对 `akio-turn`；`akio_turn` 客户端经 UDP、TCP、TLS 对 pion/turn、coturn 与
  `akio-turn`；只带 relay 候选（来自 `akio-turn`、pion/turn、coturn）以及只带被动 TCP 候选的 `Endpoint`
  对 pion；pion 收到 h/m/l 三层 simulcast。新增 fuzz 目标 `turn_stream` 与 `ice_tcp`。

### 新增：akio-media 的 fMP4 HLS、RTMP 与 RTSP 客户端、WebRTC 媒体

新增（ADR-016，docs/adr/016-media-fmp4-clients-webrtc.zh-CN.md）：

- **fMP4 / CMAF HLS**：`HlsConfig::format = SegmentFormat::Fmp4` 提供 `init-<n>.mp4`、`seg-<n>.m4s` 与
  LL-HLS 分片 `part-<n>.<m>.m4s`（H.264、H.265、AAC、Opus），与 MPEG-TS 并存，后者仍为默认。新模块
  `fmp4`（`Muxer`、`Demuxer`、`write_styp`）。
- **RTMP 客户端** `rtmp::client::{push, pull}`：把 hub 中的流转推到 RTMP 服务器，或拉流进 hub（Enhanced RTMP
  H.265/Opus），连接、握手、每条命令与空闲均有超时，消息与发送队列有上限。
- **RTSP 客户端** `rtsp::client::{pull, push}`（播放与录制，TCP 交织或 UDP，Digest 与 Basic 认证，保活，
  RTCP 报告）；`rtsp::message::Reply` 与 `Parser::client`。
- **WHIP/WHEP 媒体**：开启新的 cargo feature `webrtc` 后，`webrtc::RtcMedia` 经 akio-webrtc 承载 H.264、
  H.265、Opus 与 G.711：WHIP 推入 hub，WHEP 从 hub 播出。`WhipServer` 会丢弃对端未经 `DELETE` 就结束的会话。
- **关键帧请求**：`Publisher::on_keyframe_request`、`Subscription::request_keyframe`、`Hub::request_keyframe`，
  按 `HubConfig::keyframe_request_interval`（500 ms）节流；WebRTC 观众的 PLI/FIR 以 PLI 形式到达 WHIP 推流者。
- 互通：ffmpeg/ffprobe（fMP4 HLS 普通与 LL-HLS、RTMP 与 RTSP 监听模式）、mediamtx（RTMP，RTSP 走 TCP 与
  UDP）、ffmpeg 的 WHIP 封装器与 pion（WHIP、WHEP、PLI 往返）。新 fuzz 目标 `fmp4_demux`、`rtmp_client`、
  `rtsp_client`。
- 修复：akio-webrtc 的 `Endpoint::config`、`close_on_disconnect` 与 `connect_timeout` 在 `bind` 之后会 panic。

### 新增：XDP 限速、I/O 线程绑核、eBPF 哈希分流、内核拼接的 SOCKS 隧道

均为新增（ADR-027，docs/adr/027-ebpf-xdp-pinning-socks-splice.zh-CN.md）：

- **`akio::ebpf::xdp::RateLimiter`**：XDP 中按源地址的令牌桶。可只计 TCP SYN（防连接洪泛）或计
  所有包，源保存在有上限的按 CPU LRU map 中；以 native 或 generic 模式、通过 BPF link 或 netlink
  挂载。永不替换他人的程序，drop 时卸载，提供 `stats()` 与 `forget()`。
- **`EbpfConfig::pin_threads`**：把 n 个 I/O 线程中的线程 `i` 绑到 `c % n == i` 的 CPU 上，使
  `Steering::Cpu` 选中的线程运行在收包 CPU 上。同时新增 `ebpf::cpu_pinning`、
  `SteerInfo::pinned_threads` 与 `akio_sys::process::{allowed_cpus, pin_current_thread}`。
- **`Steering::Hash` 的 eBPF 层**（需特权）：与经典层的哈希和所选线程相同，socket 写在
  `REUSEPORT_SOCKARRAY` 中，与加入组的顺序无关。
- **sockmap relay**：拼接前已排队的字节会被转发，不再等待后续数据。新增 `Relay::splice_inner`、
  `Relay::splice_inner_with`（在转发任何字节前写出最后一条握手消息）与 `ebpf::byte_counts`。
- **akio-socks**：`ProxyConfig::sockmap` / `Socks::sockmap` 把 SOCKS 与 HTTP `CONNECT` 隧道拼接到
  内核中转发（需显式开启），无法拼接时回退到用户态转发。
- `bench-server` 的 `AKIO_ACCEL` 开关、`ebpf-bench` 示例、`tools/bench/ebpf.sh`；fuzz 目标
  `xdp_rate_limit`。

### 新增：akio-dpdk 用户态协议栈的 IPv6、ECN 与 pacing

新增 API（ADR-026，docs/adr/026-userspace-ipv6-ecn-pacing.zh-CN.md；akio-dpdk 属实验性）：

- `Backend::Dpdk` 支持 **IPv6**：设置 `DpdkConfig::address6` 即启用（外加由 MAC 派生的链路本地
  地址），另有 `prefix_len6`（64）与 `gateway6`。listener 为双栈（端口同时服务两种地址族；listener
  地址可为 `::`、`address6` 或链路本地地址），`dial` / `dial_udp` 接受 IPv6 对端。带上限地遍历扩展
  首部并回应参数问题，分片与重组（按 RFC 5722 丢弃重叠分片，原子分片），ICMPv6 回显与差错报文，路径
  MTU 缓存，NDP 复用 ARP 缓存的待解析队列（首个 SYN 不再丢失），回应针对本栈地址的 DAD 探测，MLDv2
  报告；NDP 帧复制到每个队列，AF_PACKET 加入 all-multicast。地址为静态配置：没有 SLAAC、路由器通告
  与 DAD。
- **ECN**（`DpdkConfig::tcp_ecn`，RFC 3168）与 **pacing**（`DpdkConfig::tcp_pacing`，速率为
  `cwnd / srtt`，慢启动时乘 2，之后乘 1.2），默认均关闭。模拟的 20 帧瓶颈队列上：ECN 丢包由 29 次
  降为 0，pacing 由 29 次降为 14。
- 邻居缓存限制为未解析邻居排队的字节数（每个协议栈 4 MiB）。
- IPv4 性能不变（x86 上内存链路 `stack-bench`，新/main）：请求/响应 1.02-1.04，UDP 与大块传输 1.01，
  顺序建连 0.99；邻居缓存不再使用 SipHash。
- 未完成：校验和 / TSO / LRO 卸载（手头的 PMD 用软件实现）。
- 测试：模拟有损链路上的 IPv6 与 ECN / pacing，双栈内存链路测试，Docker 中基于 IPv6 的内核互通
  （TAP、AF_PACKET、双队列 DPDK `net_tap`：`ping -6`、含分片的 UDP、双向 TCP、开启 ECN 与 pacing 的
  `netem` 丢包）；模糊测试目标 `dpdk_ipv6`、`dpdk_icmpv6`、`dpdk_ndp`。

### 变更：UDP 数据报以拥有所有权的接收缓冲区交付（akio-sys、akio-epoll、akio-quic；ADR-024）

UDP 循环（epoll、io_uring 与 macOS；服务端与拨号 socket）接收进池化的接收 slab，并可把每个数据报作为拥有所有权的
缓冲区交给 handler（隐藏的 `Handler::OWNED_DATA` / `on_data_owned`），GRO 批次切分不复制。akio-quic 使用它并原地
解密，从内核到解密后的负载之间不再有复制。UDP 对端表用带密钥的乘法折叠哈希（作为隐藏的 `akio_core::hash` 与
akio-quic 共用）代替 SipHash。`akio-buf` 现在只在一个模块（`slab`，经 Miri 与 loom 检查；docs/unsafe-review.zh-CN.md）
中允许 unsafe 代码。回环上的同轮 A/B：QUIC 批量、HTTP/3、握手与 UDP echo 都在 1% 以内（HTTP/3 1.01，其余 1.00；
docs/BENCHMARKS.zh-CN.md）。不选择启用的 handler（包括加密的 handler）没有变化。公开 API 无变化。

### 变更：HTTP 请求不再每次装箱响应 sink、不再每次分配 target（ADR-025）

HTTP/3 分配优化之后点名的最后两处每请求分配已去掉
（docs/adr/025-per-connection-response-sink.zh-CN.md）：

- **复用 target 缓冲。** handler 处理完一个它没有 detach、也没有升级的请求后，该请求的 target 缓冲
  （不超过 1 KiB）成为本线程的备用缓冲。该线程上解析的下一个请求把 target 写进去，HTTP/1.1、HTTP/2
  和 HTTP/3 都如此。之所以按线程而非按连接：按连接的缓冲在轮到该连接时已不在缓存中，第一版因此让
  h2c 每请求多约 100 个周期。`Request::target` 仍是 `String`，handler、router 和中间件不变。
- **每个连接一个响应 sink。** akio-http 的 transport 钩子（`akio_http::transport`，
  `#[doc(hidden)]`，不在 semver 承诺内）新增：
  - `ConnSink`：`send` / `start_stream`，都带每请求的 `u64` tag；
  - `SharedSink`：指向它的瘦句柄；
  - `dispatch_conn` / `start_conn`，以及供构造请求的 transport 使用的 `request_target`。

  akio-h3 对一个连接的所有请求都通过同一个 sink 应答（tag：流序号与 HEAD 标志），不再每请求装箱
  一个 sink 并克隆三个 `Arc`。由于句柄是瘦指针，`Context` 的 responder 保持 16 字节。胖指针
  `Arc<dyn ConnSink>` 加 tag 会让 `Context` 增大 8 字节；HTTP/2 每个请求装箱一个 `Context`，h2c
  因此多花约 1% 的周期。
- 每请求分配器调用（x86_64 上用 bpftrace 计数）：`quic-bench h3` 两端 11.0 → 9.0；HTTP/1.1 服务端
  6.0 → 5.0，pipeline 6.0 → 5.0，h2c 6.5 → 5.5。此前 HTTP/3 条目中的 8.6 用的是另一种计数方式；
  按本方法，ADR-011 之前的 776f001e 为 10.8。
- gpu51（Zen 4，空闲主机）同一次运行的 A/B：
  - HTTP/3 GET，一个连接、64 个并发：1.0059 倍（两次各 7 轮交替：1.0087 倍和 1.0032 倍）。
  - 服务端每请求用户态周期（`perf stat`，7 轮中位数）：HTTP/1.1 0.951 倍，pipeline 0.968 倍，h2c
    0.973 倍；指令数减少 1.2%–1.4%。

| 之前（已弃用，仍可编译） | 之后 |
|---|---|
| `impl ResponseSink for S`（`send(self: Box<Self>, resp)`） | `impl ConnSink for C`（`send(&self, tag, resp)`），每个连接一个 |
| `transport::dispatch(&svc, req, Box::new(s))` | 每个连接一次 `let sink = SharedSink::new(c);`，然后 `transport::dispatch_conn(&svc, req, &sink, tag)` |
| `transport::start(&svc, req, Box::new(s))` | `transport::start_conn(&svc, req, &sink, tag)` |
| `Request::new(m, path.to_owned())` | `Request::new(m, transport::request_target(path))`（可选） |

### 新增：span、推送导出（OTLP、StatsD）、HTTP 按路由标签、HTTP/2 gauge

只有新增（ADR-020，docs/adr/020-spans-and-push-export.zh-CN.md）：

- **akio-log 中的 span**（`akio::log::span`）：`Span`、`SpanBuilder`、`span!` / `info_span!` ……、支持解析和
  输出 W3C `traceparent` 的 `SpanContext`、`Tracer`（`set_tracer`）、独立的最大 span 级别
  （`set_max_span_level`，默认关闭：禁用的 span 只花一次 relaxed 读）、`enter` / `in_scope` / `enter_context` /
  `current`。`FmtLogger` 在 span 内加上 `trace_id` / `span_id`。没有 `tracing` 桥接（原因见 ADR-020）。
- **HTTP 请求与连接 span**：每个 HTTP/1.x、HTTP/2、HTTP/3 请求一个 `akio_http::request`（`info`，种类
  server），路由后命名为 `"GET /users/:id"`，带方法、路径、路由、协议版本、客户端地址和状态码，带
  `traceparent` 时作为其子 span；每条连接一个 `akio_http::connection`（`debug`）。`Context::span_context()`、
  `Context::route()`（`RouteInfo`）、`akio_http::trace`。
- **HTTP 按路由的指标**：`HttpMetrics::with_routes(n)` 用路由的方法和模式（绝不是原始路径）标注请求与延迟，
  最多 `n` 个路由（≤ 4096），之后是 `route="other"`；未匹配的请求是 `route="unmatched"`。
  `HttpMetrics::route_snapshot()`，族 `akio_http_route_requests_total` 和 `akio_http_route_request_duration_seconds`。
- **HTTP/2 gauge**：通过新的 `H2Config::stats` 设置 `observe::H2Stats`：打开中和累计的连接与流、两个方向的
  `RST_STREAM` 和 `GOAWAY` 帧（`akio_http2_*`）。
- **新 crate `akio-export`**：在一个后台线程上把指标（新增的 `Telemetry::collect_all()` 和额外收集器）和 span
  经 OTLP/HTTP（protobuf 或 JSON）推送到 OpenTelemetry collector，并经 UDP 推送到 StatsD / DogStatsD（计数器
  增量）。span 队列有界（满时丢弃并计数），推送失败计数且不重试，OTLP 每一步都有超时，支持采样比例。在 Docker
  里对 OpenTelemetry Collector 做端到端测试（`tools/otel/e2e.sh`）；fuzz 目标 `log_traceparent`、
  `export_http_response`、`export_otlp`。
- akio-core：`Metrics::collect_into` 与 `Telemetry::collect_all`（引擎序列以 `Families` 表示，与 Prometheus
  渲染一致）。

### 新增：读缓冲区、backlog 和 UDP 空闲超时的热更新；I/O 线程数调整

ADR-028（docs/adr/028-hot-reload-buffers-backlog-threads.zh-CN.md）：

- `Engine::reload` 现在会应用 **`read_buffer`**（每个 I/O 线程在两批事件之间替换缓冲区，已打开的
  连接从下一次读开始使用新大小；io_uring 在连接的接收重新挂起时把它们转到新的 provided-buffer 组）、
  **`backlog`**（对活的监听套接字重新 `listen`；新增 `akio_sys::set_backlog`）和
  **`udp_idle_timeout`**（重新设置已打开对端的定时器）。`ReloadReport::ignored` 现在列出
  `max_pending_responses`、`write_timeout`、`connect_timeout`、`udp_max_peers`、`udp_gro`。
  `Live` 为这三项新增 getter/setter。
- **`Engine::threads()` / `Engine::set_threads(index, n)`**：在 engine 运行时增减 TCP listener 或
  client 组的 I/O 线程（epoll、kqueue、io_uring）。扩容为每个新线程增加一个 `SO_REUSEPORT` 套接字
  （Linux）或共享套接字的克隆；缩容让编号最大的线程退役，它们把监听套接字交给其他线程（排队的连接
  不会被重置），并继续服务自己的连接直到关闭：连接从不在线程之间迁移。新增
  `Config::retire_timeout`（默认 `None`，可热更新），到期后优雅关闭退役线程仍在服务的连接。
  `LoopMetrics::retiring`，Prometheus `akio_loop_retiring`。UDP listener、DPDK 和启用 BPF 分流的
  listener 返回 `Unsupported`。
- akio-prefork：**原地重载**：`Controller::reload_in_place` / `Supervisor::reload_in_place` 和
  SIGUSR1 让每个 worker 执行 `Worker::on_reload` 钩子（不替换进程即应用新配置和线程数）；
  `Worker::reloads`、`Status::in_place_reloads`。
- 热路径不变（同轮 A/B 见 docs/BENCHMARKS.zh-CN.md 的“热更新”）。

### 新增：GitHub Pages 文档站点、书中示例的运行脚本

- `book/site.sh` 构建发布在 `lesismal.github.io/akio` 的站点：两本书、每页的语言切换与 API 链接、
  本地化的 404 页与全站 `404.html`，以及 `/api/` 下每个已发布 crate 的 rustdoc。
  `book/check-site.py` 在相同的基础路径下服务该站点，检查每个内部链接、资源与片段（包括各 crate
  rustdoc 指回手册的链接）、两本书页面一致，以及 404 处理。`.github/workflows/pages.yml` 运行这两者，
  并在发布 release 时或手动触发时部署；只在 release 时运行的 `book-deploy` 任务已移出 `ci.yml`。
  启用 Pages 是一次性的仓库设置。
- `book/check-guides.sh` 运行书中引用代码的每个程序：21 个 `guide-*` 示例（各自以 0 退出或失败）、
  只提供服务的示例（`guide-media`、`guide-media-rtsp`、`echo`、`udp-echo`、`hello`、`prefork-http`，
  从外部探测）以及 gRPC 一章生成的桩代码；在 Linux 上于私有网络命名空间中运行。在 macOS、Linux arm64
  与 Linux x86_64 上通过，epoll 与 io_uring（`AKIO_DEFAULT_BACKEND=uring`）均通过。
- `AKIO_DEFAULT_BACKEND=uring`（ADR-029，Linux）：未调用 `Listener::backend` 的 TCP listener 由 io_uring
  服务（非 strict：不可用时回退到 epoll 并给出警告）。显式选择的后端总是优先；UDP listener 与客户端线程
  不受影响；每次 `Engine::build` 读取一次。这是测试与诊断开关，使不改代码的程序（指南示例）也能在 io_uring
  上运行。没有公共 API 变化。
- `book/check-includes.py` 还会检查 `book/en` 与 `book/zh-CN` 章节相同，且各章的标题、引用、代码块、
  表格行与列表项一致。
- 文档与代码对齐：HTTP/3 上的 WebSocket 不再列为未完成；配置参考中的 `H3Config` / `H3ClientOptions`
  字段名与 QPACK 默认值、`DialOptions::proxy` / `max_redirects`、`AKIO_UDP_ECN` 与 `AKIO_LOG`；
  akio-quic 支持 v1 与 v2；示例表列出全部示例；中文 RTSP 一章补上认证一条。修复三处失效的 rustdoc
  链接（akio-log、akio-h3、akio-bittorrent）。

### 新增：HTTP/3 上的 WebSocket、QPACK 动态表、流式 HTTP/3 请求 body

均为新增（ADR-011，docs/adr/011-h3-websocket-qpack-streaming.zh-CN.md）：

- **HTTP/3 上的 WebSocket**（RFC 9220）。服务端宣告 extended CONNECT；
  `Context::upgrade_websocket` 以与 HTTP/1.1 相同的检查、子协议和 `permessage-deflate` 接受它，
  应答 `200`，并在请求流上承载 WebSocket，`WsHandler` / `WsSender` 不变。`Router` 把
  `websocket` 的 extended CONNECT 路由到该路径的 GET 路由，所以一个 `.get("/ws", ...)` 同时服务
  HTTP/1.1 和 HTTP/3。新增 `Request::protocol`（`:protocol`）。客户端：`H3Client::websocket` /
  `websocket_blocking` 与 `H3WsOptions`；被拒绝时返回 `H3Error::Status`。
- **QPACK 动态表**（RFC 9204），服务端在 `H3Config`、客户端在 `H3ClientOptions`（`H3Client::dial_with`）中配置：
  `qpack_max_table_capacity`（4096）和 `qpack_blocked_streams`（16）用于我方解码器（encoder/decoder
  stream、按顺序暂存被阻塞的字段段、确认、增量和取消），`qpack_encoder_capacity`（0，关闭）用于我方
  编码器，它只引用已确认的条目，因此从不阻塞对端。新增错误码 `code::QPACK_ENCODER_STREAM_ERROR` /
  `QPACK_DECODER_STREAM_ERROR`。服务端现在宣告 4 KiB 动态表：nghttp3（curl）和 OpenSSL QUIC 会立即
  使用。
- **HTTP/3 流式请求 body**：`BodyMode::Stream` 的 service 与 HTTP/1、HTTP/2 一样通过
  `Context::on_body` 随到随收，不受 `max_body_bytes` 限制；请求读取器从不暂存 DATA 负载。客户端：
  `H3Client::upload` 返回 `H3Upload`（`write`、`finish`、`queued_bytes`）。
- 互通：quic-go（双向 HTTP/3 WebSocket 与流式上传），Docker 中通过 libcurl 的 ngtcp2/nghttp3 和
  OpenSSL QUIC（nghttp3 会填充我方解码器的表）。新增 fuzz 目标 `qpack_dynamic`；`h3_frame` 和
  `h3_request` 覆盖 QPACK 流、被阻塞的字段段、extended CONNECT 和流式读取器。
- 编码器关闭时的 HTTP/3 吞吐：`quic-bench h3` 同轮 A/B 为不含这些功能的版本的 1.025 倍（gpu51 上
  88.13 万 vs 85.96 万 请求/秒，两次各 7 轮交替：1.024 倍和 1.027 倍，14 轮全部更快），每请求少约
  300 条指令（x86 callgrind）。完整到达的请求或响应（一个 HEADERS 帧、至多一个 DATA 帧）不经帧读取器
  和每流状态直接读取，客户端在加锁前解码；请求截止时间按 token 下标索引队列而不再哈希；请求在已持有的
  锁下直接打开流。两端都开启 QPACK 编码器时在该
  基准上慢 18%（请求很小，每个都要确认一次），这正是编码器默认关闭的原因。

### 变更：处处安全默认值、不阻塞事件循环的 I/O、更精简的热路径（ADR-009，docs/rules.zh-CN.md）

新的开发规则（docs/rules.zh-CN.md，改编自 fit）：绝不阻塞 I/O 线程、消息体流式且有界、背压联动、处处有超时和
带安全默认值的上限、热路径上构建时优先于请求时、验证与改动相称。代码已按这些规则审查；下列每个上限都有安全
默认值，0 / `None` 仍是显式的关闭方式。

**引擎（akio-core、事件循环、akio-tls）**
- `Config::write_timeout` 60 s（原为 `None`）；`Config::udp_max_peers` 65536（原为 `None`）；新增
  `Config::connect_timeout`（10 s），用于 epoll、kqueue 和 io_uring 上的 `Engine::dial`。
- 新增 `Config::max_pending_responses`（32）：排在未完成响应之后的流水线响应会暂停读取（并计入写水位线 /
  `max_queued_bytes`），不再无限堆积。
- TLS 握手超时：`ServerConfigBuilder::handshake_timeout` / `ClientConfigBuilder::handshake_timeout`
  （10 s），由事件循环通过新的 `Transport::handshake_timeout` 执行。
- 热路径：cork 状态改为原子量，无人等待时跳过 drain 锁，命令队列保留容量；每个流水线请求的无竞争加锁操作
  约从 7 次降到 4 次。

**HTTP 服务端（akio-http）**
- `HttpConfig::head_timeout` 10 s（slowloris；408）、`keep_alive_timeout` 75 s、`body_timeout` 60 s；
  HTTP/2 的 preface/SETTINGS 截止时间和空闲 GOAWAY。
- HTTP/2 Rapid Reset 与洪泛预算：`H2Config::max_resets`（每 30 s 100 次，含 MadeYouReset）、
  `max_control_frames`（每窗口 1000）→ GOAWAY ENHANCE_YOUR_CALM；所有流合计的 `max_conn_pending_bytes`
  （32 MiB）。
- 静态文件只在线程池上访问磁盘（16 线程、4096 排队，满时 503）；缓存命中留在 I/O 线程，压缩副本（及其不存在）
  被缓存，响应头每个条目只格式化一次，缓存分为 16 个 RwLock 分片。
- 请求路径：每个路由请求不再增减共享 `Arc`，405 的 `Allow` 预先计算，带消息体的请求只路由一次，metrics 的
  `in_flight` 按分片，响应过滤器内联存放，CORS / compress / limiter / csrf / request_id 不再每请求格式化或
  使用全局锁。流水线 HTTP/1.1 和 h2c 约 +3–4%（同一轮 A/B），普通 HTTP/1.1 在 1% 以内。

**HTTP 客户端（akio-http、akio-h3）**：HTTP/1 响应头 64 KiB、消息体 64 MiB、请求超时 30 s、空闲连接池每主机
32 个 / 总计 256 个、空闲 90 s 过期；HTTP/2 在缓冲前检查帧大小，头块上限 2 × `max_header_list`，消息体 64 MiB，
每个请求最多 32 个 push；HTTP/3 消息体 8 MiB、字段段 64 KiB、请求超时 30 s。新增 `ClientError::Timeout` /
`TooLarge`、`H3Error::TooLarge`。

**gRPC 与 arpc**：全局 `Mutex<Vec>` 截止时间线程被可取消、分片的截止时间服务取代（带截止时间的调用：gRPC ×17、
arpc ×278 调用/秒；不带：+1%）。`grpc-timeout` 限制在 `GrpcServer::max_deadline`（24 h）以内，
`GrpcClient::default_timeout`（30 s），`max_collect_bytes`（64 MiB）；arpc `Routes::max_streams_per_conn`
（1024）和 `call_timeout`（30 s）；每条消息更少的复制和加锁。

**WebSocket、媒体、WebRTC**：压缩（permessage-deflate）消息也受限（关闭码 1009）；帧头在栈上编码、缓冲区复用
（1 KiB 普通回显 +7–11%）。RTMP 分块读取器原地解析（原为 O(n²) 复制），未完成消息上限 32 MiB；没有关键帧时
HLS 分段在 `max_bytes` 处切分；hub 每路径 1024 个流 / 1000 个订阅者，WHIP 256 个会话，SRT 1024 个连接，RTMP
握手 10 s / 空闲 60 s，RTSP 会话超时被执行（60 s）且请求超时 10 s；`RtcServer` / `Endpoint::max_peers`（1024）。

**QUIC、HTTP/3、KCP**：每流和每连接的 QUIC 发送缓冲区上限（均为 16 MiB），配合 `Error::Overloaded` 和
`QuicHandler::on_stream_writable`；`receive_window` 10 MB（原为不限）；`ServerConfig::max_connections`
（10,000，无状态 CONNECTION_REFUSED）。HTTP/3 文件消息体只在流有空间时在线程池上读取。KCP `max_sessions` 4096
和 `KcpHandler::on_writable`。4 MiB 的每流默认值让 QUIC 单流批量传输慢约 2.5%，因此每流默认值与每连接相同（16 MiB 在 gpu51 上与基线持平）。

**SOCKS、mux、TURN、BitTorrent、log、DTLS**
- SOCKS / HTTP CONNECT：**目标地址默认只允许公网**（解析后拒绝回环、私网、链路本地、CGNAT、组播和保留地址，
  包括映射形式；BIND 和 UDP ASSOCIATE 同样适用）；握手 10 s、空闲 5 min、早期数据上限 256 KiB、CONNECT 的
  DNS 在有界线程池上解析。
- akio-mux 嗅探超时 5 s。TURN 分配按客户端分片（中继吞吐约 140k → 513k 数据报/秒）。BitTorrent tracker 的 DNS
  移出 I/O 线程，tracker 服务端 10 万个 swarm / 每 swarm 1000 个对端并带淘汰，uTP 入站表 1024。akio-dtls 在
  cookie 交换前限制重组缓冲。
- akio-log：可选的 `FmtLogger::non_blocking`（有界队列，满时丢弃并计数）；默认仍为同步。

### 新增：HTTP 与 WebSocket 客户端的重定向、超时、代理、系统根证书（ADR-010）

- 重定向，需显式开启：`client::RedirectPolicy`（默认 `none()`、`limit(n)`、`allow_https_downgrade`），
  配合 `Client::with_redirects`。跟随 301/302/303/307/308，方法与请求体遵循 RFC 9110 第 15.4 节，支持相对
  `Location`，重定向到其他源时删除 `Authorization` / `Cookie` / `Proxy-Authorization`，默认不跟随
  https → http，超过上限时返回 `ClientError::TooManyRedirects`；`ClientResponse::url` 是最终应答的 URL。
  WebSocket 握手通过 `DialOptions::max_redirects`（默认 0；`WsClientError::TooManyRedirects`）跟随重定向。
- 单请求超时：`ClientRequest::timeout` / `.timeout(d)` 与 `Client::with_timeout`，覆盖解析、连接、TLS、
  响应与重定向（`ClientError::Timeout`，连接被关闭）。`H2Client` 通过重置流来遵守它。
- 在调用线程之外解析域名：新增 `akio::dns::resolve`（无依赖的解析线程池，最多 4 个线程；IP 字面量直接应答），
  HTTP/1 与 WebSocket 客户端使用它。
- 系统根证书：`akio::tls::RootCerts::system()`（`SSL_CERT_FILE` / `SSL_CERT_DIR`、通过 `/usr/bin/security`
  读取 macOS 钥匙串、Linux/BSD 的 CA 证书包与目录）。**行为变化：**没有 `with_tls` 的 `Client` 和
  `DialOptions::tls = None` 现在对 `https://` / `wss://` 使用它，而不是报错。
- HTTP 代理：`akio_ws::proxy::Proxy`（在 `akio_http::client::Proxy` 重新导出；`all`、`http`、`https`、
  `no_proxy`，以及需显式调用的 `from_env`，读取 `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY`）、
  `Client::with_proxy`、`DialOptions::proxy`。`http://` 用绝对形式，`https://`、`ws://` 和 `wss://` 经
  `CONNECT`；代理 URL 中的凭据变成 `Proxy-Authorization: Basic`；被拒绝时是携带 `ProxyRefused` 的
  `io::Error`。
- 客户端所在 engine 优雅停机时，WebSocket 客户端以 1001（going away）关闭已打开的连接（以前以 1006 结束）。

### 新增：SOCKS5 BIND 与 UDP ASSOCIATE、SOCKS 访问控制钩子、`Engine::adopt_tcp`

- `akio-socks` 支持 SOCKS5 `BIND` 与 `UDP ASSOCIATE`（RFC 1928），默认均关闭
  （`Socks::bind(true)`、`Socks::udp_associate(true)`；`bind_timeout`、`udp_idle_timeout`）。
  UDP：每个关联一个转发 socket（engine 需要 `udp_client_threads`），按 IP 和端口识别客户端，丢弃
  分片，只转发来自客户端发送过的目的地的应答，随控制连接或空闲超时结束。BIND：在代理地址上监听，
  两次回复，接受到的连接带背压转发。
- `Socks::allow(|request| ..)`：覆盖 `CONNECT`（SOCKS5/4/4a）、`BIND`、`UDP ASSOCIATE` 以及每个 UDP
  目的地的访问控制钩子，新增 `Command`、`Dest`、`Request` 类型。拒绝时回复 2（SOCKS4：0x5b）或丢弃
  数据报。
- `Engine::adopt_tcp(stream, acceptor, on_error)` 把在 engine 之外 accept 的 TCP 流当作拨号连接来
  服务（epoll 与 io_uring）。
- 互操作：`tools/interop/socks/run.sh`（curl、PySocks、BIND 与 UDP 边界情况；以 Dante 作为参考
  服务器）。ADR-012。新增 API（`api/akio-socks.txt`、`api/akio-rs.txt`）。

### 新增：`AKIO_LOG` 过滤指令与编译期日志级别上限

- `akio::log::Filter`：从 env_logger 风格的指令（`info,akio_http=debug,akio_quic::conn=trace,akio_http::access=off`）
  得到按 target 的级别，只解析一次。`akio::log::init_from_env(default)` 安装按 `AKIO_LOG` 过滤的格式化
  logger；需显式调用，否则没有代码读取环境变量。`FmtLogger::filter` / `init_filtered` 接受在代码中
  构造的过滤器。
- akio-log 的 cargo feature `max_level_*` / `release_max_level_*` 与 `STATIC_MAX_LEVEL`，与 `log`
  crate 相同：超出上限的语句被编译掉。不开启时生成的代码不变（禁用的 `trace!`：x86_64 上
  0.400 → 0.401 ns，macOS 上二进制相同）。ADR-012。新增 API（`api/akio-log.txt`）。

### 新增：共享的 0-RTT 防重放存储（akio-tls）与兼容版本协商（akio-quic）

新增 API（ADR-013，docs/adr/013-shared-anti-replay-and-compatible-vn.zh-CN.md）：

- **`AntiReplayStore`**（akio-tls）：服务端记录已接受早期数据的 ClientHello 的地方。只有一个方法
  `check_and_insert(binder, ttl) -> io::Result<bool>`，须为原子操作，只针对本会接受早期数据的 ClientHello 在
  握手路径上调用。出错时**失败即关闭**（拒绝早期数据，客户端在握手后重发）。默认实现 `MemoryAntiReplay`（即原有
  的每配置一份、有界的记录，10 万条）现已公开。`ServerConfigBuilder::anti_replay_store(Arc<dyn AntiReplayStore>)`
  接入共享存储（Redis `SET key 1 NX PX ttl`，示意见本书 TLS 章节）；`ServerConfigBuilder::session_ticket_key([u8; 48])`
  让多个进程或多台机器上的服务端能接受彼此的票据。QUIC 服务端经由其 TLS 配置获得这两项。已接受的 ClientHello 现保留 30 秒（原为 20 秒）：10 秒新鲜度窗口的两倍，再加一个窗口
  容许共享存储的服务端之间时钟有偏差。
- **兼容版本协商**（akio-quic，RFC 9368 第 4 节）：`ServerConfig::prefer_version(Version)` 让以另一版本开始、
  并在 version_information 中列出偏好版本的客户端在握手内切换过去，不多花往返；ClientHello 跨多个包、Retry
  之后以及 0-RTT 时同样可用（0-RTT 包保持客户端的首个版本，RFC 9369 第 4.1 节）。默认关闭：服务端用客户端的
  版本应答。akio-quic 客户端总会跟随这种切换（无法解密的、伪造的另一版本 Initial 不会让它切换）。
- 测试：共享票据密钥与“远程”存储的两台 TLS 服务端拒绝从一台重放到另一台的 ClientHello（各自记录时则被接受），
  存储失败时拒绝早期数据，在模拟链路上对 QUIC 做同样的检查；模拟链路上的兼容协商（无额外往返、Retry 加 15%
  丢包、跨两个包的 ClientHello、跨切换的 0-RTT、v2 切到 v1、无偏好或客户端列表无 v2 时不切换、伪造的 Initial）。
  Fuzz：`quic_conn` 的连接对现在会切换到 v2，`tls_server` 也会运行 ClientHello 预读。互通：新增
  `tools/interop/quic/ngtcp2-cvn.sh`，在 Docker 中与实现了 RFC 9368 的 ngtcp2 1.11 双向验证（其客户端被 akio-h3
  切到 v2，含 0-RTT；akio-quic 被其服务端切到 v2 与 v1）；quic-go 未实现 RFC 9368，因此
  `tools/interop/quic/run.sh` 检查其客户端在偏好另一版本的服务端上保持原版本。
- 代价：未测出（BENCHMARKS.zh-CN.md，握手 A/B）。

### 变更：QUIC 会话票据与令牌绑定到 QUIC 版本（akio-tls、akio-quic）

RFC 9369 第 5 节（ADR-014，docs/adr/014-quic-version-bound-resumption.zh-CN.md）：

- 会话票据或 NEW_TOKEN 令牌属于签发它的连接所用的 QUIC 版本，兼容版本协商之后即协商出的版本。服务端只用
  客户端起始版本的票据恢复会话（其他版本的票据走不带 0-RTT 的完整握手），也只用该版本的令牌验证地址；
  Retry 令牌同样绑定版本。
- 客户端绝不在 v2 中出示 v1 的票据或令牌，反之亦然：只要自己支持，就以该服务端最新票据（没有票据时看
  令牌）的版本开始，而不是 `ClientConfig::version`。配置为 v1、被偏好 v2 的服务端切到 v2 的客户端，下次
  直接以 v2 开始并带 0-RTT 恢复，无需切换。
- 升级：此前签发的票据与令牌未绑定版本，QUIC 服务端不再接受（每个客户端多一次完整、地址未验证的握手）。
  TCP 上的 TLS 不受影响（格式 2 的会话仍可解码）。公开 API 无变化（隐藏的 `akio_tls::quic` 接口新增
  带版本的构造函数）。
- 测试：akio-tls 按版本区分票据（出示、拒绝、由 `set_ticket_version` 改版本、未绑定的握手互不使用）；
  akio-quic 按版本校验令牌；模拟链路上被切到 v2 的客户端以 v2 带票据、令牌与 0-RTT 恢复，v1 的票据不在
  v2 中使用。互通：`tools/interop/quic/ngtcp2-cvn.sh` 另外检查 ngtcp2 1.11 的客户端（它对被切到 v2 的
  连接得到的票据仍以 v1 重新开始）得到完整握手，以 v2 开始时带 0-RTT 恢复（跨切换的 0-RTT 仍有检查，
  使用共享票据密钥的孪生端口签发的 v1 票据）。

### 变更：没有 AVX-512 IFMA 的 CPU 上 Poly1305 使用 AVX2

在没有 AVX-512 IFMA 的 x86_64 CPU（Zen 2 与 Zen 3、大多数 Intel 客户端处理器）上，akio-crypto 的 Poly1305（因而
ChaCha20-Poly1305）对 512 字节及以上的连续分组在 AVX2 上以 2²⁶ 为基数每步吸收四个分组，原先是标量循环。在 Zen 4 上
通过 AVX2 路径测量：ChaCha20-Poly1305 加密 16–64 KiB +20%，1 KiB +7%（docs/BENCHMARKS.zh-CN.md）。有 IFMA 的 CPU
与 512 字节以下的消息不变。公开 API 无变化。

### 新增：静态文件多区间响应、打开文件缓存淘汰、段内部分匹配路由

- `files::Files` 对多个区间（`Range: bytes=0-9,500-599`）返回 `206` 与 `multipart/byteranges` 响应体
  （RFC 9110 14.6 节），各部分按请求顺序排列。重叠的区间及相距不足 80 字节的区间会被合并（14.2 节）；
  超出文件末尾的区间被丢弃，全部丢弃时才返回 `416`；超过 32 个区间、或各部分合计超过 1 MiB 的请求头会被
  忽略，直接发送整个文件。`If-Range` 与单区间时一样生效。格式错误的区间仍返回 `416`。
- 打开文件缓存（`Files::max_open_files`）满时淘汰最近最少使用的句柄（CLOCK），不再对新文件不经缓存直接
  发送；能发现被 rename 覆盖的文件（除大小与修改时间外还比较设备号与 inode），并移除已删除文件的条目。
- `Router` 模式可在一段内混合字面文本与参数：`/{name}.txt`、`/v{major:[0-9]+}.{minor}`、
  `/{owner}/{repo}.git`（ADR-007）。匹配为线性、段内不回溯；优先级为 静态 > 部分段 > 正则 > 参数 > 通配。
  查找仍不分配内存。含 `{…}` 组的静态段现在是模式，花括号不配对时注册即 panic。

无公共 API 变化（`api/akio-http.txt` 不变）。

### 新增：TLS record_size_limit、证书压缩与 OCSP stapling（akio-tls）

增量配置（ADR-008，docs/adr/008-tls-extensions.zh-CN.md）：

- **record_size_limit**（RFC 8449，TLS 1.3 与 1.2）：`ServerConfigBuilder::record_size_limit` /
  `ClientConfigBuilder::record_size_limit`（64 到 16385，默认 16385）。客户端总是发送自己的值，服务端在客户端
  发送时回以自己的值；之后双方写出的受保护记录按对方的限制切分，收到超过自己限制的记录报 `record_overflow`。
  早期数据遵循签发票据的那条连接上的限制。QUIC 中不使用。对端限制小于 16 KiB 时拒绝（实验性的）内核 TLS 卸载。
- **证书压缩**（RFC 8879，TLS 1.3，zlib 由 akio-deflate 提供；没有自研 brotli/zstd，因此只提供 zlib）：两个构建器
  上的 `certificate_compression(bool)`，**服务端默认开启**（证书链只压缩一次并复用，每次握手无额外开销），
  **客户端默认关闭**（解压收到的证书链约需 1–2 µs，约为内存中握手的 1%）。服务端的 CertificateRequest 提供压缩时
  客户端证书也会压缩。收到的消息最多解压到 128 KiB，长度必须与声明的一致。
- **OCSP stapling**：`ServerConfigBuilder::ocsp_response(der)` / `sni_ocsp_response(name, der)` 为请求它的客户端
  装订 DER 响应（TLS 1.3 放在 CertificateEntry 中，TLS 1.2 用 CertificateStatus；会话恢复时不发送）；
  `ClientConfigBuilder::ocsp_stapling(true)` 请求响应，新增的 `TlsInfo::ocsp_response` 保存收到的响应。**不做验证**
  （akio-x509 尚无 OCSP）；服务端只检查配置的值在结构上是成功的 `OCSPResponse`。
- ClientHello 现在带有 record_size_limit（6 字节）。`akio-tls` 依赖 `akio-deflate`。
- 修复：长度不对的 TLS 1.3 KeyUpdate 报 `decode_error`（原为 `illegal_parameter`；tlsfuzzer 的
  “large KeyUpdate message” 探测会随机失败）。
- 测试：带扩展的内存矩阵（两个版本、各密钥类型、双向低至 64 字节的限制、任一方关闭压缩、带 SNI 与会话恢复的
  OCSP）、反例、fuzz 语料；互通（`tools/interop/tls/run.sh`）覆盖 OpenSSL（OCSP 由 s_client 验证，与 Debian 的
  OpenSSL 3.5 双向 zlib 压缩，忽略 max_fragment_length）、Go（双向 OCSP）与 GnuTLS（双向 record_size_limit 与
  OCSP）；tlsfuzzer 的 `test-record-size-limit.py`、`test-tls13-certificate-compression.py` 与
  `test-tls13-client-certificate-compression.py`。握手性能不变（同批 A/B，docs/BENCHMARKS.zh-CN.md）。

### 新增：可插拔的指标收集器（ADR-015）

应用与协议指标出现在 engine 的 `/metrics` 端点上，不依赖第三方 crate。新模块 `akio::metrics`
（`akio_core::metrics`）：`Collector` trait、`Families` 快照（Prometheus 文本 0.0.4 或 JSON，或通过
`iter` / `get` 读取）、度量工具 `Counter`、`Gauge`、`Histogram` 与具名工具的 `Registry`、`fn_collector`、
`DEFAULT_BUCKETS`。`Telemetry::register_collector(collector, labels)` / `unregister_collector`、
`Telemetry::collect` 与 `Telemetry::render_prometheus`（先 engine 序列，再收集器），`observe::metrics_handler`
现在输出后者。现成的收集器：akio-http `HttpMetrics`（新增族 `akio_http_requests_by_version_total{version}`、
字段 `HttpSnapshot::by_version`、`observe::VERSION_LABELS`）、akio-quic `QuicServer`（`akio_quic_*`：连接、
两个方向的数据报与字节、发送与丢失的包、拥塞事件；总数包含已关闭的连接）以及 akio-tls `Tls::stats()` →
`TlsStats` / `TlsCounts`（`akio_tls_handshakes_total{side, version}`、`akio_tls_resumed_total`、
`akio_tls_early_data_total{outcome}`）。只有新增 API；engine 自身的序列不变。示例：
`cargo run -p akio-http --example guide-metrics`。

在安静主机上测量了 engine 遥测的开销（同一轮 A/B，docs/BENCHMARKS.zh-CN.md“遥测开销”）：HTTP/1.1
上没有可测的开销（关闭回调计时或把计数器编译掉为 0.998–1.006×）；echo 各行在噪声之内。带新版本计数的
`HttpMetrics::middleware()` 为原中间件的 0.997–1.005×。

### 变更：AVX-512 上短消息的 ChaCha20-Poly1305 更快

在具备 AVX-512 的 x86_64 上，akio-crypto 的 ChaCha20 处理四个分组时每个寄存器存放每个分组的一行（用于消息开头与
短尾部），不完整的最后一组在字节掩码下直接经内核处理而不经缓冲区，并按实测内核耗时为开头选四个或八个分组；
AEAD 的 Poly1305 不再经过流式缓冲区。Zen 4，同批 A/B：加密 64 B 408 → 481 MB/s（ring 的 0.83 倍 → 0.98 倍），
1 KiB 1.00 倍 → 1.08 倍，1400 B 0.99 倍 → 1.21 倍；解密 64 B 0.76 倍 → 0.85 倍；1 KiB 的 TLS 1.3
ChaCha20-Poly1305 记录相对 rustls + ring 1.09 倍 → 1.15 倍（docs/BENCHMARKS.zh-CN.md）。16 KiB 及以上不变。
公开 API 无变化。

### 变更：RSA 验签在 AVX-512 IFMA 上计算，约快 2.5–3.4 倍

在支持 AVX-512 IFMA 的 x86_64 上，RSA 公开运算 `sᵉ mod n`（验签，以及每个签名发出前的校验）对 2048、3072 与
4096 位模数改为以 2⁵² 为基数计算（新增 3072 与 4096 位的几乎 Montgomery 乘法），`e = 65537` 只需 18 次乘积
（原为 21 次）；构造公钥时用更快的长除法求 `R² mod n`，不再做 Montgomery 乘法。Zen 4，空闲机器上同一次运行的
A/B 对比：RSA-2048 / 3072 / 4096 PKCS#1 验签快 2.51 / 3.00 / 3.39 倍（ring 的 1.22 / 1.10 / 1.09 倍 → 3.07 /
3.30 / 3.70 倍），含密钥解析的验签快 2.31 / 2.76 / 3.04 倍（1.02 / 0.95 / 0.95 倍 → 2.35 / 2.64 / 2.90 倍），
签名快 2–4%；使用 RSA-2048 证书的 TLS 1.3 握手为 rustls + ring 的 1.67 倍 → 1.82 倍（docs/BENCHMARKS.zh-CN.md）。
没有 IFMA 时（以及 `AKIO_CRYPTO_PORTABLE=1`）更少的乘积与更快的除法同样有效：2048 位可移植验签为 ring 的
0.59 倍 → 0.70 倍。私钥模幂及其常数时间性质不变。没有公共 API 变化。

### 变更：每个 HTTP/3 请求的内存分配更少

`quic-bench h3` 两端合计，一个 HTTP/3 请求及其响应的分配次数从 21.6 降到 8.6：akio-quic 把流数据交给应用时
不再经过临时向量；akio-h3 把较小的响应头与请求头写进 akio-quic 的每线程池化缓冲区（隐藏的 `Bytes::pooled`，
不是公共 API），并原地加宽 HEADERS 帧的长度字段；akio-http 的 `Context` 自己持有请求，直到 `Detached` 或
WebSocket 升级需要共享它，`Headers` 内联保存前两个字段的位置（仍是 48 字节）。QPACK 写 `:status`、
`content-length` 与 date 行（每秒编码一次）时不再查静态表，请求头只做一次 UTF-8 检查。Zen 4，空闲机器上同一次
运行的 A/B 对比：HTTP/3 GET，单连接，64 个并发 820,741 → 883,127 请求/秒（1.08 倍）；HTTP/1.1 与 h2c 在噪声
范围内不变（docs/BENCHMARKS.zh-CN.md）。没有公共 API 变化。

### 修复：构建 io_uring 引擎的线程不再遭遇无端的 `EINTR`

`io_uring_setup` 会把调用线程挂到新 ring 上；ring 销毁时，内核的退出工作会向所有挂在上面的线程发送
类似信号的 task_work（`TIF_NOTIFY_SIGNAL`）。后端探测与每个 I/O 线程的 ring 原先都在调用
`EngineBuilder::build`（或 `Engine::set_threads`）的线程上创建，于是探测用的 ring 或之后引擎的 ring
销毁时，该线程可能被打断：内核不会重启的阻塞调用（例如带超时的 socket 读）随即以 `EINTR` 失败，
而这发生在构建之后很久、与 io_uring 毫无关系的代码里。现在 ring 的创建与探测都在一个短命的专用线程上进行，
该线程退出时内核即解除挂接；每个 I/O 线程仍在启用自己的 ring 时挂上。这正是 akio-socks 的
`udp_blocking_and_on_the_engine` 在 io_uring 下偶发失败的原因（负载下约每 100 次 3 次）：
中继各跳都已送达数据报，阻塞的 `recv_from` 却返回了 `EINTR`。新测试
`uring_engine_teardown_does_not_interrupt_the_building_thread`（akio 的 `engine` 测试）在修复前每次都失败。
公共 API 不变；I/O 路径不变。

### 修复：QUIC 客户端的 0-RTT 不再先于 Initial 发出

`akio_quic::dial` 在引擎线程上打开客户端的 UDP 套接字，在此之前发送的数据报暂存于积压队列。
原先套接字先登记、积压后发送，其间别的线程发送的数据（例如以 0-RTT 恢复的 `H3Client::dial`
之后立即发出的请求）会让 0-RTT 包先于 Initial 上线。服务端此时尚无 0-RTT 密钥，丢弃这些包，
请求在握手完成后以 1-RTT 重发、不带早期数据标记，尽管服务端已接受 0-RTT。恰在清空积压时入队的
数据报也可能滞留不发。现在在积压队列的锁内先清空积压、再登记套接字（迁移探测的套接字同样处理）。
这正是 akio-h3 `zero_rtt` 测试偶发失败的原因（负载下约百分之二），该测试现在用中继扣住服务端的
握手报文直到请求发出，并等待会话票据而不是休眠。公共 API 无变化。

### 修复：`akio_bittorrent::Client::close` 等待其线程退出

TSan 的首次运行（见下）报告了一处线程泄漏：`close` 关闭引擎与磁盘线程池后立即返回，因此之后 I/O 线程回调与 `Storage` 调用仍可能执行，而丢弃 client 会使这些线程脱离（detach）。现在 `close` 在引擎的 I/O 线程、磁盘线程池与维护线程都退出后才返回，因此不能在 client 自己的线程中调用（例如在 `Storage` 方法内）。

### 修复：HTTP 客户端不再拖住引擎的优雅关闭

`akio_http::client::Client` 在引擎优雅关闭期间仍把空闲的 keep-alive 连接留在连接池中，因此只要客户端发过请求，`Engine::wait` 就要等满整个 `Config::shutdown_timeout`（默认 10 秒）。现在空闲连接在关闭开始时立即关闭；有请求在途的连接先交付响应，然后关闭而不再放回连接池。

### 新增：AddressSanitizer 与 ThreadSanitizer 运行（`tools/sanitizers/`）

2026-11-16 首次用 ASan（含 LeakSanitizer）与 TSan 运行工作区测试：所有 crate 在 Linux arm64 Docker 中覆盖 epoll 与 io_uring，含 unsafe 代码的 crate 与引擎后端在 x86_64 上运行（包括 AVX-512/IFMA/VAES/BMI2 汇编路径）。没有内存错误、内存泄漏或数据竞争；上述线程泄漏是唯一的报告。`tools/sanitizers/run.sh` 按 crate 运行，可在 Docker 中或原生运行；重型 CI 任务 `sanitizers` 现在用它覆盖整个工作区，而不是原先的八个 crate。其中的 `rustc-wrapper.sh` 让 `compiler_builtins` 不插桩构建，否则在 aarch64 上使用 `-Zbuild-std` 时所有插桩二进制都会在启动时崩溃。为 TSan 调整了两个测试：`akio-sys` 的 `signal_to_pipe` 改为在等待的线程上触发信号（信号若落在阻塞于裸 futex 等待的线程上，TSan 永远不会执行其处理函数），akio-ws 的客户端测试按 `AKIO_TEST_TIMEOUT_SCALE` 缩放其 10 秒期限。

### 变更：RSA 签名在同一个 AVX-512 IFMA 循环中计算 CRT 两半

在支持 AVX-512 IFMA 的 x86_64 上，RSA 私钥运算的两个半模幂（模 p 与模 q）现在同步推进：同一个汇编循环的
每次迭代各推进一个数字步，两条串行约简链因此重叠，不再各自等待。Zen 4，空闲机器上同一次运行的 A/B 对比：
RSA-2048 PKCS#1 签名 3,867 → 5,231 次/秒（ring 的 1.63 倍 → 2.20 倍），RSA-3072 1,436 → 1,691（2.19 倍），
RSA-4096 753 → 870（2.55 倍）；使用 RSA-2048 证书的 TLS 1.3 握手为 rustls + ring 的 1.45 倍 → 1.69 倍
（docs/BENCHMARKS.zh-CN.md）。验签、其他 CPU 以及两个素数位数不同的密钥不变。仍是常数时间（没有依赖秘密数据的
分支，已在反汇编中检查）。没有公共 API 变化。

### 变更：TLS 记录加密和解密前不再预先清零输出

TLS 记录层在 AEAD 写入记录的密文或明文之前不再清零那段空间：akio-crypto 的 AES-GCM 与
ChaCha20-Poly1305 新增隐藏的 `encrypt_append` / `decrypt_append`，直接写入 `Vec<u8>` 的空闲容量（经由一个
很小的 `unsafe` 模块 `akio_crypto::fill`，只有每个字节都写入后才扩展向量；打开失败时不追加任何内容，并把已写
的字节清零）。akio-tls 仍是 `#![forbid(unsafe_code)]`。Zen 4 上的 TLS 1.3 记录（加密 + 解密，同一次运行
A/B）：AES-128-GCM +6.9–8.3%，AES-256-GCM +7.4–8.7%，ChaCha20-Poly1305 +3.3–6.4%（docs/BENCHMARKS.zh-CN.md）。
公开 API 不变。

### 新增：供应用自建转发使用的 `Conn::set_relayed`

基于 `hold_reads` / `on_drain` 自建的转发现在可以用 `Conn::set_relayed(true)` 跳过引擎按写水位暂停
读取的行为（`CONNECT` / 协议升级后的转发用 `akio_http::raw::RawConn::set_relayed`）。否则，转发到
只有能写时才读的对端会死锁：与 akio-socks 内部已修复的问题相同，现在应用代码也能避免。立即生效；
`Config::max_queued_bytes` 仍然适用。公开 API 为增量（快照已更新）。

### 更名：项目现在叫 `only`

crates.io 上的 `flash` 名称已被占用，因此项目从 **flash** 更名为 **only**（DEV-PLAN“1.0.0 发布决定”）。
所有 crate、路径、标识符与名称随之改变；下面的条目已经使用新名称。

|---|---|
| crate `flash`（`use flash::...`） | `only`（`use only::...`） |
| crate `flash-*`（代码中为 `flash_*`），目录 `crates/flash-*` | `only-*`（`only_*`）、`crates/only-*`：`flash-sys` → `only-sys`、`flash-buf` → `only-buf`、`flash-timer` → `only-timer`、`flash-pool` → `only-pool`、`flash-core` → `only-core`、`flash-epoll` → `only-epoll`、`flash-uring` → `only-uring`、`flash-tls` → `only-tls`、`flash-http` → `only-http`、`flash-ws` → `only-ws`、`flash-mux` → `only-mux`、`flash-socks` → `only-socks`、`flash-arpc` → `only-arpc`、`flash-grpc` → `only-grpc`、`flash-kcp` → `only-kcp`、`flash-quic` → `only-quic`、`flash-h3` → `only-h3`、`flash-ebpf` → `only-ebpf`、`flash-prefork` → `only-prefork`、`flash-dpdk` → `only-dpdk`、`flash-turn` → `only-turn`、`flash-webrtc` → `only-webrtc`、`flash-media` → `only-media`、`flash-bittorrent` → `only-bittorrent` |
| 环境变量 `FLASH_*`（`FLASH_TEST_BACKEND`、`FLASH_UDP_GSO`、`FLASH_UDP_GRO`、`FLASH_PREFORK_*`、`FLASH_CHAOS*`、`FLASH_DPDK_*` 等） | `ONLY_*` |
| Prometheus 指标 `flash_*`（`flash_connections_open`、`flash_http_requests_total`、`flash_tls_handshake_failures_total` 等） | `only_*` |
| 日志 target `flash`、`flash_http::access`、`flash_webrtc` 等 | `only`、`only_http::access`、`only_webrtc` 等 |
| 线程名 `flash-io-*`、`flash-pool`、`flash-quic-timer` 等 | `only-io-*`、`only-pool`、`only-quic-timer` 等 |
| `flash_media::srt` 中的别名 `FlashConn` | `OnlyConn` |
| API 快照 `api/flash-*.txt`、工具的 Docker 镜像与卷 `flash-*` | `api/only-*.txt`、`only-*` |

在仓库本身改名之前，GitHub 仓库与文档站点仍使用 `lesismal/only` 的 URL。

### 评估：io_uring 注册文件、`SEND_ZC`、`MSG_RING` 唤醒、基于 ring 的发送（未采用）

- 在 Linux 7.0 / Ryzen 7 7800X3D 上按“同一轮内提升至少 3%、其他场景不退步”的规则测量
  （docs/BENCHMARKS.zh-CN.md，“io_uring 特性评估”）；没有一项达标，因此 io_uring 后端保持不变。`SEND_ZC`
  在 16 KiB 到 256 KiB 时慢 12–27%，每请求 CPU 多 10–36%（回环总是拷贝）；没有 ring 的线程发出的
  `MSG_RING` 唤醒（`IORING_REGISTER_SEND_MSG_RING`）在 `spawn_blocking` 往返上 +1.5–4.8%，其他场景
  −1.3% 到 +0.2%；注册 ring fd 为 −3.6% 到 +0.5%；注册文件在引擎中没有可节省的东西（稳态下每个请求
  不提交任何条目）。基于 ring 的发送（`IORING_OP_SEND`）在裸 ring 上 +1–4%、每请求 CPU 少 2–6%，但需要
  重新设计共用的写路径（写来自任意线程），留作后续工作。
- 新的测量工具：akio-uring 中被忽略的 `eval_server` 测试（`src/eval.rs`，直接在 ring 上运行的最小
  HTTP/1.1 应答程序：`write` / `SEND` / `SEND_ZC`，可选 direct accept 与注册文件）以及
  `tools/bench/uring-eval.sh`。它用到的额外 io_uring 绑定（`SEND`、`SEND_ZC`、direct accept、固定文件
  close、稀疏 `REGISTER_FILES`、`MSG_RING` 与 `REGISTER_SEND_MSG_RING`）只在测试中编译。公共 API 不变。

### 新增：TLS 1.3 早期数据与 QUIC 0-RTT（需显式开启，带防重放）

- **`akio-tls`**：早期数据（RFC 8446 第 4.2.10 节），双方默认关闭。
  `ServerConfigBuilder::early_data(max_bytes)` 签发带 `max_early_data_size` 的票据，并在票据的第一个
  PSK、密码套件、ALPN 协议与 SNI 名都一致时接受早期数据（HelloRetryRequest 之后绝不接受；超量为
  `unexpected_message`）；它在握手完成前被读取，以 EndOfEarlyData 结束。`ClientConfigBuilder::early_data(true)`
  把应用在握手前写入的数据作为早期数据发送（不超过票据上限），服务端拒绝时（包括 HelloRetryRequest
  之后）在握手后重发。新增 `EarlyData`（`NotAttempted`、`Pending`、`Accepted`、`Rejected`）与
  `TlsInfo::early_data` / `early_data_len`。
- **防重放**（开启早期数据时始终生效）：票据年龄的 10 秒新鲜度窗口（RFC 8446 第 8.3 节），以及每个
  `ServerConfig` 一份被接受 ClientHello 的 PSK binder 记录，保留 20 秒、上限 100,000 条（第 8.2 节）：
  重放的 ClientHello 其早期数据被拒绝，记录满时拒绝早期数据直到条目过期。不覆盖共享票据的多个进程或
  机器（已在文档中说明）。
- **`akio-quic`**：0-RTT（RFC 9001 第 4.6 节），`ServerConfig::zero_rtt` / `ClientConfig::zero_rtt`
  （默认关闭）。恢复会话的客户端从记住的传输参数起步（RFC 9000 第 7.4.1 节），`dial` 后立即打开流并以
  0-RTT 包发送（v1 与 v2），合并在 Initial 之后。服务端只在限额与签发票据时相同的情况下接受 0-RTT，
  以 0.5-RTT 应答；客户端重发被拒或丢失的 0-RTT 数据（Retry 之后以 0-RTT，否则以 1-RTT）。新增
  `Connection::early_data` 与 `Connection::is_early(stream)`。
- **HTTP**：akio-h3 给以 0-RTT 到达的请求加上 `Early-Data: 1`（RFC 8470），配置开启时 `H3Client` 以 0-RTT
  发送请求；TLS 上的 akio-http 标记作为早期数据到达的 HTTP/1.1 请求（以及以早期数据开始的连接上的每个
  HTTP/2 请求）。处理函数对不能安全重复的请求回 `425 Too Early`。
- 测试：TLS 状态机（接受、拒绝、HelloRetryRequest、重放、过期的票据年龄、ALPN/SNI 绑定、
  `max_early_data` 上限），模拟网络上的 QUIC（接受、拒绝、0-RTT 包丢失、Retry、重放的首批包、v2），
  回环上的 QUIC、HTTP/3 与 TLS 上的 HTTP/1.1。互通：与 quic-go 双向的 v1 与 v2 0-RTT
  （`tools/interop/quic/run.sh`），与 OpenSSL `s_client` / `s_server -early_data` 双向的早期数据，接受与
  拒绝两种情况（`tools/interop/tls/run.sh`）。0-RTT 包与早期数据握手的 fuzz 种子。
- 另外：等待密钥后才处理的包、0-RTT / 0.5-RTT 包不再产生 RTT 样本；在途的 0-RTT 包不会推迟握手的探测
  定时器。
- 安全：早期数据与 0-RTT 没有前向保密，并且可能被单个服务端的记录之外的方式重放；README 与指南说明了
  何时（不）应开启。

### 新增：`akio-quic` 的 ECN、BBR、客户端迁移、preferred_address 与 QUIC v2

- **ECN**（RFC 9000 第 13.4 节、RFC 9002 第 7.1 节），`TransportConfig::ecn`（默认开启）：Linux 上
  以 ECT(0) 发送，在 ACK_ECN 帧中报告收到的码点；用十个包的测试期和对端计数验证路径，CE 标记视为
  拥塞事件，清除、改写或丢弃带标记包的路径回退为不带标记发送。新增
  `ConnectionStats::ecn_capable` / `ecn_ce_events`。UDP 层逐个数据报传递码点：接收时用
  `IP_RECVTOS` / `IPV6_RECVTCLASS`，发送时每条 `sendmmsg` 消息带一个 `IP_TOS` / `IPV6_TCLASS`
  控制消息（`akio_sys::enable_ecn`、`ecn_available`、`RecvBatch::ecn`、`Batch::push_ecn`；
  `AKIO_UDP_ECN=0` 关闭）。
- **BBR**：`Congestion::Bbr` 不再运行 CUBIC，而是基于投递速率采样的 BBRv1 模型与状态机，加上
  BBRv2/v3 对丢包或 CE 标记超过 2% 的轮次的上限。在测试机上用网络命名空间加 netem（100 Mbit/s、
  40 ms RTT、双向各回显 40 MB）：1% 丢包时 73 对 CUBIC 的 5 Mbit/s，60 个包的缓冲时 75 对 36 Mbit/s，
  干净的深缓冲上都是 84 Mbit/s。实验性。
- **客户端迁移**：`Connection::migrate(&engine)` 把客户端连接迁到新的本地 UDP socket 或服务端的
  首选地址，先用一个未用过的连接 ID 探测新路径；探测无回应时留在原路径。新增
  `Connection::preferred_address()`、`Error::Migration`。
- **preferred_address**：`ServerConfig::preferred_address(addr)` 提供首选地址（连接 ID 序号 1 及其
  重置令牌）；`QuicServer` 现在实现 `Clone`，同一个服务端可在第二个监听器上服务该地址。
- **QUIC 版本 2**（RFC 9369）：`Version`、`ClientConfig::version`、`ServerConfig::versions`、
  `Connection::version()`。服务端接受 1 和 2；收到版本协商包的客户端在双方都支持的版本上重新开始
  一次，并以 RFC 9368 的 version_information 参数防降级。未实现兼容版本协商（在握手中切换版本）。
- 互通（`tools/interop/quic/run.sh`）：与 quic-go 双向的版本 2（停在 quic-go 第一次密钥更新之前：
  quic-go v0.62 对版本 2 的密钥更新用了版本 1 的标签，与 RFC 9369 第 3.3.2 节不符）、双向客户端迁移
  （我方使用 BBR），以及 Linux 上与 quic-go 的 ECN 验证。
- 对来自其他地址的路径探测的回应现在使用单独的连接 ID（RFC 9000 第 9.5 节）；quic-go 的迁移客户端
  需要这一点。
- 未完成：0-RTT。

环回基准上的开销（`quic-bench`，测试机，CPU 2–5，与合并基点交替五轮取中位数）：bulk 18,704 →
18,288 Mbit/s（−2.2%；`AKIO_UDP_ECN=0` 时 −1.5%），HTTP/3 839,148 → 824,949 req/s（−1.7%；
−1.0%），完整握手 9,725 → 9,615/s（−1.1%；−0.8%）。ECN 的部分来自每个数据报的控制消息与 ACK_ECN
计数。

### 评估：内核 TLS 卸载（未采用，实验性 feature）

- 在 Linux 7.0 / Ryzen 7 7800X3D 上用 TLS 上的 HTTP/1.1 测量了握手后把 akio-tls 的记录密钥交给 Linux
  内核（kTLS）的方案（`tools/bench/ktls.sh`）：内核的软件 TLS 在 1 KiB 响应时为 akio-tls 自己记录层的
  0.83 倍，16 KiB 时 0.65 倍，256 KiB 时 0.40 倍，用 `sendfile` 发送 10 MB 文件对比 akio-tls 的 `pread`
  加加密为 0.48 倍，每字节服务器 CPU 为 1.3 到 2.5 倍（docs/BENCHMARKS.zh-CN.md，“内核 TLS（kTLS）
  评估”）。它没有接入 `Tls` 或引擎。
- 卸载代码保留下来以便重新测量，放在 `akio-tls` 新增的**实验性** feature `experimental-ktls` 之后（默认
  关闭，不在 semver 承诺之内，无公共 API）：阻塞测试流（`akio_tls::stream`，隐藏）可在握手后卸载
  （TLS 1.3 与 1.2，AES-128/256-GCM 与 ChaCha20-Poly1305，告警、close_notify、NewSessionTicket，以及
  Linux 6.14+ 上的双向 KeyUpdate，回退到用户态），并配有 `ktls-bench` 示例、`tls-interop --ktls` /
  `AKIO_INTEROP_KTLS=require tools/interop/tls/run.sh`（对 OpenSSL 与 Go 107/107 通过）以及
  `crates/akio-tls/tests/ktls.rs`（没有 `tls` 内核模块时跳过）。`akio-sys` 新增隐藏的 `ktls` 模块
  （`TCP_ULP`、`SOL_TLS`、记录类型 cmsg），`linux/tls.h` 的结构体在布局测试中与 `libc` 对照。
- 文档：README、book 的 crate 列表与 fib 迁移指南中过时的“底层为 rustls”说法，以及 ROADMAP 的 TLS 行，
  已改为实际情况（自研 TLS 1.3 / 1.2）。

### 性能：`akio-crypto` 中基于 VAES-AVX2 的 AES-GCM，AVX-512 内核内的掩码尾部

公开 API 不变（新增仅供测试与基准测试使用的 `#[doc(hidden)]` `AesGcm::with_cipher_avx2` 与 `AesGcm::kernel`）。

- 具备 VAES、VPCLMULQDQ 与 AVX-512 的 x86_64：整条消息在 512 位内核的一次调用中完成。不超过 256 字节的
  AAD 在内核中做 GHASH，最后一个不完整的组（1 到 255 字节）用 AVX-512 字节掩码加载与存储，不再走 128 位路径，
  长度块与 `E(J0)` 在同一次调用中给出标签；256 字节以下的消息把 AAD、数据与长度块放在一次归约里。
  AES-128-GCM 加密 1 KiB 7,902 → 10,433 MB/s（ring 的 1.00 倍 → 1.32 倍），1400 B 8,356 → 10,632（1.10 倍 →
  1.46 倍），64 B 1,204 → 1,383（1.11 倍 → 1.29 倍）；解密 1 KiB 1.04 倍 → 1.22 倍；16–64 KiB 不变（1.16–1.18 倍）。
- 具备 VAES 与 VPCLMULQDQ 但没有 AVX-512 的 x86_64（Zen 3、Alder Lake / Raptor Lake）：新增 VAES-AVX2 内核，
  每次迭代用 8 个 256 位寄存器处理 16 个分组，每组一次 GHASH 归约，处理完整的 256 字节组（其余部分走 128 位
  路径）。在关闭 AVX-512 内核的 Zen 4 上测得（没有 Zen 3 可用）：为这些 CPU 之前所用 128 位内核的 1.55–2.35 倍
  （AES-128 加密 16 KiB 6,310 → 12,671 MB/s）。
- `akio-tls` 的 TLS 1.3 记录随之提升：AES-128-GCM 1 KiB 为 rustls + ring 的 1.51 倍 → 1.58 倍，16 KiB 1.56 倍 →
  1.60 倍。记录层在 AEAD 写入之前仍先把输出清零：把明文复制进来再原地加密在 16 KiB 上慢 6%，复用缓冲区只是把
  memset 换成复制，而跳过清零（16 KiB 快 10%）需要在 `#![forbid(unsafe_code)]` 的 crate 中使用 `unsafe`，因此
  没有这样做（docs/BENCHMARKS.zh-CN.md）。
- 测试：每个内核（AVX-512、AVX2、128 位、可移植）在 0..=600 的每个长度、若干大长度、0..=300 及 512 以上的每种
  AAD 长度上互相比较，覆盖未对齐、原地与非原地，并跑 CAVP 与 Wycheproof 向量；`crypto_aead` 模糊测试目标也比较
  AVX2 内核。在 Zen 4 上原生运行，也设置 `AKIO_CRYPTO_PORTABLE=1` 运行。
- `unsafe`：`gcm::hw` / `gcm::hw::vaes` 增加 5 个块与 1 个 `unsafe fn`（AVX2 内核的两个 `asm!` 块、整条消息的
  调用），见 docs/unsafe-review.zh-CN.md。Miri 永远不会执行到 `asm!`。

### 修复：io_uring 在读取暂停后仍调用 `on_data`

- `akio-uring`：连接的输出队列达到 `Config::write_high_watermark`，或处理器调用了
  `hold_reads(true)` 后，后端会取消多次接收（multishot recv），但在取消生效前已到达的完成事件（机器
  快、对端持续灌数据时可达十几个 16 KiB 的读取）仍会交给 `on_data`。echo 类处理器于是越过水位线一直
  排队到 `max_queued_bytes`，得到 `Error::Overloaded`；`hold_reads` 也没有真正暂停读取。这使得在
  16 线程、Linux 7.0 的机器上用 io_uring 运行时 `chaos_engine` 每次都失败（"echo send failed:
  overloaded"）。现在这些输入按顺序留在连接里（其后的 EOF 也一样），读取恢复时再交付，与 epoll、
  kqueue 直接停止读取的行为一致。API 不变。

### 修复：SOCKS 与 HTTP CONNECT 隧道在背压下可能卡死

- `akio-socks`：隧道（SOCKS5/4/4a 或 HTTP `CONNECT`）在转发大量数据时可能永久停住。引擎的写背压
  （`Config::write_high_watermark`）在上游连接有排队的客户端数据时会暂停读取该上游，但这些读取的数据
  是发往客户端的，并不进入这个队列。上游如果在自己的写被阻塞时不读（echo 服务器、大多数请求/响应式
  服务器），就会等代理，而代理也在等它。表现为负载较高时 `socks5_ipv4_domain_and_backpressure` 偶尔
  卡住 10 秒（kqueue、epoll 与 io_uring 都会）；先发送再读取的上游则每次都会卡住。现在隧道两端只由
  转发自身的暂停/恢复来调节。各后端（epoll、kqueue、io_uring、DPDK）都遵循新增的隐藏方法
  `ConnInner::set_relayed`。公共 API 不变。

### 性能：`akio-h3` 的 HTTP/3 请求处理，`akio-quic` 中带密钥的快速哈希

单连接 64 个请求在途的 HTTP/3 GET 从 429,038 升到 838,721 请求/秒（1.95 倍，交替运行七轮取中位数；
AMD Ryzen 7 7800X3D，回环，CPU 2–5）；QUIC 批量传输 +5%，握手持平。profile 中内存分配器从 31.8% 降到
11.2% 的采样，SipHash 从 7.3% 降到 0.1%。API 不变；与 quic-go 和 fib 双向互通测试通过。

- akio-h3：请求与响应的帧直接在收到的流数据上原地读取（只缓冲末尾不完整的帧）；字段段解码到一个复用的
  扁平缓冲区，一次性做 UTF-8 校验，再复制一次进请求或响应的 `Headers`；以前每个字段要两个 `Vec`，
  每个名字和值各一个 `String`，外加第二份头部列表。
- akio-h3：HEADERS 帧直接用 QPACK 编码进输出缓冲区，`:status`、`date`（每线程每秒格式化一次）和
  `content-length` 直接写在那里，不再先加进响应头；静态表引用按名字长度查找，不再用两个 SipHash
  映射；响应的 HEADERS、不超过 16 KiB 的响应体和 trailer 一次写给 QUIC（更大的响应体随后发送，不复制）。
- akio-h3：一次收全的请求不进入流表就读完；流表改用乘法折叠哈希（大小受我们授予的流数量上限约束）。
- akio-quic：endpoint 的连接 ID 表、连接表与客户端 socket 表（按对端地址）改用每张表各取新随机密钥的
  哈希（64×64→128 位乘法折叠），不再用 SipHash；客户端可以选择第一个 Initial 的连接 ID，密钥使得
  无法预先算出相互碰撞的 ID。连接 ID 只对实际使用的字节做哈希。单看这一项，批量传输 +3%（每个数据报
  查一次表）；HTTP/3 一个数据报承载许多请求，几乎看不出差别。
- akio-quic：按序到达的流确认直接前移发送缓冲区的头部，不再经过已确认区间树（每次确认分配并释放一个
  节点）；流发送缓冲区的第一块数据内联保存，只写一次的流不需要分配队列。
- akio-http：`Response::text` 与 `Response::with_body` 一次分配好头部存储，不再逐个字段扩容。

### 性能：`akio-crypto` 中基于 AVX-512 与 IFMA 的 ChaCha20-Poly1305，TLS 记录非原地加解密

在 x86_64 上，ChaCha20-Poly1305 加密 16 KiB 为 4,597 MB/s（之前 1,752，ring 的 1.30 倍），1400 B 为
2,541（1,070，ring 的 0.96 倍），64 B 为 412（283，0.83 倍）；使用 TLS_CHACHA20_POLY1305_SHA256 的
TLS 1.3 记录在 16 KiB 时从 rustls + ring 的 0.55 倍提升到 1.42 倍，1 KiB 时从 0.64 倍提升到 1.02 倍
（AMD Ryzen 7 7800X3D；docs/BENCHMARKS.zh-CN.md）。API 不变。

- ChaCha20 在 zmm 寄存器中每次迭代处理 16 个分组，使用 `vprold` 循环移位，消息余下部分用一组 16、8（ymm）
  或 4（xmm）个分组处理，均为 `asm!` 内核（`chacha::hw::avx512`；AVX-512 intrinsic 在 MSRV 上不稳定）。
  没有 AVX-512 的 CPU 仍走 AVX2 路径。
- 对 256 字节及以上的连续分组，Poly1305 在 AVX-512 IFMA 上每步处理 8 个分组（`chacha::hw::ifma`，在 44 位
  limb 上使用 `vpmadd52luq` / `vpmadd52huq`），经 `Feature::Ifma` 检测；其余情况，以及其他 CPU 与 aarch64
  上，用 2⁶⁴ 进制的标量循环替换 44 位两分组循环（AVX2 路径上 16 KiB 快 1.3 倍）。
- `ChaCha20Poly1305::encrypt_detached_from` / `decrypt_detached_from`（`#[doc(hidden)]`，与 AES-GCM 的相同）：
  akio-tls 非原地加解密 ChaCha20-Poly1305 记录，不再先复制。`new_avx2` / `new_portable`（`#[doc(hidden)]`）
  把密钥固定在较窄的路径上，供测试、`crypto_aead` 模糊测试目标与 `examples/chacha-sizes.rs`（按长度与 ring
  对比）使用。
- 正确性：0..=600 的每个长度与若干大长度经过 AVX-512 / IFMA、AVX2 与可移植三条路径，覆盖未对齐、原地与
  非原地、伪造标签、接近回绕的计数器，Poly1305 覆盖全 1 分组与极端的 `r` / `s`，在 Zen 4 上分别在设置与不设置
  `AKIO_CRYPTO_PORTABLE=1` 时原生运行。`unsafe`：+6 个块，+2 个 `unsafe fn`（docs/unsafe-review.zh-CN.md）。

### 新增：`akio-crypto` 中 P-256 与 X25519 的 aarch64 汇编（尚未做性能测试）

aarch64 上 P-256 的域与群阶运算以及 X25519 阶梯的域运算改用内联汇编（`ec::hw_aarch64`、
`curve25519::hw_aarch64`），与 x86_64 的 BMI2 + ADX 代码对应；API 不变。

- P-256：模 `p` 与模 `n` 的 Montgomery 乘法与平方、加法、减法、`2ᵏ·a` 与 `3·a`，四个 64 位 limb，
  `MUL`/`UMULH` 求积，`ADDS`/`ADCS`/`SUBS`/`SBCS` 进位链，`CSEL` 修正；模 `p` 的约简只用移位与减法（同
  OpenSSL 的 `ecp_nistz256-armv8`），模 `n` 的约简中四个 limb 乘积有两个用移位代替。与 x86_64 一样，`P256`
  分派到建立在这个域上的孪生曲线；求逆是 safegcd（可移植的 divsteps），最后一次乘法用汇编，孪生曲线沿用
  `Curve::jac_*` 钩子的可移植默认实现（点运算公式、查表、4 位梳形表），运行在汇编域运算之上。
- X25519：阶梯的域运算使用四个 64 位 limb（每次乘积 16 个 `MUL` + 16 个 `UMULH`，而 2⁵¹ 进制需要 25 个
  128 位乘积），用 `CSEL` 按 `2²⁵⁶ ≡ 38` 折叠，交换用掩码。
- 所有 ARMv8.0 CPU 都有这些指令：aarch64 上 `hardware_features()` 报告 `umulh`；
  `AKIO_CRYPTO_PORTABLE=1` / `set_portable(true)` 切回可移植实现，Miri 永不执行这些汇编。
- 正确性：在随机值、边界值以及 20,000–50,000 次相互依赖的运算链上与可移植域运算做差分测试，孪生曲线与
  可移植曲线比较（密钥生成、ECDH、签名、验签），RFC 7748 向量（包括 1,000,000 次迭代，`--ignored`）与
  Wycheproof，均在 macOS（Apple 芯片）与 arm64 Linux 上运行。已反汇编秘密路径的 release 代码：汇编中没有
  条件分支，周围代码只有循环计数、公开边界、CPU 特性检查与最后的无穷远点判断。
- **尚未做性能测试**：设计依据指令数；在实测之前不声称 aarch64 上有任何加速。

### 性能：`akio-http` 中 HTTP/2 与流水线 HTTP/1 的热路径

在自研替换完成后重新剖析（DEV-PLAN“性能优化”）；API 不变。

- HTTP/2：帧直接在读缓冲区中原地解析（不再每帧复制一次，剩余字节每次读只移动一次）；解码出的头部字段放进
  一个复用的缓冲区，而不是每个字段两个 `Vec`；头部块直接 HPACK 编码进输出缓冲区，`:status`、`date` 与
  `content-length` 也直接写在那里；能放进一个 DATA 帧且不超过流控窗口的响应体不再经过流的发送队列；
  流表用乘法折叠哈希代替 SipHash。
- HTTP/2：一次读所产生的一切（包括服务在 I/O 线程上发出的响应）在这次读处理结束时一次性交给连接写出
  （一批只产生一个 TLS 记录，而不是每个响应一个）；处理读期间其他线程发出的响应并入这一批，其余时候立即发出。
- HTTP/2 流控：连接与流的接收窗口在欠下四分之一时才归还，而不是每个 DATA 帧两个 WINDOW_UPDATE。
- HTTP/1：请求头先按最多 32 个字段解析（只在需要时才用 100 个），分帧所需的字段（`Host`、`Connection`、
  `Content-Length`、`Transfer-Encoding`、`Expect`）一次遍历找出。
- Ryzen 7 7800X3D，服务端 4 个线程（epoll）：h2c 64 连接 × 16 流 2.28M → 4.05M 请求/秒（1.78 倍，
  现为 fib 的 1.25 倍），h2c 16 × 128 2.37M → 4.71M，TLS 上的 HTTP/2 1.58M → 4.03M（2.5 倍，fib 的 1.33 倍），
  HTTP/1.1 流水线 ×16 3.99M → 4.26M（+7%，fib 的 1.14 倍）。h2spec：147/147。表格见 docs/BENCHMARKS.zh-CN.md；
  压测脚本（`tools/bench`，新增 README）在没有 wrk 时用 `h2load --h1` 驱动 HTTP/1.1，并新增了 TLS 上的
  HTTP/2 与多流用例。

### 性能：`akio-crypto` 的 CPU 指令加速

`akio-crypto` 现在在 CPU 支持时使用 CPU 指令（运行时检测），每条路径都以常数时间的可移植实现作为回退
（DEV-PLAN“性能优化”）；API 不变。

- x86_64：SHA-1 / SHA-256 使用 SHA-NI，AES-NI CTR 一次 8 个分组，AES-GCM 的 PCLMULQDQ GHASH（每次归约
  8 个分组）与 CTR 单趟融合，CRC-32 与 CRC-32C 使用 PCLMULQDQ 折叠以及 SSE4.2 `crc32` 指令，AVX2 ChaCha20
  （8 个分组）。
- aarch64：ARMv8 SHA1/SHA2、ARMv8 AES CTR、与 CTR 融合的 PMULL GHASH、ARMv8 CRC32 指令；ChaCha20 使用由
  编译器向量化的 4 分组并行布局（其他平台的可移植路径也是它）。
- 安全 Rust：44 位 limb 的 Poly1305（每步两个分组）；P-256 的专用 Montgomery 约简、加法链求逆、`[k]G` 的
  有符号仿射点梳形表以及无需求逆的 Jacobian wNAF 验签；Ed25519 交错 wNAF 验签；Curve25519、NIST 域与 RSA
  的专用平方；定长 RSA Montgomery 乘法；其余求逆使用窗口幂运算。
- `unsafe` 仍只出现在指令模块（`aes::hw`、`gcm::hw`、`hash::hw`、`crc::hw`、`chacha::hw`）中，每次调用前
  都经过检测（docs/unsafe-review.zh-CN.md）。`AKIO_CRYPTO_PORTABLE=1` 强制使用可移植实现（测试、基准）；
  Miri 运行的也是它。
- Ryzen 7 7800X3D 单核：SHA-1 3.6 倍、SHA-256 6.5 倍（与 RustCrypto crate 持平），AES-128-GCM
  364 → 6 484 MB/s，CRC-32 2.7 → 20 GB/s，ChaCha20-Poly1305 3 倍，P-256 验签 1.67 倍 / 签名 1.46 倍，Ed25519
  验签 1.49 倍，RSA-2048 签名 1.38 倍；TLS 1.3 握手 1.5 倍，16 KiB AES-GCM 记录 15 倍（分别为 rustls + ring
  的 0.60 倍与 0.64 倍）。表格见 docs/BENCHMARKS.zh-CN.md。

### 性能：更快的 TLS 1.3 握手（`akio-crypto` 中的 P-256 与 X25519）

握手的性能剖析中曲线运算占 98% 以上；API 不变（`tools/api/public-api.sh` 无变化）。在基准主机上单核、
内存中与 rustls 0.23 + ring 对比：X25519 完整握手 3,055 → 5,027 次/秒（rustls 的 0.61 倍 → 1.00 倍），
secp256r1 2,306 → 4,552 次/秒（0.45 倍 → 0.89 倍）。

- x86_64 上带 BMI2 + ADX 时（运行时检测，`cpu` 新增特性 `adx`）的 P-256：模 `p` 与模群阶的 Montgomery
  乘法与平方、加法、减法与小倍数运算用内联汇编实现（`mulx`、`adcx`/`adox`、`cmov`；新的硬件模块
  `ec::hw`）。这些运算在一个“孪生”曲线类型上执行，它与可移植实现共享 Montgomery 表示和基点预计算表，
  因此每次操作只分派一次。
- 常数时间的标量乘法改用 Jacobian 坐标与 `a = -3` 公式：可变基点（ECDH）用 Booth 重编码的有符号
  5 位窗口，固定基点（密钥生成、签名）用有符号梳形表加混合加法。无穷远点的情形用掩码选择处理；对
  `[1, n)` 中的标量不会出现两个相同的操作数（代码中给出证明，测试检查 `n mod 32 ≥ 17`）。倍点为
  4M + 4S，并融合了 `2ᵏ·a`/`3·a`。
- P-256 标量求逆使用专用加法链（255 次平方、40 次乘法）；ECDSA 验签对公开的 `s` 用二进制扩展欧几里得
  算法求逆，并直接用射影坐标的公钥建表而不求逆。`SecretKey::public_key` 得到的公钥在编码前保持射影
  坐标（编码时做一次常数时间求逆）。
- X25519：公钥按 edwards25519 上的 `[k]B` 计算再映射为 `u = (1 + y)/(1 - y)`（使用 Ed25519 基点表，
  现在是带有符号数字的仿射 Niels 表项：每个数字 7M）；x86_64 带 BMI2 + ADX 时 Montgomery 阶梯在四个
  64 位 limb 上用内联汇编运行（`curve25519::hw`），2⁵¹ 进制的阶梯仍是可移植路径。
- 与 ring 对比的微基准（`--example pk_bench`，次/秒，优化前 → 优化后）：P-256 签名 34,152 → 59,837
  （0.45 倍 → 0.79 倍），验签 13,404 → 25,138（0.51 倍 → 0.96 倍），ECDH 10,380 → 27,288（0.35 倍 →
  0.91 倍），密钥生成 54,581 → 108,263（0.49 倍 → 0.96 倍）；X25519 30,696 → 36,488（0.84 倍 → 1.00 倍）；
  Ed25519 签名从 ring 的 1.15 倍到 1.53 倍；P-384 签名、验签、ECDH 与密钥生成比之前快 1.13–1.47 倍。
  RSA 不变。
- 常数时间证据：秘密标量路径的反汇编（x86_64 含汇编，aarch64 为可移植代码）中，条件分支只出现在循环
  计数、公开下标、求逆加法链的公开指数位、CPU 特性检查以及“结果为无穷远点”的判断上（见 `ct.rs`）。
  每个汇编例程都在随机值与边界值上与可移植代码比较，所有已知答案测试都在设置与不设置
  `AKIO_CRYPTO_PORTABLE=1` 时各跑一遍。
- `unsafe`：`akio-crypto` 新增 13 个 `asm!` 块（`ec::hw` 8 个，`curve25519::hw` 5 个；见
  docs/unsafe-review.zh-CN.md）。

### 性能：`akio-crypto` 的宽 AES-GCM 与 CRC，TLS 记录非原地加解密

公开 API 不变（只新增 `#[doc(hidden)]` 辅助函数）。

- 具备 VAES、VPCLMULQDQ 与 AVX-512 的 x86_64（Zen 4、Ice Lake 及更新；通过 CPUID 与 XCR0 检测）：AES-GCM
  加密与解密以一趟 512 位处理完成，每次循环 16 个分组，AES 轮函数与上一组的 GHASH 交织，每 16 个分组归约
  一次（BoringSSL / Linux `aes-gcm-avx10` 的设计；因为这些 intrinsic 比 MSRV 新，用 `asm!` 编写）。在
  Zen 4 上 512 位内核在所有长度上都快于同一内核的 256 位寄存器版本，因此只保留它；其他 CPU 继续使用
  AES-NI + PCLMULQDQ 内核。CRC-32 / CRC-32C 从 512 字节起在 512 位寄存器上每步折叠 256 字节。
- 所有具备 AES 与无进位乘法指令的 CPU：消息的最后几个字节与 `J0` 一次通过 AES，短 AAD、尾部密文与长度块
  一次通过 GHASH（64 字节消息快 1.8–2.1 倍）。
- `akio-tls` 非原地加解密记录：AEAD 直接读取调用方的明文或收到的记录，只写一次输出，不再先复制再原地处理
  （复制占 16 KiB 记录的 30%）。
- Ryzen 7 7800X3D 单核：AES-128-GCM 加密 16 KiB 6,455 → 15,048 MB/s（ring 的 0.51 倍 → 1.19 倍），
  1400 B 4,249 → 8,163，64 B 611 → 1,185；TLS 1.3 记录加密 + 解密 16 KiB 2,739 → 6,603 MB/s（rustls + ring
  的 0.69 倍 → 1.65 倍）；CRC-32 16 KiB 20.0 → 74.9 GB/s（crc32fast 的 0.27 倍 → 1.02 倍）。表格见
  docs/BENCHMARKS.zh-CN.md。
- `unsafe`：新的 `gcm::hw::vaes` 内核、`asm!` CRC 折叠以及 CPUID / XGETBV（`cpu::hw`），均记录在
  docs/unsafe-review.zh-CN.md 中。Miri 永远不会执行到 `asm!`（检测不到任何特性）。

### 性能：`akio-crypto` 中 P-256 的整点汇编、宽梳形表与 safegcd

无 API 变化（`tools/api/public-api.sh` 不变）。在基准机的单个核心上与 ring 0.17 / rustls 0.23 在同一次运行中
对比（交替运行五轮取中位数；机器同时被另一个基准测试占用，绝对速率偏低 20–30%，见 docs/BENCHMARKS.zh-CN.md）：
P-256 签名为 ring 的 0.77 倍 → 1.25 倍，生成密钥 0.94 倍 → 1.33 倍，验签 0.98 倍 → 1.04 倍，ECDH 0.94 倍 →
0.96 倍；TLS 1.3 secp256r1 握手为 rustls 的 0.94 倍 → 1.12 倍。

- x86_64 上带 BMI2 + ADX 时：P-256 孪生曲线的 Jacobian 倍点（`a = -3`）、加法与混合加法各是一个作用于小栈帧
  的 `asm!` 块，乘法与约简和周围的模加、模减、模倍融合（累加值留在寄存器中；每个乘积的低半部分单独约简，
  再加上高半部分）。连续的倍点（ECDH 每个窗口五次，验签中两次加法之间的若干次）共用一个帧。一次倍点约
  355 个周期，原来约 480 个。曲线 trait 增加了这些例程与查表的钩子，aarch64 的孪生曲线可以用同样方式接入。
- 固定基点（生成密钥、签名）在孪生曲线有 AVX2 时：Booth 重编码的有符号 6 位数字，作用于 43 行、每行 32 个
  仿射点的梳形表（88 KiB，首次使用时构造），43 次混合加法代替 65 次；每行都用 256 位读取与 `vpcmpeqq`
  掩码完整扫描。6 位与 7 位梳形表测得持平，5 位与 8 位更慢。ECDH 的窗口表也这样扫描。没有 AVX2 时仍用
  4 位梳形表。
- 模 P-256 素数与群阶的求逆改用 safegcd（libsecp256k1 形式的 Bernstein–Yang divsteps，新模块 `safegcd`），
  常数时间，x86_64 上 divsteps 用汇编，其他平台用带掩码的 Rust：签名中的标量求逆 20.9k → 7.0k 个周期，
  域求逆约 12.7k → 约 7–9k。所有路径（包括可移植路径）都不再使用费马加法链。
- 正确性：整点例程在随机 `Z` 的随机点、Wycheproof 中全部合法的 ECDH 点、`P + P`、`P + (-P)` 与无穷远点上
  与可移植公式逐 limb 比较；safegcd 在两个模数的随机值与边界值上与费马求逆比较；宽梳形表在随机标量与边界
  标量（每个最高位数字）上与完备公式的参考实现比较；宽梳形表不会遇到相同操作数的论证写在 `ec/hw.rs` 中。
- 常数时间证据（Zen 4 上 release 反汇编）：点运算例程、AVX2 查表与 `Fe::invert` 中没有任何条件分支；
  每个 `divsteps_59` 只有一个（循环计数）；`ecdh_x_impl`、`sign_impl` 与 `hw::mul_base` 中只有 CPU 特性与
  `OnceLock` 检查、循环计数、公开的数字位置与边界、输出长度以及最后的无穷远点判断。
- `unsafe`：`ec::hw` 新增 6 个块与 2 个 `unsafe fn`（点运算共用一个块、divsteps 一个块、两个 AVX2 查表及其
  两处调用；见 docs/unsafe-review.zh-CN.md）。

### 性能：`akio-crypto` 中 x86_64 上开销更低的 P-256 点运算公式

无 API 变化（`tools/api/public-api.sh` 不变）。在空闲的基准机上测量（Zen 4，CPU 2，交替运行五轮取中位数，
同一次运行中对比 ring 0.17）：P-256 ECDH 为 ring 的 1.08 倍 → 1.12 倍（32,351 → 33,904 次/秒），签名 1.36 倍
→ 1.38 倍，验签 1.08 倍 → 1.10 倍，生成密钥 1.36 倍 → 1.40 倍。上一条记录中的 0.96 倍是在有负载的机器上测得的；
在空闲时，这次修改之前的代码已经是 1.08 倍。TLS 1.3 握手没有变化（secp256r1 为 rustls 的 1.07 倍，X25519 为
1.08 倍）：一次 ECDH 约占一次握手的 1%。

- P-256 孪生曲线的整点汇编改用 OpenSSL `ecp_nistz256` 的公式：加法为 12M + 4S，配 7 次模加减，代替
  add-2007-bl 的 11M + 5S 与 13 次模加减（这里乘法与平方开销相同，线性运算则不然）；混合加法为 8M + 3S，代替
  7M + 4S（7 次对 14 次）；倍点先算 `2Y`，于是 `Z₃ = 2Y·Z`、`4β = X·(2Y)²`、`8γ² = ((2Y)²)²/2`（新增模减半）
  只需 10 次线性运算，原来是 14 次。加法返回同一个点的另一种表示（`(X, Y, Z)` 而不是 `(4X, 8Y, 2Z)`）；倍点的
  limb 与原来相同。
- 点运算例程中的 Montgomery 约简在四步中都把 `p₃` 放在 `rdx` 中，并用 `shlx`/`shrx` 拆分 `m·2⁹⁶`（编译器保留的
  `rbx` 存放移位计数 32，在帧中保存与恢复）：每步从 10 条指令减为 7 条。
- 周期数（`perf stat`，Zen 4）：加法 745 → 721，混合加法 537 → 508，倍点 355 → 348，可变基点标量乘法
  148.1k → 140.6k，固定基点（梳形表）29.8k → 28.9k。倍点表现为每次乘法固定约 44 个周期：调整顺序（先算独立的
  乘积，或先算 `Y` 链）慢了 8–10%，OpenSSL 式把约简交织进乘积各行持平，把 `cmov` 选择换成 `xor`/`and` 掩码
  慢了 10%，因此都没有采用。
- 正确性：`points_match_portable` 逐 limb 比较倍点，加法则按点比较（交叉相乘，`Z = 0` 恰好出现在可移植公式
  给出 `Z = 0` 的地方），并新增两侧为全零无穷远点的情形；模减半在随机值与边界值上检查。
- 常数时间：Zen 4 上 release 反汇编中，`ecdh_x_impl`（17 处：循环计数、公开的数字位置与边界、CPU 特性检查、
  输出长度与最后的无穷远点判断）、`hw::mul_base`、`divsteps_59` 与 `safegcd::inv_with` 的条件分支与之前相同，
  点运算例程中没有。
- `unsafe`：没有新增块；点运算块保存并恢复 `rbx`（docs/unsafe-review.zh-CN.md）。

### 性能：`akio-crypto` 中基于 BMI2 + ADX 与 AVX-512 IFMA 的 RSA

无 API 变化（`tools/api/public-api.sh` 不变）。在空闲的基准机上测量（Zen 4，CPU 2，新旧二进制交替运行三轮，
同一次运行中对比 ring 0.17，单位次/秒）：RSA-2048 PKCS#1 v1.5 签名 1,192 → 3,910（ring 的 0.49 倍 → 1.61 倍），
RSA-3072 371 → 1,455（0.47 倍 → 1.85 倍），RSA-4096 156 → 755（0.45 倍 → 2.19 倍）；验签 39,250 → 79,970
（0.60 倍 → 1.22 倍）、18,300 → 33,440（1.10 倍）、10,110 → 19,090（1.09 倍）；含公钥解析的验签（即验证一个证书
签名；ring 每次调用都会解析）5,850 → 67,090（0.09 倍 → 1.02 倍），3072 与 4096 位为 0.95 倍与 0.95 倍。
akio-tls 使用 RSA-2048 证书的完整握手（`tls-bench` 新增一行）：775 → 2,586 次/秒，rustls + ring 的 0.43 倍
→ 1.44 倍。

- 在支持 AVX-512 IFMA 的 x86_64 上（新增 `cpu` 特性 `ifma`：CPUID leaf 7 加 AVX-512 状态），2048、3072 与
  4096 位密钥的 CRT 模幂以 2⁵² 为基数运算（`bignum::ifma`）：对 20、32 或 40 个数字做几乎 Montgomery 乘法，
  每个乘积一个 `asm!` 块，操作数放在寄存器中（20 与 32 个数字用 `ymm`，40 个用 `zmm`）；20 个数字时用两个
  累加器，使每个寄存器每步只承担两次相互依赖的乘加；最低位数字与下一个 `yᵢ` 在通用寄存器中计算，使这条依赖链
  不经过向量单元；进位用一个 generate / propagate 掩码字规整。整个模幂过程中结果都小于 `2p`，最后做一次带掩码的
  减法。一次 1024 位乘法需要 416 个周期。
- 没有 IFMA、但有 BMI2 + ADX 时：16 至 64 个 limb 的 Montgomery 乘法与平方用 `asm!` 实现（`bignum::hw`；
  `mulx` 加两条进位链的操作数扫描，行用汇编器的 `.rept` 展开，下一步约简因子直接取自寄存器，32 个 limb 以内有
  专用平方，最后的减法用 `cmovnz`）：1024 位乘法 1,240 → 805 个周期，平方 1,490 → 681；只走这条路径时 RSA-2048
  签名为 ring 的 0.99 倍，验签 1.20 倍。
- 模幂：固定 5 位窗口（原为 4 位），扁平的预计算表中偶数项用平方得到，每次查表用 AVX2 `vpcmpeqq` 掩码一遍扫过
  全部 32 个表项（没有 AVX2 时用常数时间的 `ct` 掩码）。
- `R² mod m`：秘密素数用 `64 + k` 次倍加与六次 Montgomery 平方，代替 `128k` 次倍加（常数时间）；公开模数用一次
  长除法；密钥解析不再是证书校验的主要开销。私钥运算保留盲化（现在用专用平方更新），省去四次 2048 位的形式转换，
  并用三次乘法把盲化后的输入约简到各素数域。
- 没有尝试 Karatsuba：在这些位数下，汇编的行循环已没有多少可省。
- 正确性：`asm_matches_generic`（在每个规模上把 BMI2 + ADX 代码与通用 CIOS 比较：随机值，以及 0、1、m - 1、
  m - 2、R - 1、R - m，最高 limb 满与不满的模数，200 步运算链），`ifma_pow_matches`（用边界底数与指数把 IFMA
  模幂与平方-乘法比较），`r2_constructions`；`rsa_vs_ring` 现在用 2048、3072（新增）与 4096 位（新增）密钥签名，
  要求 PKCS#1 v1.5 签名与 ring 逐字节一致，并在强制可移植实现时再比较一次；Wycheproof 的 RSA 向量不变，两条
  路径都通过。
- 常数时间：Zen 4 上的 release 反汇编中，`Mont::mul_into` / `sqr_into`、`ifma::amm`、`ifma::pow`、`Mont::pow`、
  查表、`Mont::new`、`crt_combine` 与 `private_op` 的条件分支只有循环计数、按公开 limb 数与数字个数的分派、
  CPU 特性、切片与内存分配检查、公开的窗口位置、盲化缓存与最后的故障检查（数量见 `src/ct.rs`）。
- `unsafe`：`akio-crypto` 新增 7 个块与 1 个 `unsafe fn`（`bignum::hw`：两个 Montgomery 汇编块与 AVX2 查表；
  `bignum::ifma`：IFMA 汇编块）；见 docs/unsafe-review.zh-CN.md。

### 新增：`akio-crypto` 的统计计时测试（`tools/ct-dudect`）

dudect 式测试（对固定与随机秘密做 Welch t 检验，随机交错，`rdtsc` / `cntvct_el0` 计时，分位数裁剪与二阶
检验，`|t| > 4.5` 视为泄漏），在硬件与可移植代码上测量依赖秘密的路径：P-256 ECDH、生成密钥与签名，X25519
及其生成密钥，Ed25519 签名，RSA-2048 签名，AES-GCM 与 ChaCha20-Poly1305 的标签校验，HMAC 校验，`ct_eq` 与
`ct.rs` 原语；以 A/A 测试和两个故意泄漏的函数作为自检。这是新的 workspace 内部工具（不发布，无新依赖）；
CI 中作为信息性任务 `ct-dudect` 运行（不属于 `ci-ok`，t 值保存为 artifact）。在 Zen 4 上未见泄漏，只有两处
细小且时有时无的差异有待进一步测量（退化的全零 X25519 标量；P-256 可移植签名处于阈值边缘）；方法与结果见
[docs/constant-time.zh-CN.md](docs/constant-time.zh-CN.md)。

### 性能：`akio-deflate` 的存储块只复制一次

无 API 变化；压缩输出逐字节不变。在基准主机上测量（Zen 4，CPU 2，新旧 `bench` 二进制交替五轮，zlib-rs 在同一次
运行中）：解压级别 6 的随机数据（存储块）15,456 → 34,278 MB/s（zlib-rs 的 0.43 倍 → 0.94 倍），级别 9 为
15,357 → 34,003 MB/s。文本与 JSON（字面量与匹配）不变。

- 存储块从输入直接复制到调用方的输出，不再经过窗口；一段连续的存储数据只把最后一个窗口大小（至多 32 KiB）的部分
  放进历史，每次调用一次，在压缩块或尾部需要之前完成。
- `Inflater::decompress_vec` 用 `extend_from_slice` 追加存储数据（无需先填零再复制）；块头在没有输出空间时解码。
  `decompress` 预先保留两倍输入大小（不超过上限）的空间。
- 测试：三种格式下存储块在每个输入字节处切开、按每种输出大小读取（经 `decompress` 与 `decompress_vec`），以及
  长于窗口的存储块（至多 65,535 字节）之后按最大距离匹配，窗口为 512 字节、4 KiB 与 32 KiB。
- 尝试后放弃：在以字面量为主的路径上每次补充位缓冲后解码至多五个字面量（原为三个），没有可测的差别。

### 性能：QUIC 数据通路（默认 GRO、按批 ACK、池化接收缓冲区）

API 不变（`tools/api/public-api.sh` 无变化：新增的钩子是 `#[doc(hidden)]`）。一个默认值改变：
`Config::udp_gro` 现在为 `true`。在基准主机上测量（Zen 4，回环，`quic-bench` 客户端与服务端在 CPU 2–5，
新旧交替七轮取中位数，部分轮次主机上有外部负载）：单流批量传输 6,378 → 16,066 Mbit/s（2.52×），
HTTP/3 427,901 → 443,299 请求/秒（1.04×），完整握手 9,294 → 9,542/秒（持平）。同一程序的 quinn-proto
版本在同一次运行中为 4,613 Mbit/s 与 56,934 请求/秒，本版本为 15,999 Mbit/s 与 430,098 请求/秒
（3.5× 与 7.6×）。

- `akio-core`：`Handler::on_batch_end`（`#[doc(hidden)]`，默认什么也不做，不在稳定性承诺之内）告诉 UDP
  处理器：调用过它 `on_data` 的那个接收批次结束了。akio-epoll 的 UDP 循环（io_uring 后端与 macOS 上的 UDP
  也由它服务）在批次的回复发出之前，对每个连接每批调用一次（一次 `recvmmsg`；macOS 上最多 32 次
  `recv_from`/`recv`）；填满整批的拨号连接现在每批之后就发出，而不是最多八批之后。其他后端（akio-dpdk）
  不调用它。
- `Config::udp_gro` 默认为 `true`（Linux，内核支持 `UDP_GRO` 时；只探测一次，`AKIO_UDP_GRO=0` 仍可关闭，
  `read_buffer` 仍需至少 64 KiB）。服务端、绑定与拨号 socket 上合并的接收照旧按 `UDP_GRO` 分段大小拆开，
  `on_data` 仍然每次一个数据报（akio-kcp、akio-turn、akio-webrtc 与 DNS 的测试不变地通过）。仅此一项，
  QUIC 批量传输 6.4 → 9.8 Gbit/s：发送方的一批 GSO 数据完整到达接收 socket，而不是被拆段。64 字节 UDP
  echo 开关 GRO 各交替 15 轮：差别不超出该场景的噪声。
- UDP 循环每次接收调用读一次时钟，并把每个计时回调的结束时间当作下一个回调的开始（与 TCP 循环相同）：
  每个数据报读三次时钟变为一次。
- akio-quic 每个接收批次只确认一次：每个数据报之后处理器照常运行，已就绪的数据立即发出，但只含 ACK 的包
  等到 `on_batch_end`（每批一个，而不是每两个包一个）；QUIC 定时器也每批只设置一次。把处理器事件与数据
  也推迟到批次结束的变体在批量传输上测得 1.45×，但 HTTP/3 下降 28%（64 个在途请求变成每个往返一个
  步调一致的批次），因此没有采用。在 socket 第一次收到 `on_batch_end` 之前（以及在没有该钩子的后端上），
  每个数据报照旧单独驱动。
- 收到的数据报只复制一次，进入每线程的缓冲池（`Arc<Vec<u8>>`）并就地解密；流数据与数据报是其 `Bytes`
  切片，切片全部释放（可在任意线程）后缓冲区被复用。这取代了每个包两次分配（复制及其外层 `Arc`）。仍有
  一次复制：处理器以引用方式拿到 `recvmmsg` 的槽位，而就地解密需要本方独占的缓冲区。
- 已发送的包记录在按包号索引的环形缓冲中（`proto/conn/sent.rs`），不再用 `BTreeMap`；已确认或已丢失
  的包的帧列表被新包复用。
- 剖析中发现但未处理的：对端地址与连接 ID 表上的 SipHash（约占接收方 2%），以及 akio-h3/akio-http 中的
  分配与头部哈希（`encode_fields`、`Headers`），它们是 HTTP/3 剖析的主要部分。

### 变更（破坏性，1.0.0 之前）：封装 1.0 之前的依赖

rustls 0.23、quinn-proto 0.11、str0m 0.24 与 prost 0.13 不再出现在受保护的 API 中，因此 1.0.0 之后
升级它们（或用自研代码替换）不是破坏性变更。直接访问移到新的 `unstable` cargo feature 之后（`akio`、
`akio-tls`、`akio-quic`、`akio-webrtc`），与 `akio-grpc` 的 `prost` feature 一样不在 semver 承诺之内
（docs/api-stability.zh-CN.md，“公开依赖”）。

|---|---|
| `akio::tls::rustls`（再导出） | 仅 `unstable` feature |
| `rustls::ServerConfig::builder()...with_single_cert(chain, key)` + `alpn_protocols` | `akio::tls::ServerConfig::builder(chain, key).alpn([..]).build()?`（另有 `sni_cert`、`client_auth_required` / `_optional`、`session_cache`、`session_tickets`、`tls13_only`） |
| `rustls::ClientConfig::builder().with_root_certificates(roots)...` | `akio::tls::ClientConfig::builder().roots(roots).alpn([..]).build()?`（另有 `client_cert`、`sni`、`resumption`、`tls13_only`、`insecure_skip_verify`） |
| `CertificateDer`、`PrivateKeyDer`、`RootCertStore` | `akio::tls::{Certificate, PrivateKey, RootCerts}`（`from_pem`、`from_der`、`from_pkcs8_der`） |
| `Tls::server(Arc<rustls::ServerConfig>, a)`、`Tls::client(Arc<rustls::ClientConfig>, ..)` | `Tls::server(ServerConfig, a)`、`Tls::client(ClientConfig, ..)` |
| `Client::with_tls(Arc<rustls::ClientConfig>)`、`H2Client::dial(.., Some((Arc<..>, name)), ..)`、`DialOptions::tls: Option<Arc<..>>` | 同上，改用 `akio::tls::ClientConfig` |
| `akio_quic::{proto, rustls}` 再导出、`VarInt` | 仅 `unstable` feature（`proto`）；删除 `VarInt` |
| `akio_quic::{StreamId, Dir, ConnectionError, TransportConfig}`（quinn 的类型） | akio 自己的类型（另有 `Side`、`Congestion`、`UdpStats`）；`ConnectionError` 的变体改为结构体形式（`ApplicationClosed { code, reason }`、`TransportError { code, reason }`） |
| `Connection::stats() -> quinn_proto::ConnectionStats` | `ConnectionStats`（`udp_tx`、`udp_rx`、`rtt`、`cwnd`、`lost_packets` 等） |
| `server_config(Vec<CertificateDer>, PrivateKeyDer, alpn) -> quinn_proto::ServerConfig` | `server_config(Vec<Certificate>, PrivateKey, alpn) -> akio_quic::ServerConfig`（`.transport(&TransportConfig)`、`.migration(bool)`） |
| `server_config_from(rustls::ServerConfig)`、`client_config(RootCertStore, ..)`、`client_config_from(rustls::ClientConfig)` | `server_config_from(&akio::tls::ServerConfig)`、`client_config(RootCerts, ..)`、`client_config_from(&akio::tls::ClientConfig)` |
| `Error::Connect(quinn_proto::ConnectError)` | `Error::Connect(String)` |
| `akio_h3::server_config(Vec<CertificateDer>, PrivateKeyDer)`、`serve(quinn_proto::ServerConfig, ..)`、`H3Client::dial(.., quinn_proto::ClientConfig)` | `Certificate` / `PrivateKey`、`akio_quic::ServerConfig`、`akio_quic::ClientConfig` |
| `akio_grpc::codec::{encode, decode}` 约束为 `prost::Message` | 约束为 `akio_grpc::codec::Message`（`encode_to`、`decode_from`）；`prost` feature 为 prost 消息实现它 |
| `akio_webrtc::str0m` 再导出、`Peer::with_rtc`、`crypto_provider`、`generate_certificate` | 仅 `unstable` feature（`str0m`、`with_rtc`、`crypto_provider_str0m`）；`generate_certificate` 改为内部函数 |
| str0m 的 `ChannelId`、`ChannelConfig`、`Reliability`、`Mid`、`Pt`、`MediaKind`、`Direction`、`Frequency`、`MediaTime`、`MediaData`、`MediaAdded`、`KeyframeRequest(Kind)`、`RtpPacket`、`Candidate`、`IceConnectionState`、`RtcConfig`、`Event` | 同名的 akio 自有类型（`ChannelConfig` 为 `#[non_exhaustive]`：先 `ChannelConfig::new(label)` 再设置字段；`MediaData::data` / `RtpPacket::payload` 为 `Arc<[u8]>`） |
| `create_offer(h, \|api: &mut SdpApi\| ..)`、`renegotiate(..)`；`api.add_channel(label.into())`、`api.add_media(kind, dir, None, None, None)` | `SdpChanges`：`add_channel(label)`、`add_channel_with_config(&cfg)`、`add_media(kind, dir, None, None)`、`set_direction`、`stop_media`、`ice_restart` |
| `Peer::open_channel(ChannelConfig)`、`payload_type(mid, str0m::format::Codec)` | `open_channel(&ChannelConfig)`、`payload_type(mid, akio_webrtc::Codec)` |
| `PeerHandler::on_event(&str0m::Event)` | `on_event(&Event)`：`Event::ChannelBufferedAmountLow(id)` 或 `Event::Other(OtherEvent)` |
| `Error::Rtc(str0m::RtcError)`、`impl From<str0m::RtcError> for Error` | `Error::Rtc(akio_webrtc::RtcError)`；新增 `Error::InvalidCandidate` |
| `Endpoint::add_candidate(str0m::Candidate)` | `Candidate::host(addr)` / `server_reflexive(addr, base)` / `relayed(addr, base)` / `parse(sdp)` |

### 变更（破坏性，1.0.0 之前）：自研日志门面 `akio-log` 取代 `log`

DEV-PLAN 第 B 波。`akio` 不再依赖 `log` crate，而是通过新的公开 crate `akio-log`（无依赖，以
`akio::log` 重新导出）记日志：级别、target、沿用 `log` 宏语法的结构化键值对、存放在原子变量中的全局
最大级别（被禁用的语句只需一次 relaxed 读：0.25-0.29 ns，`log` 为 0.36 ns）、带 `set_logger` /
`set_boxed_logger` 的 `Logger` trait，以及内置 logger（`akio::log::init(level)` 向 stderr 输出格式化
行，`StderrLogger`）。target、消息和键名保持不变；未安装 logger 时，错误与慢回调警告仍打印到 stderr。
新增的 `log` cargo feature（`akio`、`akio-core`、`akio-log`；不在 semver 承诺之内）桥接到 `log`
crate：未安装 akio-log logger 时记录交给 `log` 的 logger（`Config::log_level` 也会像以前一样设置
`log::max_level`），`akio::log::bridge::route_log_to_only()` 则把 `log` 的记录（str0m、rustls ……）
送入 akio-log 的 logger。

迁移：

|---|---|
| `env_logger::init()`（或任意 `log` logger） | 不变，在 `akio` 上开启 `features = ["log"]`；或改用 `akio::log::init(akio::log::LevelFilter::Info)` |
| `cfg.log_level = Some(log::LevelFilter::Info)` | `Some(akio::log::LevelFilter::Info)`（开启 `log` feature 时也可写 `Some(log::LevelFilter::Info.into())`） |
| `Telemetry::set_log_level(log::LevelFilter)` | `set_log_level(akio::log::LevelFilter)` |
| `impl log::Log for MyLogger` | `impl akio::log::Logger for MyLogger`（`enabled` 与 `flush` 有默认实现）；用 `akio::log::set_logger` 安装 |
| `record.key_values().visit(&mut visitor)` | `record.key_values().iter()` / `.get("conn_id")`；值实现了 `Display` |
| `log::max_level()` | `akio::log::max_level()` |

### 变更：自研密码学（`akio-crypto`，DEV-PLAN 第 A 波）

- 新的内部 crate `akio-crypto`（只依赖 std，除 AES-NI / ARMv8 AES 模块外 `#![deny(unsafe_code)]`）：SHA-1、
  SHA-224/256、SHA-384/512、MD5、HMAC、HKDF、PBKDF2、CRC-32 / CRC-32C、AES-128/192/256（检测到 CPU
  指令时使用指令，否则使用常数时间 fixsliced 软件实现）及 CTR、带常数时间 GHASH 的 AES-GCM、ChaCha20-Poly1305、base64（严格解码）、操作系统随机数与
  ChaCha20 生成器。用 NIST CAVP、RFC 与 Wycheproof 向量测试，并（在测试与模糊测试目标中）与被替代的
  crate 交叉比对。
- `akio-kcp`、`akio-turn`、`akio-ws`、`akio-http`、`akio-media`、`akio-bittorrent` 和
  `akio-webrtc` 改用它，不再依赖 sha1、sha2、md-5、hmac、pbkdf2、aes、aes-gcm、ctr、crc32fast、
  base64 与 getrandom（它们只作为 dev / fuzz 的参照实现保留，在第 D 波之前仍经由 str0m/dimpl 间接存在）。
  公开 API 与线上格式不变（KCP 加密，包括旧实现封装的“黄金”数据报；TURN MESSAGE-INTEGRITY/FINGERPRINT；
  WebSocket accept key；BitTorrent info hash 与 MSE；SRT 密钥包装与 AES-CTR；RTMP digest 握手；SRTP）。
- `akio-sys`（内部，`#[doc(hidden)]`）：基于 `getrandom(2)` / `getentropy(2)` 的 `fill_random`，
  回退到 `/dev/urandom`。

### 新增：公钥密码学与 X.509（`akio-crypto`、新的 `akio-x509`，DEV-PLAN 第 B 波）

为自研 TLS 1.2/1.3、DTLS、QUIC 与 WebRTC 协议栈（第 C、D 波）打基础；协议 crate 目前还没有使用它们，
行为没有变化。

- `akio-crypto`（内部层级；API 只增不减）：X25519（RFC 7748）、Ed25519（RFC 8032，严格验证：`S` 必须规范、
  比较 `R` 的编码）、P-256 与 P-384 上的 ECDH 和 ECDSA（RFC 6979 确定性 nonce，DER 与定长签名，带校验的
  SEC1 点）、RSA PKCS#1 v1.5 与 PSS 签名/验证（SHA-256/384/512，SHA-1 仅验证），模数 2048–8192 位（CRT、
  盲化、结果校验），严格 DER 读写器、PEM，以及密钥编码（PKCS#8 v1/v2、SEC1、PKCS#1、
  SubjectPublicKeyInfo），统一在 `pkey::{PrivateKey, PublicKey, SignatureAlgorithm}` 之后。`Error` 新增
  `InvalidKey`、`Encoding`、`Unsupported`、`Random`、`ZeroSharedSecret`。常数时间的域运算（P-256/P-384 与
  标量用 Montgomery，Curve25519 用 2⁵¹ 进制）、完备加法公式、读取全部表项的查表。
- 新的内部 crate `akio-x509`（`#![forbid(unsafe_code)]`）：证书解析（严格 DER；subjectAltName、
  basicConstraints、keyUsage、extKeyUsage、nameConstraints、密钥标识符），基于 `RootStore` 的证书链构建与
  校验（有效期、CA/pathLen、密钥用途、EKU、DNS/IP/directoryName 名称约束、未知关键扩展、签名校验次数上限），
  RFC 6125 服务器名匹配（仅最左标签通配符、IP SAN），以及自签名和 CA 签发证书的生成
  （`CertificateParams`、`generate_simple_self_signed`）。
- 测试：Wycheproof（X25519、Ed25519、ECDSA P-256/P-384 的 DER 与 P1363、ECDH P-256/P-384、RSA PKCS#1 v1.5
  与 PSS 验证、RSA 签名生成）、RFC 7748 / 8032 / 6979 向量、与 ring 和 RustCrypto p256/p384 签名逐字节一致
  且互相验证、真实证书链（Google Trust Services、Let's Encrypt 的 ECDSA 与 RSA 链）、OpenSSL 生成的证书链与
  密钥（RSA-PSS、P-384、Ed25519）、与 rcgen 和 rustls-webpki 互通、构造的反例证书链；模糊测试目标
  `x509_parse` 与 `crypto_sig_verify`（与 ring 差分），并有语料回放测试。

### 新增：自研 DTLS 1.2（新的 `akio-dtls`，DEV-PLAN 第 C 波）

自研 WebRTC 协议栈的 DTLS 层（第 D 波将用它替代 str0m 的 `dimpl`）；目前还没有代码使用它，因此行为不变。

- 新的内部 crate `akio-dtls`（`#![forbid(unsafe_code)]`，只依赖 `akio-crypto` 与 `akio-x509`）：
  sans-io 的 DTLS 1.2（RFC 6347）`Connection`，可作任一角色，由 `handle_datagram`、`poll_transmit`、
  `poll_event`、`poll_timeout` / `handle_timeout` 与 `send_application_data` 驱动。记录层支持 epoch、
  48 位序列号与 64 条记录的防重放窗口；握手消息按配置的 MTU 分片并支持乱序重组；按指数退避重传
  flight（RFC 6347 §4.2.4），对端重发上一 flight 时也重传；无状态的 HMAC-SHA-256 HelloVerifyRequest
  cookie（`HelloVerifier` 供在证明返回可达性之前不分配任何状态的监听方使用）。
- 密码套件 `TLS_ECDHE_{ECDSA,RSA}_WITH_{AES_128_GCM_SHA256, AES_256_GCM_SHA384,
  CHACHA20_POLY1305_SHA256}`，群 X25519 / P-256 / P-384，ECDSA、Ed25519、RSA-PSS 与 RSA PKCS#1 签名；
  扩展主密钥（RFC 7627，默认必需）；拒绝重协商（RFC 5746）。
- WebRTC：`Config::webrtc`，自签名证书的双向认证，可由 `PeerVerifier::Fingerprints`（SDP
  `a=fingerprint`）、回调校验或交给调用方；`Identity::generate_self_signed`、`Fingerprint`（SDP 格式）、
  `use_srtp`（RFC 5764）支持 `SRTP_AEAD_AES_128_GCM`、`SRTP_AEAD_AES_256_GCM`、
  `SRTP_AES128_CM_HMAC_SHA1_80/32`，SRTP 主密钥随 `Event::Connected` 给出，以及 RFC 5705 导出器
  （`export_keying_material`）。
- 测试：在 MTU 256、25% 丢包、重复与乱序的模拟链路上握手，每个套件配合 ECDSA P-256/P-384、Ed25519 与
  RSA 证书，负面用例（错误指纹、重放、篡改记录、错误 cookie、超时、缺少客户端证书、无共同套件）；
  与 OpenSSL `s_client`/`s_server -dtls1_2`（Docker 中的 3.5 与 4.1；`-use_srtp` 与 `-keymatexport`
  的密钥一致）和 pion/dtls v3 双向互通（`tools/interop/dtls/run.sh`），并在内存中与 `dimpl` 互通
  （`tests/dimpl.rs`）；fuzz 目标 `dtls_record` 与 `dtls_handshake` 及语料回放测试。未实现：DTLS 1.3
  （RFC 9147）、连接 ID、会话恢复、PSK。

### 变更：`akio-tls` 自研 TLS 1.3 与 1.2（DEV-PLAN 第 C 波；不再依赖 rustls、ring）

`akio-tls` 现在依据 RFC 自己实现 TLS，基于 `akio-crypto` 与 `akio-x509`（`#![forbid(unsafe_code)]`，
无第三方依赖）。受保护的 API 不变（`api/akio-tls.txt` 完全相同）：`ServerConfig` / `ClientConfig`
构建器、`Certificate`、`PrivateKey`、`RootCerts`、`Error`、`Tls`、`TlsInfo`、`tls_info`；akio-http
（HTTP/1.1，经 ALPN 的 HTTP/2）、akio-ws（`wss://`）、akio-socks、akio-grpc 与 akio-mux 无需改动即
运行其上。

- TLS 1.3（RFC 8446）：双方完整握手、HelloRetryRequest（回显 cookie）、密钥调度、KeyUpdate（应答，
  并在达到 AES-GCM 记录上限前主动发送）、NewSessionTicket 与 PSK 会话恢复（`psk_dhe_ke`；
  `session_tickets(true)` 为无状态票据，会话缓存为一次性缓存票据）、客户端证书、中间设备兼容模式，
  拒绝 0-RTT（按 RFC 8446 4.2.10 跳过）。
- TLS 1.2（RFC 5246 + RFC 7627 扩展主密钥 + RFC 5746 重协商指示，以 `no_renegotiation` 警告拒绝
  重协商）：仅 ECDHE 搭配 ECDSA、Ed25519 或 RSA 证书与 AEAD 套件，按会话 ID 与 RFC 5077 票据恢复，
  客户端证书；设置并检查 RFC 8446 的降级哨兵。
- 套件：TLS_AES_128_GCM_SHA256、TLS_AES_256_GCM_SHA384、TLS_CHACHA20_POLY1305_SHA256 以及六个
  ECDHE-ECDSA/RSA 的 AES-GCM / ChaCha20-Poly1305 TLS 1.2 套件。组：X25519、secp256r1、secp384r1。
  签名：ECDSA P-256/P-384、Ed25519、RSA-PSS（rsae）与 RSA PKCS#1 v1.5（TLS 1.2 与证书）。扩展：SNI、
  ALPN、supported_versions、key_share、signature_algorithms、psk_key_exchange_modes、pre_shared_key、
  early_data、cookie、extended_master_secret、renegotiation_info、session_ticket、ec_point_formats；
  未知扩展被忽略。
- 记录层：16 KiB 分片、TLS 1.3 内层内容类型与填充、严格的状态机、握手消息跨记录重组（跨密钥切换则拒绝）、
  close_notify、告警、警告告警数量有上限；证书由 `akio-x509` 验证（链、有效期、EKU、DNS 名与 IP 地址）；
  `insecure_skip_verify` 不变。
- 面向 QUIC 的内核（`akio_tls::quic`，`#[doc(hidden)]`，内部）：同一套 TLS 1.3 状态机，不经记录层，
  按加密级别驱动（握手字节进出、各级别的流量密钥、quic_transport_parameters、强制 ALPN、无兼容模式、
  RFC 9001 密钥派生辅助函数及其附录 A 向量），供第 D 波的自研 QUIC 使用。在那之前 akio-quic 仍用
  quinn-proto，其 rustls 配置现由 akio-quic 根据 akio-tls 的配置自行构建（rustls 只留作 akio-quic 的依赖）。
- 测试：RFC 8448 跟踪（简单 1-RTT、恢复绑定值、HelloRetryRequest：密钥调度、transcript、Finished、记录
  逐字节一致），覆盖所有套件、组、密钥类型与版本的内存握手，会话恢复、客户端认证、低至单字节的分片、
  KeyUpdate、降级检测与反例；互通矩阵（`tools/interop/tls/run.sh`，107 个用例：OpenSSL
  `s_server`/`s_client`、Go `crypto/tls` 双向、curl 的 HTTP/1.1 与 HTTP/2），`tools/interop/grpc/run.sh`
  新增 TLS 一环，`akio` 的 TLS 测试保留 rustls 客户端；以 tlsfuzzer 测试服务端（`tools/interop/tls/tlsfuzzer.sh`：
  33 个适用的 TLS 1.3 / 1.2 脚本，985 个探测，5 个已知且有记录的失败）；fuzz 目标 `tls_server`、`tls_client`、
  `tls_record` 及语料回放。
- 性能（Apple M4 Pro，服务端 2 线程，rustls 客户端）：完整握手约为 rustls+ring 的 0.7 倍（`akio-crypto`
  的 P-256 ECDSA 与 X25519 慢于 ring 的汇编），小记录持平，大块吞吐约 0.45 倍（`akio-crypto` 的 GHASH
  为可移植实现；PMULL / PCLMULQDQ 是第 A 波的后续工作）。

迁移：akio-tls 的 `unstable` feature（以及 `akio/unstable` 中与 TLS 相关的部分）不再暴露任何内容：
`akio::tls::rustls`、`ServerConfig::from_rustls` / `as_rustls` 与 `ClientConfig::from_rustls` /
`as_rustls` 已移除（它们本就不在 semver 承诺之内）。`ServerConfigBuilder::build` 在私钥与证书不匹配时
也会报错。rcgen 与 rustls 已从 akio-tls、akio-http、akio-ws、akio-mux、akio-h3、akio-quic、akio-grpc
的 dev-dependencies 中移除（测试证书改由 `akio-x509` 生成）；`akio` 的 TLS 测试保留 rustls 客户端作为
互通对端。

### 变更：`akio-quic` 自研 QUIC v1（DEV-PLAN 第 D 波；不再依赖 quinn-proto、rustls、bytes）

`akio-quic` 现在依据 RFC 9000、9001、9002 以及 RFC 9221 数据报自行实现 QUIC，是基于 `akio-tls`
（其不经记录层的 TLS 1.3，`akio_tls::quic`）与 `akio-crypto` 的 sans-io 核心
（`#![forbid(unsafe_code)]`，无第三方依赖）。quinn-proto、其内部的 rustls（及 ring）以及 `bytes` crate
已从 akio-quic 和 akio-h3 中移除；工作区里已没有库依赖 rustls。除负载类型外 API 不变（迁移见下）：
`QuicServer`、`dial`、`Connection`、`QuicHandler`、`ServerConfig` / `ClientConfig` /
`TransportConfig`、`StreamId`、`ConnectionError`、`ConnectionStats`；akio-h3 的 API 不变
（`api/akio-h3.txt` 完全相同）。

- 数据包：长/短包头、三个包号空间、包号编码、包头保护（AES、ChaCha20）、AES-128/256-GCM 与
  ChaCha20-Poly1305 包保护、合并数据包、Initial 与路径验证的填充、版本协商、带完整性标签的 Retry、无状态
  重置（对未知连接 ID 发送，按令牌识别）、1-RTT 密钥更新（每几百万个包发起一次，对端发起时跟随）。
- 帧：RFC 9000 的全部帧以及 DATAGRAM，并遵守按包类型的限制；流级与连接级流量控制、流数量上限
  （MAX_STREAMS 批量下发）、BLOCKED 帧、最终大小检查、以 RESET_STREAM 回应 STOP_SENDING。
- 丢包恢复（RFC 9002）：RTT 估计、按包序与时间阈值的丢包检测、探测超时与握手防死锁探测、持续拥塞、
  NewReno 与 CUBIC（RFC 9438）、pacing、3 倍放大限制、ACK 延迟规则、空闲超时、保活、探测到 1452 字节的
  路径 MTU 发现。
- Endpoint：按连接 ID 路由（8 字节 ID，用 NEW_CONNECTION_ID 下发、退役后补充）、握手压力大时使用 Retry、
  NEW_TOKEN 地址验证（令牌按服务器名保存在 `ClientConfig` 中）、经路径验证的迁移
  （`ServerConfig::migration(false)` 拒绝迁移）、传输参数与连接 ID 校验、基于票据的会话恢复
  （`server_config` 开启票据）。
- I/O：满尺寸的数据报成批地用 GSO 发出（`Conn::send_segments`，最多 10 个）；在连接自身回调中发起的写入
  先攒起来，回调返回后与 ACK 一起发出，因此 HTTP/3 响应的头、体与 FIN 通常在同一个包里。
- 测试：RFC 9001 附录 A 向量、各组件的单元测试，以及模拟网络（丢包、乱序、重复、MTU、断网、虚拟时钟）上
  的握手、大块传输、多流、迁移、密钥更新、Retry、会话恢复、重置与超时测试；与 quic-go 的原生 QUIC 双向互通
  （新增 `tools/interop/quic/run.sh`：流与数据报，然后是 Retry、密钥更新与 150 MB 的流）以及与 quic-go、
  fib 的 HTTP/3 双向互通（`tools/interop/h3/run.sh`）；在 Docker 中以 ngtcp2 1.11（通过 libcurl-gnutls）
  和 OpenSSL 3.5 的 QUIC（curl、libcurl、`openssl s_client -quic`）作为我方服务端的客户端（新增
  `tools/interop/quic/docker.sh`）；fuzz 目标 `quic_packet`、`quic_frame`、
  `quic_conn`，并回放语料。
- 性能（与 quinn-proto 版本对比，同一个回环基准 `crates/akio-h3/examples/quic-bench.rs`）：在 AMD Ryzen 7 7800X3D（Linux，回环，交替运行 3 轮）上，完整握手 6705-6785 次/秒，对比 6536-6674 次/秒（约 1.0 倍）；单流大块吞吐 3.1-3.6 Gbit/s，对比 4.6-4.7 Gbit/s（约 0.72 倍；包保护使用 `akio-crypto` 的硬件 AES-GCM）；单连接 64 个并发的 HTTP/3 请求 17.1 万次/秒，对比 5.8 万次/秒（约 2.9 倍，因为响应、FIN 与 ACK 共用数据包）。

迁移：流与数据报负载改为 `akio_quic::Bytes`（原为 `bytes::Bytes`），这是唯一的签名变化
（`QuicHandler::on_stream_data`、`QuicHandler::on_datagram`，以及接受 `impl Into<akio_quic::Bytes>` 的
`Connection::send` 与 `Connection::send_datagram`）。它的形状相同（引用计数；`new`、`from_static`、
`copy_from_slice`、`slice`、`split_to`、`split_off`、`truncate`、`advance`、`Deref<Target = [u8]>`、
`From<Vec<u8>>`、`From<&'static [u8]>`、`From<&'static str>`、`From<String>`、`Vec<u8>: From<Bytes>`），
通常只需改导入：`use bytes::Bytes;` 改为 `use akio_quic::Bytes;`。akio-quic 的 `unstable` feature 保留且为空：
`akio_quic::proto`、`ServerConfig::from_quinn` / `as_quinn_mut` 与 `ClientConfig::from_quinn` /
`as_quinn_mut` 已移除（它们本就不在 semver 承诺之内）。`Congestion::Bbr`（实验性）实际运行 CUBIC。
`Connection::queued_bytes` 统计尚未发出的字节数。`dial` 发起的连接结束后其 UDP socket 会被关闭（以前一直保持到引擎停止）；`open_bi` / `open_uni` 从不运行处理器回调，因此可以在持有处理器也会获取的锁时调用。未实现：0-RTT、发送 ECN 标记、客户端主动迁移、
preferred_address、QUIC v2。

### 变更：`akio-webrtc` 使用自研 WebRTC 协议栈（DEV-PLAN 第 D 波；不再依赖 str0m、dimpl、p256）

`akio-webrtc` 在 API 不变的前提下（`RtcServer`、`Endpoint`、`Peer`、`PeerHandler` 及其顺序保证、
`ChannelConfig`、`Codec`、`SdpChanges`、`Event`、`RtcError` 等）改为运行在自研、sans-io、无第三方
依赖的 WebRTC 协议栈上。新增四个内部 crate，均为 `#![forbid(unsafe_code)]`，构建于 `akio-crypto`
之上：

- `akio-ice`：ICE（RFC 8445）完整 agent 与 ICE-lite：候选优先级与 foundation、带节奏控制与重传的
  检查列表、peer-reflexive 候选、常规提名、角色冲突（487）、在获得远端凭据之前到达的检查、consent
  freshness（RFC 7675）、trickle（RFC 8838）与重启；STUN 使用 `akio-turn` 的编解码。RFC 5769 向量；
  与 pion/ice 互通。
- `akio-srtp`：SRTP/SRTCP（RFC 3711、RFC 7714），支持 AES-CM-HMAC-SHA1-80/32 与
  AEAD-AES-128/256-GCM、ROC 估计、防重放窗口；RFC 3711 与 RFC 7714 向量，并与 pion/srtp 逐字节比对。
- `akio-rtp`：RTP 头扩展（单字节与双字节形式）、RTCP（SR、RR、SDES、BYE、通用 NACK、PLI、FIR、REMB、
  传输层拥塞控制反馈）、带 NACK + RTX（RFC 4588）、报告与 RTT 的收发流、TWCC 与基于时延和丢包的
  带宽估计；Opus、G.711、G.722、VP8、VP9、H.264（RFC 6184）、H.265（RFC 7798）与 AV1 的载荷格式，
  以及无抖动缓冲延迟的组帧器。与 pion/rtp、pion/rtcp、pion/interceptor 逐字节比对。
- `akio-sctp`：基于 DTLS 的 SCTP（RFC 8261；RFC 9260 的核心部分），拥塞控制、快速重传、PR-SCTP
  FORWARD-TSN（RFC 3758）、流重置（RFC 6525）、DCEP 数据通道（RFC 8831/8832）；经 UDP 与
  pion/sctp 1.8 和 1.12 互通。

`akio-webrtc` 本身新增了 SDP offer/answer（BUNDLE、rtcp-mux、编解码器 / RTX / rtcp-fb / extmap 协商、
ssrc 与 FID 组、setup 角色与指纹、ICE-lite、候选、sctp-port / max-message-size、重新协商与 ICE 重启）
以及把各层粘合起来的 sans-io peer。测试覆盖模拟丢包链路（ICE + DTLS + SCTP + 媒体），并与 pion（数据
通道、Opus/VP8 回显、PLI、TURN 中继，两个 offer 方向）、fib 的 Go WebRTC（双向）以及无头 Chrome
（`tools/interop/media/browser.sh`：数据通道，Chrome 的摄像头与麦克风媒体回显后由其解码，两个 offer
方向）互通。新增 fuzz 目标 `ice_stun`、`srtp_unprotect`、`rtp_rtcp`、`rtp_codec`、`sctp_packet`；
`webrtc_sdp` 现在驱动新的 SDP 代码。

迁移说明：

- `akio-webrtc` 的 `unstable` feature 现在是预留的空 feature：`akio_webrtc::str0m`、
  `crypto_provider_str0m`、`Peer::with_rtc`、`RtcConfig::with_str0m` 与 `OtherEvent::as_str0m`
  已移除（它们本就不在 semver 承诺内）。
- 受保护的 API 不变，只是 `Event`、`OtherEvent`、`RtcConfig`、`RtcError` 与 `SdpChanges` 现在实现了
  `RefUnwindSafe`（`RtcError` 还实现了 `UnwindSafe`）：只增加了 auto trait，没有减少。
- 行为：默认不再提供 H.265（用 `RtcConfig::enable_h265(true)` 开启）；DTLS 只支持 1.2（浏览器与 pion
  协商的都是 1.2）；应答方取 DTLS 客户端角色（`a=setup:active`）；`OtherEvent` 的 `Debug` 输出变了
  （它从来不是稳定的）；`Endpoint` 仍没有 TURN 客户端（与以前一样，relay 候选需在别处获得）。
- 依赖：str0m、dimpl、p256 / ecdsa / elliptic-curve、它们引入的 RustCrypto crate 以及 rand 0.9 已退出
  库的依赖图；akio-dtls 与 dimpl 的内存互通测试已删除。p256/p384 0.13 仍是 akio-crypto 交叉检查的
  dev-dependency，因此 `deny.toml` 中对 RUSTSEC-2026-0387（crypto-bigint）的忽略现在只涉及它们。

### 变更：自研 HTTP 编解码（不再依赖 httparse、loona-hpack、regex）

DEV-PLAN“长期：去除第三方依赖”第 A 波。公开 API 不变。

- HTTP/1 头部解析（akio-http 的请求、chunked trailer 与客户端响应，akio-ws 客户端握手响应）改用自研解析器
  `akio_ws::http1`（`#[doc(hidden)]`）：零拷贝；增量（分多次读到的头部只扫描一遍，不再每次读都从头重新解析；
  会话也不再每次读都复制已缓存的字节）；按 RFC 9110/9112 严格校验：方法与字段名必须是 token，请求目标必须是
  可见 ASCII（httparse 放行的非 ASCII 字节现在返回 400），请求行各元素之间恰好一个 SP，拒绝孤立 CR、冒号前
  或首个字段前的空白以及过时的折行（响应中同样拒绝），行尾接受 CRLF 或单独 LF。头部值不再做 `str::trim`
  （按 RFC 9110 只去掉两侧的 SP/HTAB）。速度与 httparse（SIMD）相当，用的是安全代码中的按字扫描
  （`tools/codec-bench`）。
- HPACK 改为自研（`akio_http::hpack`，`#[doc(hidden)]`）：编码器带动态表，Huffman 编码不更长时使用，
  `authorization` / `proxy-authorization` / 较短的 `cookie` 用 never-indexed 字面量，对端修改
  `SETTINGS_HEADER_TABLE_SIZE` 后按 RFC 7541 §4.2 发送动态表大小更新（loona-hpack 从不发送）；解码器带动态表，
  大小更新只允许出现在头部块开头且不超过我方设置，整数不超过 32 位，解码过程中即应用头部列表大小限制（整个块
  仍会处理完，使动态表保持同步）；Huffman 解码每次处理 4 位。RFC 7541 附录 C 的向量双向通过；h2spec 147/147。
- 路由约束（`{id:[0-9]+}`）改用自研线性时间引擎（`akio_http::re`）：字面量、`.`、带范围/取反/转义的字符类、
  ASCII 的 `\d \w \s`（及其取反）、分组（含命名分组，不做捕获）、`|`、`* + ? {m} {m,} {m,n}` 及其惰性形式、
  `^`/`$`；不支持的语法（标志、`\b`、`\p{..}`、反向引用、POSIX 字符类、字符类集合运算、超过 1000 的计数）
  在注册时 panic 并指出问题。正则参数始终可用；akio-http 的 `regex` cargo feature 保留为空操作以保持兼容。
- 模糊测试：`http1_request` / `http1_client` 将头部解析器与 httparse 对比，`hpack` 与 loona-hpack 对比（编解码
  双向互通），新增的 `regex_match` 与 `regex` crate 对比；这些 crate 只作为 `fuzz/` 与 `tools/codec-bench`
  微基准（都在库的 workspace 之外）的依赖保留。

### 变更（内部）：自研系统调用与 io_uring 绑定（不再依赖 `libc`、`io-uring`）

DEV-PLAN“不依赖三方库”第 B 波。公开 API 不变；行为、errno 与 `EINTR` 处理不变。

- `akio-sys` 在 `akio_sys::ffi`（`#[doc(hidden)]`，内部）中声明自有的操作系统绑定：C 类型、常量、`#[repr(C)]` 结构体（`sockaddr_in`/`in6`/`storage`/`ll`、`msghdr`、`mmsghdr`、带 `CMSG_*` 辅助函数的 `cmsghdr`、`iovec`、`epoll_event`（x86_64 上为 packed）、`kevent`、`timespec`、`pollfd`、`cpu_set_t`、`sigaction`、`utsname`），以及 C 库（Linux，glibc 或 musl）与 libSystem（macOS）函数的 `extern "C"` 声明。没有 C 封装的系统调用（`bpf`、`io_uring_*`）经 `syscall(2)` 调用，系统调用号按架构区分。支持 Linux x86_64 与 aarch64（riscv64 / loongarch64 共用通用布局）以及 macOS aarch64 / x86_64；其他 Linux 架构会以明确的错误信息编译失败，而不是悄悄使用错误的布局。
- 每个布局与常量都在仅测试用的模块中与 `libc` crate 对比（`libc` 现在只是 dev-dependency），已在 macOS aarch64、Linux aarch64 和 Linux x86_64 上验证。
- `akio-uring` 拥有自研 io_uring 绑定（`ring`）：`io_uring_setup` / `io_uring_enter` / `io_uring_register`，按内核内存序访问的 mmap SQ/CQ ring 与 SQE 数组，反应器用到的提交项（multishot accept、带缓冲区选择的 multishot recv、poll add、async cancel 与 cancel-any、read），CQE 标志，opcode 探测与 `IORING_FEAT_*` 检查（探测现在也要求 `IORING_FEAT_EXT_ARG`），SQPOLL 以及 cooperative / single-issuer / deferred task-run 设置。buffer ring、`KernelBuf`、在途取消与 graveyard 逻辑不变。
- `akio-ebpf` 与 `akio-dpdk`（TAP、AF_PACKET）改用 `akio_sys::ffi`。

### 变更（实验性层级）：akio-dpdk 使用自研 TCP/IP 协议栈

`akio-dpdk` 不再依赖 smoltcp（DEV-PLAN“去除第三方依赖”第 A 波）：用户态协议栈改为 akio 自研，位于
`crates/akio-dpdk/src/net`（安全 Rust，`#![forbid(unsafe_code)]`，无依赖），`Device` 种类、
`DpdkConfig` 与 `Backend::Dpdk` 的集成方式不变。

- 以太网 II；ARP 缓存 60 s，并为等待解析的报文排队（发往新邻居的第一个 SYN 不再被丢弃，smoltcp 版本
  因此要多等 1 s 的 SYN 重传）；IPv4 发送分片与带上限的重组（超过 MTU 的 UDP 数据报现在可用）；ICMP
  回显应答、端口/协议不可达，收到的不可达会交付给已拨出的 UDP 连接（以 `ConnectionRefused` 关闭，与
  内核后端一致）。
- 遵循 RFC 9293 的 TCP：RFC 6298 的 RTT / RTO，SACK（RFC 2018）与 RFC 6675 风格的恢复，NewReno
  快速恢复（RFC 6582），CUBIC（RFC 9438，默认）或 NewReno，窗口缩放与时间戳及 PAWS（RFC 7323），
  延迟 ACK，keepalive，可复用的 TIME-WAIT，RFC 5961 挑战 ACK，带 SYN cookie 的监听 backlog。
- I/O 循环改为事件驱动，并使用每连接一项的定时器堆（smoltcp 版本在每轮有流量的迭代中检查所有连接）；
  ACK 按接收批次合并；内存链路的一端发送后会唤醒对端线程。
- 多队列 DPDK 端口上可以拨号（原先返回 `Unsupported`）：本地端口对应其队列，RSS 放到其他队列的回包
  会被转交。
- `DpdkConfig` 新字段：`syn_cookies`（默认 `true`）、`congestion`（新类型 `akio::dpdk::Congestion`，
  默认 `Cubic`）、`tcp_keepalive`（默认 `None`）。`udp_buffer` 现在限制每个 UDP 端口排队的数据报。
- TAP 与 AF_PACKET 设备直接使用 `libc`（`src/sys.rs`）；AF_PACKET socket 使用 8 MiB 接收缓冲区，并
  跳过本机发出的帧。
- 测试：逐层单元测试、虚拟时间中的模拟丢包/乱序链路，内核对端测试新增 `tc netem` 丢包、20 ms 下的
  4 MiB 窗口、500 条并发连接、向内核拨号与 ping；模糊测试目标 `dpdk_ethernet`、`dpdk_arp`、
  `dpdk_ipv4`、`dpdk_tcp`、`dpdk_udp`、`dpdk_icmp`、`dpdk_stack`。基准示例 `stack-bench`；与 smoltcp
  版本的 A/B 对比见 docs/BENCHMARKS.zh-CN.md。
- `deny.toml`：去掉了 smoltcp 带来的 0BSD 许可证与 `bitflags@1` 重复项。

### 变更（性能）：QUIC 与 TLS 热路径（DEV-PLAN 性能优化）

API 无变化。Ryzen 7 7800X3D，回环，交替运行三轮（见 docs/BENCHMARKS.zh-CN.md）：

- `akio-quic`：单流大块吞吐 3.4-3.7 → 5.7-5.8 Gbit/s（quinn-proto 版本的 1.25 倍，之前为 0.72 倍），单连接 64 个并发的
  HTTP/3 请求 17.1 万 → 41.5-42.6 万次/秒，握手 +2%。pacer 原先把 RTT 下限设为 1 ms，令牌桶一空就通过定时器线程为每个包
  唤醒一次发送方；现在使用测得的 RTT，并等整批令牌补满再发（与 quinn-proto 相同），被 pacing 的数据以 GSO 批次从 I/O 线程
  发出（每 GiB：futex 调用 42.3 万 → 5600 次，上下文切换 18.2 万 → 9500 次）。另外每个包的簿记更省（流映射不再用 SipHash，
  按序插入区间只需一次查找，批次缓冲区与包号空间选择不再逐个数据报分配内存）。
- `akio-tls`：收到的记录只复制一次，直接进入调用方的明文缓冲区并在那里解密（以前经过接收缓冲区再复制出来）；大块写入一次性
  为所有记录预留空间。16-64 KiB 记录的加密 + 解密提升 5-7%。握手经过剖析：98% 以上是曲线运算与哈希，因此未改动。新增
  `crates/akio-tls/examples/tls-bench.rs`，与 rustls 0.23 + ring 对比（仅为开发依赖）。

### 变更（性能）：akio-deflate 达到 zlib-rs 的速度（DEV-PLAN 性能优化）

`akio-deflate`（仍为 `#![forbid(unsafe_code)]`，无依赖，不用 SIMD）的压缩速度现在为使用 zlib-rs
后端的 flate2 的 0.94-1.48 倍（之前为 0.25-0.9 倍），输出最多大 0.5%（45 组级别 × 语料中 36 组完全
相同）；解压为 0.82-1.23 倍（之前为 0.7-0.85 倍）。在 x86-64 上测量，表格见 docs/BENCHMARKS.zh-CN.md。
对每种窗口大小（8 按 9 布局）输出的流与之前一样有效；API 不变。

- 压缩采用 zlib-ng / zlib-rs 的级别表与匹配策略：四字节哈希（级别 9 为三字节）；级别 1 为 `quick`
  （每个位置只探测一次，直接写出固定编码块，若存储块更小则改用存储块），级别 2 为 `fast`，级别 3-6 为
  `medium`（贪心，级别 5 起向前多看一个匹配），级别 7-9 为惰性的 `slow`，级别 9 使用 zlib-ng 的跳链
  搜索。候选匹配先做廉价的排除检查，再每次比较 8 字节。**级别 1 的输出现在比之前最多大 40%**（与
  zlib-ng、zlib-rs 的级别 1 相同），速度为之前的 1.7-2.9 倍；级别 2-9 快 1.03-4 倍，输出比之前小 12%
  到大 3.4% 不等。
- `Deflater::reset`（不保留上下文的 permessage-deflate）对短流只清空它用过的哈希槽，而不是整张表；
  存储块直接从窗口写出；构造 Huffman 编码时统计码长不再受存储转发停顿影响。
- 解压：快速路径无分支地补充 64 位比特，每次补充后解码最多三个字面量或一个长度/距离对；匹配以 8 或
  16 字节为单位复制（重叠匹配也是）；完整编码的解码表不再预先清零。
- permessage-deflate 回显（`pmd_echo`，级别 6，保留上下文）与 zlib-rs 相比：64 B 消息 1.84 倍，
  512 B 1.04 倍，4 KiB 1.00 倍，64 KiB 0.98 倍（之前为 1.36 / 0.62 / 0.75 / 0.54 倍），线上字节与
  zlib-rs 相同。
- `bench` 示例覆盖级别 1..=9（`BENCH_LEVELS`）、生成的语料加上传入的文件，并提供剖析模式
  （`BENCH_PROFILE`）；新的流式测试覆盖每个级别、窗口大小与刷新方式。

### 新增

- `akio-protobuf` 与 `akio-protobuf-build`（DEV-PLAN“不依赖第三方”第 A 批）：自研的 protobuf
  运行时与代码生成器，取代 prost，没有任何依赖。
  - `akio-protobuf`：线格式、`Message`（编码、解码、合并、长度前缀分帧）、开放枚举
    （`Enumeration`）、保留未知字段（`UnknownFields`）、`Name`、有界解码（最多 100 层嵌套、检查
    长度、检查 UTF-8；线类型不符的字段作为未知字段保留，与 C++、Go 一致），以及 `well_known`
    （`Empty`、`Timestamp`、`Duration`、`Any`、包装类型、`FieldMask`、`Struct` / `Value` /
    `ListValue`，含与 `std` 类型的转换和 `Any::pack` / `unpack`）。编码结果与 protoc 的 C++
    运行时逐字节一致。
  - `akio-protobuf-build`：`.proto` 解析器（proto3 与 proto2：消息、嵌套类型、枚举、`optional`、
    `required`、`repeated`、`map`、`oneof`、默认值、package、import、内置 well-known 类型）与供
    `build.rs` 使用的 Rust 代码生成器（`compile(&["x.proto"], out_dir)`、`Config`），不需要
    `protoc`。service 生成 `akio-grpc` 桩代码：`<service>_server` 中的 trait 与 `register`，以及
    类型化的 `<service>_client`；此时消息也实现 `akio_grpc::codec::Message`。
  - 用 protoc 生成的黄金编码、与 prost 的差分（测试与 fuzz 目标 `protobuf_diff`），以及与 grpc-go
    自带的 route_guide / helloworld 生成代码双向互通（`tools/interop/grpc/run.sh`，新增
    `tools/protobuf-test`）做了验证。
- `akio-grpc`：`Sink::send_message` 与 `ClientSink::send_message`（编码一个 `codec::Message` 后
  发送），以及重导出 `akio_grpc::Headers`。

- `akio-prefork`（M6，可选）：用多个 worker 进程服务同一个程序。supervisor 以 N 个 worker 的身份重新执行
  当前二进制（不在多线程之后 fork），每个 worker 运行自己的 `Engine`；监听套接字通过 `SO_REUSEPORT`
  共享（Linux 默认），或从 supervisor 继承（`ListenMode::Inherit`，macOS 默认；重启与重载期间不拒绝任何
  连接）；崩溃的 worker 按指数退避重启；SIGTERM/SIGINT 让 worker 排空后退出，SIGHUP（或
  `Supervisor::reload`）启动新一代 worker，并在替代者就绪后停止对应的旧 worker；可选 CPU 绑核（Linux）；
  `Worker` 提供序号、worker 数与代数。示例 `prefork-http`，手册章节“多进程服务（prefork）”。
- `akio::Listener::tcp_from_std`：服务一个已绑定并在监听的套接字（从 supervisor 继承、systemd socket
  activation）；内部的 `EpollGroup::bind_listener` / `UringGroup::bind_listener`。
- `akio-sys`（内部）：`process` 模块（在 `pre_exec` 中让子进程继承 fd、设置 CPU 亲和性与父进程退出信号，
  `take_inherited_fd`、`reserve_reuseport`、self-pipe 方式的 `signal_pipe`、`kill`）。
- `akio-deflate`（内部，DEV-PLAN“不依赖第三方”第 A 波）：纯安全 Rust、无依赖的 DEFLATE、zlib 与 gzip，
  替代 `akio-ws`（permessage-deflate）、`akio-http`（压缩中间件）与 `akio-grpc`（gzip 消息）中的
  `flate2`/`zlib-rs`。流式 `Inflater`（任意拆分输入、有界输出、窗口 2^8..2^15、与 zlib 相同的编码检查）
  与 `Deflater`（哈希链、惰性匹配、zlib 级别 0..=9、限长动态 Huffman、固定或存储块、同步/完全刷新、
  窗口 2^8..2^15），以及 Adler-32 与 CRC-32。与 zlib-rs 和 `gzip(1)` 双向互通；模糊测试目标
  `deflate_inflate`（与 zlib-rs 差分）和 `deflate_roundtrip`；Miri 运行其测试，Miri 任务重新运行
  akio-grpc 的 gzip 测试（docs/unsafe-review.zh-CN.md 中 zlib-rs 的别名问题不再适用）。其他 crate 的公开
  API 不变。
- `akio-ws`：permessage-deflate 支持 8 位窗口。服务端接受 `server_max_window_bits=8`（以前会拒绝该提议），
  被告知 `client_max_window_bits=8` 的客户端会压缩（以前发送未压缩消息）；此时压缩器把距离限制在
  250 字节以内。`deflate::Deflater`、`deflate::Inflater` 与 `protocol::Decoder` 现在实现 `UnwindSafe`
  （不再持有 zlib-rs 状态）。

### 弃用

- `akio-grpc` 的 `prost` feature（不在 semver 承诺之内）：仍可使用，请改用 `akio-protobuf` /
  `akio-protobuf-build`。它可能在某个 minor 版本中移除。

### 修复

- `akio-ws`：每个 WebSocket 连接都带着约 2 KB 内联的 permessage-deflate 状态（`Option` 中的
  akio-deflate inflater 与 deflater），即使没有协商压缩；现在状态改为装箱。升级 + 一次 echo 之后的
  空闲连接：3,486 → 1,426 字节。
- io_uring：优雅关闭期间，multishot accept 在取消生效前已完成接受的连接会被重置；现在它们会被服务
  （收到第一份数据后调用 `on_shutdown`），并且排空要等 accept 真正结束才完成，监听套接字因此确实被关闭。
- `akio-dpdk`（实验性，M6）：内核旁路后端。用户态 TCP/IP 协议栈（smoltcp，IPv4）运行在 akio 的
  I/O 线程上，底层可以是 DPDK 端口（按 `EalConfig` 初始化 EAL，每个 rx/tx 队列对一个线程，mbuf
  批量收发，多队列时用 RSS 并在队列间扇出 ARP）、Linux TAP 接口、AF_PACKET socket 或进程内的
  `MemoryWire`。UDP listener 每次 `on_data` 交付一个数据报，TCP listener 交付字节流，支持
  `dial` / `dial_udp`、背压、空闲超时、遥测与优雅关闭，因此协议 crate（akio-kcp 等）无需修改即可
  运行。同一设备上的多个 listener 共享该设备的协议栈与线程。
- `akio`：cargo feature `dpdk`（`Backend::Dpdk(DpdkConfig)`，再导出 `akio::dpdk`）与 `dpdk-pmd`
  （同时支持 DPDK 端口；通过 pkg-config 查找并链接 libdpdk）。实验性：不在 semver 承诺范围内
  （docs/api-stability.zh-CN.md）。
- `akio-core`（面向后端，`#[doc(hidden)]`）：`ConnInner::new_virtual` 与
  `ConnInner::drain_output`，供由用户态协议栈搬运字节的连接使用。
- `tools/dpdk/`（Dockerfile + `test.sh`）与重型 CI 任务 `dpdk`：基于发行版的 DPDK 构建，并通过
  DPDK 的 `net_tap` PMD（单队列与双队列）smoltcp 的 TAP 设备以及 veth 对上的 AF_PACKET，与内核协议栈互测 UDP/TCP echo。
- `Engine::bind_udp` 与 `UdpBinding`（akio、akio-core）：在引擎运行中绑定的非连接 UDP socket，
  像 UDP 监听器一样服务（每个对端地址一个连接），并可用 `UdpBinding::send_to` 向任意地址发送。
  ICE agent 与 TURN 中继需要它。
- `akio-turn`（新 crate）：STUN 编解码（RFC 8489，含 TURN 与 ICE 属性、`MESSAGE-INTEGRITY`、
  `FINGERPRINT`）、`StunServer`，以及 UDP 上的 TURN 中继 `TurnServer`（RFC 8656）：长期凭据的分配
  （`static_auth`，以及用于 TURN REST API 的 `ephemeral_auth`）、权限、通道、Send/Data 指示、刷新、
  `EVEN-PORT` 与 `RESERVATION-TOKEN`、无状态 nonce、配额，以及默认拒绝私有与回环对端的对端策略；
  `TurnCore` 是同一服务器的 sans-io 状态机。互通：pion/turn 客户端与 coturn 的
  `turnutils_uclient`。
- `akio-webrtc`（新 crate）：基于 sans-io 的 `str0m` 0.24、跑在 akio UDP 上的 WebRTC。
  `RtcServer` 服务一个 UDP 监听器（默认 ICE-lite，按 ICE 用户名与源地址分流各 peer）；`Endpoint`
  在 `bind_udp` socket 上运行完整 ICE agent，可从 STUN 服务器获取 server-reflexive 候选。`Peer`
  （任意线程）可在数据通道上发送、写媒体、请求关键帧、重新协商；`PeerHandler` 回调对每个 peer
  逐个执行。DTLS 1.2/1.3 与指纹校验、SRTP（AES-CM、AES-GCM）、SCTP 数据通道（可靠或不可靠、
  有序或无序）、带 NACK、PLI/FIR、TWCC 的 RTP/RTCP。纯 Rust 加密实现（RustCrypto 与 `dimpl`，
  无需 C 工具链）。与 pion 互通（两种 offer 方向的数据通道与媒体，以及经 akio TURN 中继），并与 fib
  的 Go 版 WebRTC 互通（数据通道）；
  `tools/interop/webrtc/run.sh`。
- 模糊测试目标 `stun_message`、`turn_server` 与 `webrtc_sdp`。
- `akio-media`（M7 流媒体），新 crate：一个流 hub，周围是 RTMP、RTSP、SRT、HTTP-FLV、WS-FLV、HLS
  以及 WHIP/WHEP 信令。
  - `hub`：按路径区分的流，一个推流者多个订阅者，用于秒开的 GOP 缓存，`Dropper`（慢播放者丢帧至下一个
    关键帧），推流 / 播放鉴权钩子，轨道未知前先预留路径，等待（重新）推流者，`Timeline` 时间戳规整，
    按流统计。
  - RTMP 服务端：简单握手与 Flash digest 握手、chunk 流、推流 / 播放、Enhanced RTMP（H.265 `hvc1`、
    Opus）；AMF0 / AMF3；FLV 封装 / 解封装（传统与增强 tag）。
  - HTTP-FLV 与 WS-FLV 播放（`HttpFlv`），MPEG-TS 分段的 HLS，支持 LL-HLS 分片、预加载提示与阻塞式刷新
    （`Hls`），同时分发二者的 `MediaHttp`；MPEG-TS 封装器。
  - RTSP 1.0 服务端（ANNOUNCE/RECORD、DESCRIBE/SETUP/PLAY，支持 TCP 交织与 UDP，Digest/Basic 鉴权），
    H.264/H.265/AAC/Opus/G.711 的 RTP 打包与解包（为带 B 帧的视频推算解码时间），SDP，以及带
    `WebRtcEngine` 集成 trait 的 WHIP/WHEP HTTP 信令。
  - SRT live 模式（HSv5 主叫/监听、ARQ、TSBPD、基于密码的 AES-CTR 加密、stream ID 访问控制），提供基于
    hub 的 `SrtServer` 与 `srt::dial` / `push` / `pull`；增量式 MPEG-TS 解复用器（`mpegts::demux`）。
  - 已与作为推流端和播放端的 ffmpeg / ffprobe 互通测试（SRT 在 Docker 中使用 libsrt）；模糊测试目标
    `rtmp_server`、`flv_demux`、`amf_decode`、`rtsp_server`、`sdp_parse`、`rtp_depacketize`、
    `mpegts_demux`、`srt_listener`、`srt_conn`。
- `akio_ws::WsSender::queued_bytes`，供向慢速对端推流的生产者控制节奏。
- `akio-bittorrent`（M7）：bencode；v1 .torrent 文件（路径安全检查、`Builder`）与磁力链接；HTTP
  与 UDP tracker 的编解码、`TrackerClient`（akio-http、`dial_udp`）和 `TrackerServer`（共用一个
  存储的 akio-http service 与 UDP acceptor）；带 Fast 扩展、扩展协议、ut_metadata 和 ut_pex 的
  peer wire 协议；MSE/PE（DH-768、RC4）；带 LEDBAT 的 uTP；主线 DHT；`port::UdpPort`，让 uTP 与
  DHT 共用一个 akio UDP listener；以及 `client::Client`（磁力链接、带残局模式的最稀有优先选片、
  请求流水线、带乐观 unchoke 的 choke 算法、在逻辑池上进行的存储与 SHA-1 校验、PEX、DHT、
  tracker、事件）。与 libtorrent 2.0 和 aria2 1.37 互通（`tools/interop/bittorrent/run.sh`）；
  模糊测试目标 `bt_bencode`、`bt_peer_wire`、`bt_krpc`、`bt_utp`、`bt_tracker`、`bt_mse`。
- `Engine::dial_udp_from`：在 UDP listener 自己的 socket 上建立对端连接，使发往新地址的数据报从
  listener 的端口发出（DHT 节点、uTP）。

### 修复

- 当 engine 同时有 TCP listener 与 UDP listener（或 UDP 客户端线程）但没有 `client_threads` 时，
  `Engine::dial` 不再选中 UDP group（并因此失败）。

## [1.0.0-rc.1] - 2026-11-14

1.0 的第一个发布候选版：API 冻结以供评审。每个 crate 的公开 API 记录在 `api/<crate>.txt` 中，并在
CI 中检查。

### 新增

**核心引擎（M0–M1）**
- 每核一线程的事件循环：每个 I/O 线程拥有自己的 reactor、连接、缓冲区和定时器轮；回调直接在所属
  线程上运行，因此连接级 handler 状态无需加锁（ADR-001..004）。
- `Handler` / `Acceptor` / `fn_acceptor`，以及 `Conn`：可克隆的 `Send + Sync` 句柄，提供 `send`、
  `send_owned`、`send_shared`（`SharedBuf`）、`send_segments`、`cork`/`flush`、
  `close`/`close_after_send`、`hold_reads`、`on_drain`；连接关闭后使用句柄返回 `Error::Closed`。
- 后端：`akio-epoll` 中的 epoll（Linux）与 kqueue（macOS）；`SO_REUSEPORT` 分发 accept；异步
  `Engine::dial`。
- 背压（写高水位、`max_queued_bytes`）、空闲与写超时、连接数上限、带超时的优雅停机。
- 连接发送路径的 `loom` 模型；5,000 个同时连接与 100,000 个空闲连接的压力测试。

**逻辑线程池、io_uring、UDP、TLS（M2）**
- `akio-pool` 自适应有界线程池；`Conn::spawn_blocking`，完成回调回到连接所属 I/O 线程；有序响应
  槽（`Conn::reserve_response`、`ResponseSlot`、`ResponseStream`）。
- 慢回调检测（`Config::slow_callback_threshold`、`slow_hook`）。
- `akio-uring`：io_uring 后端（multishot accept/recv、provided-buffer ring、内核探测并回退到
  epoll）；按 listener 选择后端（`Listener::backend`）。
- UDP：`Listener::udp`（每个对端一个 `Conn`）、`Engine::dial_udp`、`recvmmsg`/`sendmmsg`、UDP
  GSO/GRO、`udp_max_peers`。
- `akio-tls`：rustls 作为 `Conn` 之下的 sans-io 传输层（`Tls::server`、`Tls::client`、`tls_info`）。

**HTTP 与 WebSocket（M3）**
- `akio-http`：支持 pipelining、chunked 消息体与 trailer、流式请求与响应体的 HTTP/1.1 服务器，
  `Router`（静态 > `:param` > `*wildcard`、正则参数、嵌套、layer），中间件（recover、request id、
  CORS、logger、response time、compress、etag、csrf、limiter），静态文件（`files::Files`：range、
  预压缩文件、缓存、`sendfile`），HTTP/1 客户端（`client::Client`、`ResponseFuture`）。
- `akio-ws`：RFC 6455 及 permessage-deflate、`PreparedMessage` 广播、子协议、origin 检查；服务端
  升级（`Context::upgrade_websocket`）与客户端（`akio_ws::client`）；Autobahn 测试全部通过。

**HTTP/2 与更多协议（M4）**
- 基于同一 `Service` 的 HTTP/2 服务器（h2c prior knowledge 与 upgrade、ALPN `h2`、流量控制、HPACK、
  push）以及 `h2client::H2Client`；h2spec 全部通过。
- `akio-mux`（一个端口上的多种协议）、`akio-arpc`（lesismal/arpc 线上格式）、`akio-grpc`（基于
  akio-http 的 unary 与流式 gRPC、gzip、deadline、拦截器、可选 prost 辅助）、`akio-socks`
  （SOCKS5/4/4a 与 HTTP CONNECT）。

**QUIC、HTTP/3、KCP、eBPF（M5）**
- `akio-quic`（在 akio UDP 上驱动 quinn-proto）与 `akio-h3`（带 QPACK 的 HTTP/3，客户端与服务端）。
- `akio-kcp`：与 skywind3000/kcp 和 kcp-go 兼容的 KCP（加密、Reed–Solomon FEC）。
- `akio-ebpf`：通过 `Accel::Ebpf` 按 CPU 或一致性哈希的 `SO_REUSEPORT` 分流（经典 BPF 无需特权，
  有特权时用 eBPF），以及内核内的 sockmap `Relay`。

**生产就绪（M6）**
- 遥测：每线程计数器、`Engine::metrics`（Prometheus 与 JSON）、连接表、慢回调环形记录、设置热更新
  （`Engine::reload`）、`akio_http::observe` 端点与 HTTP 指标。
- 带种子的混沌测试（engine、fd 耗尽、TLS、HTTP/WebSocket）。

**1.0 稳定化**
- 21 个 fuzz 目标及语料和覆盖率报告；`cargo-deny`/`cargo-audit` 门禁；unsafe 审查
  （docs/unsafe-review.zh-CN.md）、Miri 与 sanitizer job；严格的 lint 集；中英文 mdBook 指南及迁移
  指南；基准测试报告。
- API 冻结：`docs/api-stability.zh-CN.md`（semver、MSRV 与平台策略）、`docs/deprecation.zh-CN.md`、
  本变更日志、由 CI job `public-api` 检查的公开 API 快照（`api/*.txt`、`tools/api/public-api.sh`），
  以及在 1.0.0 发布后生效的 `semver-checks` job。
- 评审新增的 API：`AnyAcceptor` 与 `Listener::serve_any`（类型擦除的 acceptor，`akio-mux` 使用）；
  `Request::new`、`ClientRequest::new`/`body`、`FileBody::new`；`akio` 再导出 `Part`、
  `ResponseStream`、`Transport` 和 `SharedBuf`（`akio-core` 也再导出 `SharedBuf`）；
  `akio_h3::H3Error`；`InflateError`、`ProtocolError`（ws）、`FrameError`（arpc）和 `QpackError`
  实现 `Display`/`Error`；`akio_core::Error::source` 返回底层 I/O 错误。
- 每个公开类型都实现 `Debug`；构建器方法带 `#[must_use]`。

### 变更（破坏性，附迁移方式）

配置与报告结构体以及将会增长的枚举现在是 `#[non_exhaustive]`：在 akio 之外不能再使用结构体
字面量。从 `Default`（或预设）开始，再给字段赋值：

```rust
// 之前
let cfg = Config { idle_timeout: Some(d), ..Config::default() };
// 之后
let mut cfg = Config::default();
cfg.idle_timeout = Some(d);
```

受影响的结构体：`akio`：`Config`、`UringConfig`、`EbpfConfig`、`PoolConfig`、`PoolStats`、
`SlowCallback`、`UdpStats`、`ConnInfo`、`LoopMeta`、`LoopCounters`、`LoopMetrics`、`Metrics`、
`ReloadReport`、`SlowRecord`；`akio-tls`：`TlsInfo`；`akio-http`：`HttpConfig`、`H2Config`、
`H2Options`、`WsOptions`、`Request`、`Response`、`FileBody`、`ClientRequest`、`ClientResponse`、
`Cors`、`Compress`、`LogRecord`、`HttpSnapshot`；`akio-ws`：`WsConfig`、`DialOptions`、`PmdOffer`、
`PmdParams`、`ProtocolError`；`akio-grpc`：`CallOptions`、`Status`、`Metadata`；`akio-kcp`：
`KcpConfig`、`Stats`；`akio-h3`：`H3Config`；`akio-ebpf`：`AttachOptions`、`SteerInfo`、`Probe`；
`akio-arpc`：`proto::Message`。枚举（`match` 需加通配分支）：`akio::Error`、`Part`、`Backend`、
`Accel`、`AccelStatus`、`akio_http::Method`、`Version`、`BodyMode`、`ClientError`、
`akio_ws::client::WsClientError`、`deflate::InflateError`、`akio_mux::Rule`、
`akio_arpc::CallError`、`proto::Cmd`、`akio_quic::Error`、`akio_h3::qpack::QpackError`、
`akio_kcp::KcpError`、`CloseReason`、`akio_ebpf::Steering`、`HashKey`、`Tier`。

重命名与签名变更：

| Crate | 之前 | 之后 |
|---|---|---|
| akio | `Listener::serve_dyn(Arc<dyn DynAcceptor>)`（隐藏） | `Listener::serve_any(impl Into<AnyAcceptor>)` |
| akio-mux | `Mux::into_dyn() -> Arc<dyn DynAcceptor>` | `Mux::into_any() -> AnyAcceptor`（另有 `From<Mux> for AnyAcceptor`；可直接把 `Mux` 传给 `serve_any`） |
| akio-mux | `Mux::route_dyn(rule, Arc<dyn DynAcceptor>)` | `Mux::route_any(rule, impl Into<AnyAcceptor>)` |
| akio-mux | `Mux::max_sniff(n)` | `Mux::max_sniff_bytes(n)` |
| akio-http | `H2Client::connect(..)` | `H2Client::dial(..)` |
| akio-http | `H2Client::connect_blocking(..)` | `H2Client::dial_blocking(..)` |
| akio-ws | `client::connect(..)`（阻塞） | `client::dial_blocking(..)` |
| akio-ws | `INTERNAL_ERROR` | `protocol::close::INTERNAL` |
| akio-arpc | `dial(..)`（阻塞） | `dial_blocking(..)` |
| akio-arpc | `Routes::max_body(n)` | `Routes::max_body_bytes(n)` |
| akio-grpc | `GrpcClient::gzip(bool)` | `GrpcClient::compress(bool)`（与 `GrpcServer::compress` 同名） |
| akio-grpc | `GrpcServer::max_message(n)` | `GrpcServer::max_message_bytes(n)` |
| akio-h3 | `H3Client::connect(..)` | `H3Client::dial(..)` |
| akio-h3 | `server(quic, service)` | `serve(quic, service)` |
| akio-h3 | `server_with(quic, service, cfg)` | `serve_with(quic, cfg, service)`（配置在 service 之前，与 `akio_http::serve_with` 一致） |
| akio-h3 | `H3Config::max_body`、`max_field_section` | `max_body_bytes`、`max_field_section_bytes` |
| akio-h3 | `request`、`request_blocking`、`get` 返回 `Result<Response, String>` | `Result<Response, H3Error>`（`Closed`、`Reset(code)`、`Protocol`、`Timeout`） |
| akio-kcp | `Config` | `KcpConfig` |
| akio-kcp | `KcpServer::new`、`dial`、`dial_conv`、`Crypt::new` 返回 `Result<_, String>` | `std::io::Result<_>`（设置有误时为 `InvalidInput`） |
| akio-kcp | `Kcp::stats: [u64; 4]`（公开字段） | 改为私有；请用 `Session::stats()` |
| akio-ebpf | `Relay::new_unchecked(pairs)` | `Relay::new_any_kernel(pairs)` |
| akio-ebpf | `Relay::splice_conns(&Arc<ConnInner>, &Arc<ConnInner>)` | `Relay::splice_conns(&Conn<A>, &Conn<B>)` |

移出受保护 API（现为 `#[doc(hidden)]`；面向后端或测试的辅助，可能在任何发布中变化）：
`akio_core::{LoopLink, Task, Pool, LoopStats, telemetry::Counter, telemetry::json_str,
telemetry::prometheus_header}` 以及仅供后端使用的 `Telemetry` 方法、`akio::{DynAcceptor,
DynHandler}` 再导出、`akio_http::transport`、`akio_ws::WsSession`、
`akio_ebpf::{cbpf, SLOTS, slot_table, expected_index}`。

版本：所有 crate 均为 `1.0.0-rc.1`，相互之间以精确（`=`）版本依赖；`akio-sys`、`akio-buf`、
`akio-timer`、`akio-pool`、`akio-epoll` 和 `akio-uring` 是内部 crate，自身不作 semver 承诺
（见 docs/api-stability.zh-CN.md）。

[Unreleased]: https://github.com/lesismal/akio/compare/v1.1.1...HEAD
[1.1.1]: https://github.com/lesismal/akio/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/lesismal/akio/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/lesismal/akio/releases/tag/v1.0.0
[1.0.0-rc.1]: https://github.com/lesismal/akio/releases/tag/v1.0.0-rc.1
