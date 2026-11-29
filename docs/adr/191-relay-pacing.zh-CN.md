# ADR-191：连接之间的转发：通用的节流辅助、读暂停的原因位、发送队列阈值通知与半关闭

[English](191-relay-pacing.md) | 简体中文

状态：第一、二阶段已实现（2026-11-29）；第三阶段已实现（2026-11-29）；akio-socks 的隧道采用（akit A312，2026-11-29）

## 背景

akio 是回调（推）模型：框架把读到的数据交给 `on_data`，`send` 可以从任意线程把数据放进发送队列。
所以把一条连接读到的数据转发到另一条连接时，背压不会自然形成（tokio 的拉模型里，task 不调用
`read().await` 就不读）：每次 `send` 之后都要检查对端的积压，超过水位就暂停这一侧的读，对端排空后
再恢复。

这段配对逻辑现在被手写了很多份，彼此有细微差别：

- `akio-socks` 的 `forward`（`HIGH_WATER` 256 KiB）：没有"已暂停"标志，积压超过水位后每次读都会再次
  `hold_reads(true)` 并重新注册 `on_drain`。
- `akio-turn` 的 `tcp::forward`：同样的写法，水位来自 `TurnConfig::tcp_relay_buffer`。
- `akio-h3` 的 interop 示例。
- akit 里还有十几处（`akit-tunnel/src/pace.rs` 的 `Gate`、`akit-l4`、`akit-proxy` 的 websocket 和
  relay 等），每处自己维护 `held` 标志和锁。

这些写法共同受限于 akio-core 现有原语的三个问题：

1. **`on_drain` 只有一个槽位，并且要等队列完全清空才回调。** 注册新的会替换旧的，所以转发占用了它，
   应用就不能再用它。等到完全清空才恢复读，会在对端 socket 上留下一段空档：恢复读、读到数据、再写出
   之前，发送方向无事可做。高带宽时延积的链路上吞吐会受影响。fib 的 `NotifyOutput(limit, fn)` 在积压
   降到 limit/2 时就回调，没有这个空档。
2. **`hold_reads(bool)` 是一个布尔值，不能叠加。** 转发要暂停读，应用也可能因为别的原因暂停读（比如
   上游还没连上时暂停客户端）。两者共用一个标志，转发恢复读时会把应用的暂停一起解除。akit 的 `Gate`
   有 `hold` 和 `release` 两个方法，共用同一个标志，就是这个问题。akio-core 内部其实已经有多个暂停原因
   （`hold`、`ordered_hold`、引擎的字节预算），只是没有给转发单独留一个。
3. **TCP 连接收到 EOF 就整体关闭**（`close_after_responses`：写完已排队的数据后关闭）。转发时一侧发来
   FIN，本应只把 FIN 传给另一侧（`shutdown_write_after_send`，ADR-122），同时继续把另一侧的回复送回来。
   现在的做法是两侧一起关，"先关闭写方向、再等回复"的客户端（`nc -N`、部分 HTTP/1.0 客户端、
   RFC 9113 §8.5 的 CONNECT 隧道）拿不到回复。

## 决定

分三阶段实施。第一、二阶段只改 akio-core 和 akio，不改变任何现有接口的行为。

### 第一阶段：核心原语（akio-core）

1. **发送队列阈值通知**：`ConnInner::on_queued_below(low, f) -> bool`，`Conn<H>` 上提供同名方法。
   - 当前排队字节数（与 `queued_bytes()` 的口径相同）已经不超过 `low` 时返回 `false`，不保存 `f`，也不
     调用它（调用方自己接着处理）。否则保存 `f` 并返回 `true`。之后排队字节数降到 `low` 以下，或者连接
     关闭时，`f` 被调用一次。
   - 可以同时注册多个等待者（一个小 `Vec`），与 `on_drain` 互不影响。`on_drain` 保持原样。
   - 回调在写锁之外执行，和 `on_drain` 一样（沿用 `stash_drain` / `run_drained` 的做法）。
   - 热路径成本：没有等待者时，写完一批数据后只多读一个原子标志。有等待者时才比较排队字节数。
2. **转发专用的读暂停位**：`ConnInner` 增加一个 `relay_hold: AtomicBool`，并入 `read_held()`（与
   `hold`、`ordered_hold`、预算并列）。通过 `ConnInner::hold_reads_for(HoldBy, bool)` 设置，其中
   `HoldBy` 是 `#[non_exhaustive]` 枚举：`User`（就是现在的 `hold_reads`）、`Relay`。只有状态真正变化时
   才唤醒连接，和 `hold_reads` 一样。`hold_reads(bool)` 的语义不变，等同于 `hold_reads_for(HoldBy::User, _)`。

### 第二阶段：转发辅助（akio-core 的 `relay` 模块，由 akio 重新导出）

```rust
pub struct RelayConfig {
    pub high: usize,               // 对端积压超过它就暂停这一侧的读，默认 256 KiB
    pub low: usize,                // 积压降到它就恢复读，默认 high / 2
    pub idle_timeout: Option<Duration>, // 设置后两侧都用它，并且发送也算活跃（set_idle_counts_writes）
}

pub enum End { A, B }

pub struct Relay { /* a、b 两个 Arc<ConnInner>，每个方向一个 Mutex<bool>（是否已暂停）、字节计数 */ }

impl Relay {
    /// 两侧都设置 set_relayed(true)，应用 idle 设置。
    pub fn new(a: &Arc<ConnInner>, b: &Arc<ConnInner>, cfg: RelayConfig) -> Arc<Relay>;
    /// 把 from 一侧读到的数据发到另一侧，必要时暂停 from 的读。在 from 的 on_data 里调用。
    pub fn forward(self: &Arc<Self>, from: End, data: &[u8]);
    /// on_data_owned 的零拷贝版本。
    pub fn forward_owned(self: &Arc<Self>, from: End, data: ChunkMut);
    /// from 一侧关闭了（在它的 on_close 里调用）：另一侧写完已排队的数据后关闭。
    pub fn closed(&self, from: End, err: Option<&Error>);
    /// 每个方向已转发的字节数，供访问日志使用。
    pub fn bytes(&self, from: End) -> u64;
}

/// 对端连接还没建立时使用：暂停 a 的读（HoldBy::Relay），缓存已经读到的数据，最多 high 字节。
pub struct Pending { /* ... */ }
impl Pending {
    pub fn new(a: &Arc<ConnInner>, cfg: RelayConfig) -> Pending;
    pub fn early(&self, data: &[u8]) -> bool;   // 缓存早到的数据，超过 high 返回 false
    pub fn open(self, b: &Arc<ConnInner>) -> Arc<Relay>; // 发出缓存的数据，恢复 a 的读
    pub fn fail(self);                          // a 写完已排队的数据后关闭
}
```

`forward` 的逻辑：

```text
to = 另一侧
if to.send(data) 失败 { from.close(); return }           // 对端已关闭或 Overloaded
if to.queued_bytes() <= high { return }                  // 快路径：不加锁
lock(dir.held)
if held { return }
held = true; from.hold_reads_for(Relay, true)
unlock
// 在暂停生效之后才注册，所以即使立刻回调也能正确恢复
if !to.on_queued_below(low, resume) { resume() }
resume: lock(dir.held); held = false; from.hold_reads_for(Relay, false)
```

- 每个方向一把锁，只在积压越过水位时才用到。锁把"置位并暂停"和"清零并恢复"串行化，所以不会出现
  恢复覆盖了一次新的暂停。这和 akit `Gate` 的做法相同，正确性已经在那里验证过。
- 用的是 `HoldBy::Relay` 而不是 `hold_reads`，所以应用自己的暂停不受影响。用的是 `on_queued_below`
  而不是 `on_drain`，所以应用的 `on_drain` 不受影响，并且在 `low` 时就恢复，没有空档。
- akio 另外提供一个现成的 `Handler`：`akio::relay::Peer`，`on_data` 调用 `forward(End::B, ..)`，
  `on_close` 调用 `closed(End::B, ..)`。还有 `akio::relay::dial(engine, addr, opts, pending, on_error)`：
  拨号上游，连接建立后调用 `pending.open(..)`，失败时调用 `pending.fail()`。这样 SOCKS、L4 这类场景
  只需要在客户端 handler 的 `on_data` 和 `on_close` 里各加一行。
- 内核 splice（`akio::ebpf::Relay`、akio-socks 的 `SpliceCtl`）不在这次范围内。`Relay` 先做用户态转发，
  splice 以后作为 `RelayConfig` 的一个选项接进来。
- WebSocket 发送端（akit 的 `Side` 也为 `WsSender` 实现了）也不在第一版范围内。第一版只做
  `ConnInner` 到 `ConnInner`。如果以后要支持，就把 `Relay` 的两端抽象成一个 trait。

**迁移**：`akio-socks` 的 `forward` 和 `akio-turn` 的 `tcp::forward` 改用 `Relay`，h3 interop 示例
跟着改。akit 的迁移在 akit 仓库里单独进行，不在这次范围内。

### 第三阶段：半关闭（单独验收）

- `Handler` 增加 `fn on_eof(&mut self, c: &Conn<Self>)`，默认实现就是现在的行为
  （`close_after_responses`），所以不覆盖它的 handler 行为不变。EOF 是冷路径，热路径没有额外成本。
- 各个后端在 EOF 处改为调用 `on_eof`，而不是直接关闭：epoll/kqueue 事件循环、工作窃取模式、io_uring。
  DPDK 和 TUN 先保持原样（文档注明）。
- `Relay` 增加 `eof(from: End)`：调用 `to.shutdown_write_after_send()`。两个方向都收到 EOF，并且两侧
  队列都写完之后，两侧都关闭。`Peer` 覆盖 `on_eof` 来调用它，`RelayConfig` 增加 `half_close: bool`
  （默认 `true`）。
- 因为改到了每个后端的 EOF 处理，这一阶段要单独测量、单独验收，和前两阶段分开提交。

## 第一、二阶段的实现（2026-11-29）

实现时相对上面的设计做了这些改动，原因如下：

- **读暂停是一个位集合，而不是再加一个 `AtomicBool`。** `hold` 改成 `AtomicU8`，每个 `HoldBy` 原因
  一位，所以 `read_held()` 对应用和转发的暂停仍然只读一个原子量；`hold_reads_for` 置位或清位
  （`fetch_or` / `fetch_and`），只有"读是否被暂停"真正变化时才唤醒 I/O 线程。
  `ConnInner::reads_held_by(HoldBy)` 查询某一个原因。各后端（epoll 事件循环、工作窃取、io_uring、
  DPDK、TUN）只读 `read_held()`、响应 `wake_conn`，所以都没有改动。
- **阈值检查不需要原子操作。** 等待者及其最大值（最高阈值加一）以 `Option<Box<..>>` 放在 `WriteState`
  里，没有等待者时为 `None`；每次冲刷（`write_locked`、`drain_output`、数据报冲刷）在已经持有的写锁下检查它，
  有等待者时再把排队字节数和最大值比较一次，命中了才走慢路径，把到期的等待者和 drain 等待者放在一起
  （`Drained`，同样装箱），交给 `run_drained` 执行。`ConnInner` 增大 16 字节（496 到 512）。`flush()` 的"仍有排队"分支现在也调用
  `run_drained`。`mark_closed` 会执行所有等待者。
- **对端拒收数据时，`Relay::forward` 用 `close_after_send` 而不是 `close` 关闭 `from`**：`from` 自己
  队列里是对端最后发来的数据，仍然应该写出去（akio-socks 原本就是这样）。
- **`forward_owned` 接收 `Vec<u8>`**（用 `send_owned` 排队，不拷贝），而不是 `ChunkMut`：
  `on_data_owned` 是隐藏的、只用于 UDP 的路径，TCP 转发拿不到 `ChunkMut`。
- **`Pending` 是共享的，所以方法都接收 `&self`。** 客户端 handler 和拨号都持有它（`Arc<Pending>`）。
  `open(&self, b) -> Option<Arc<Relay>>` 在已经结算过（失败过或已打开过）或客户端已经关闭时返回
  `None`，由调用方关闭 `b`。`Pending::forward(data)` 就是客户端 `on_data` 需要的那一行：拨号期间缓存
  （`early`），打开后转发，超过 `high` 时关闭客户端。`Pending::closed()` 是 `on_close` 的那一行。
  `open` 在 `Pending` 的锁内先解除客户端的读暂停、再发出缓存的数据：期间到达的读会等这把锁，排在缓存
  数据之后发出；如果缓存的数据让 `b` 积压、转发因此暂停了读，这个暂停也不会被撤销。
- **带类型的构造函数**：`Relay::of(&Conn<A>, &Conn<B>, cfg)` 和 `Pending::of(&Conn<H>, cfg)`，应用不必用
  隐藏的 `Conn::inner()`。`RelayConfig` 标记为 `#[non_exhaustive]`，提供 `watermark(high)`（low = high / 2）、
  `low(..)`、`idle_timeout(..)`，以后可以加入 splice 和半关闭选项。`Relay::conn(End)`、
  `Relay::holding(End)` 供调用方和测试使用。
- **akio-socks 保留自己的早到数据缓冲和连接期间的暂停。** 隧道在上游的 `on_open` 里打开转发（在填写
  上游槽位之前，所以客户端读到槽位时一定也能拿到转发），之后都经由它转发；等待连接时的暂停仍然是
  `hold_reads`（应用的原因，转发恢复读时不再解除它），因为 SOCKS 和 CONNECT 的回复、splice、看门狗都和
  这个流程绑在一起。HTTP/2、HTTP/3 的流隧道转发到的是流而不是连接，没有改动。
- **akio-turn** 在 ConnectionBind（`tcp::bind`）时打开转发，水位为 `TurnConfig::tcp_relay_buffer`；未绑定时
  对 peer 的暂停仍然是应用的原因。
- **h3 interop 示例没有迁移**：它节流的是一个 HTTP/3 上传流（用 `queued_bytes` 轮询），不是两条连接，
  和上面排除的 WebSocket 发送端同理。
- loom：增加两个模型（阈值等待者与发送竞争时只执行一次；两个线程分别设置两种原因的暂停），
  `budget_epoch` 保持为 `std` 原子量，使 loom 构建重新能编译通过。

## 第三阶段的实现（2026-11-29）

实现时相对上面设计的改动及原因：

- **类型擦除的 handler 也有 `on_eof`。** `DynHandler::on_eof(&mut self, &ConnInner)` 默认调用
  `close_after_responses`，所以没有转发它的类型擦除包装保持原来的行为。akio-core 的 handler 包装和
  监听器钩子会转发它；akio-mux 的协议嗅探和 PROXY 头包装在选定 handler 之后也转发（尚未选定时直接关闭）。
- **后端。** epoll 与 kqueue 事件循环、工作窃取、io_uring（包括暂停期间收到、在暂存输入之后重放的 EOF，
  以及内核 TLS 的 `close_notify`）在 EOF 处先做标记（`ConnInner::note_peer_eof`），再在 `catch_unwind`
  里调用 `on_eof`：其中的 panic 和 `on_data` 里的一样，以错误关闭连接。DPDK 和 TUN 协议栈在 EOF 时仍直接
  关闭；它们的虚拟连接本来也不能只关一个方向。
- **两个方向都结束的连接自动关闭。** 对端的 EOF 已到、本端发送方向已关闭且队列为空时，已经无事可做：
  两者中后发生的那一个把连接标记为"发完即关"；如果最后一次写是其他线程上的 send，就在 `run_drained`
  里唤醒 I/O 线程来关。这样回复后关闭发送方向的 handler 不必自己 close，也不会留下一个被轮询器一直报告
  挂断、却没人关闭的 socket。
- **半开期间的挂断。** 水平触发的 epoll 即使没有注册任何兴趣也会报告 `EPOLLHUP`/`EPOLLERR`，所以对端重置
  的半开连接会让它的事件循环每次等待都被唤醒：事件循环在半开连接收到挂断或错误时关闭它（带上 socket 的
  错误）。工作窃取是边沿触发，它的 `EPOLLRDHUP` 标记一直置位（随后续边沿再次出现），所以只在 `SO_ERROR`
  报告错误时关闭。io_uring 在 EOF 之后不再挂接收，kqueue 在没有待写数据时不启用任何过滤器：在这两处，
  对端重置半开连接要到下次发送时或空闲超时才会发现。
- **对端不能半关闭时 `Relay::eof` 退回原行为。** 只有 `RelayConfig::half_close` 打开、且另一侧
  `can_half_close()`（TCP 或 Unix 流 socket，且发送没有交给内核 TLS：ADR-122 不关闭这类发送）时，才把
  EOF 传给另一侧；否则 `from` 写完欠下的数据后关闭，和以前一样，它的关闭再关闭另一侧。两侧的 EOF 记在
  一个 `AtomicU8` 里，第二个 EOF 让两侧都在发完后关闭。
- **`Pending::eof()`** 是客户端 `on_eof` 里的那一行：转发打开之前先记下，打开时在早到数据之后传过去
  （io_uring 可能在读暂停期间送来 EOF）；拨号失败之后客户端本来就在关闭。
- **在 `shutdown_write_after_send` 之后调用 `close_after_send`**，不再第二次排入传输层的关闭消息（TLS
  `close_notify`）。
- **akio-socks 和 akio-turn 暂未覆盖 `on_eof`**：它们的隧道在 EOF 时照旧关闭。把 EOF 传过去（RFC 9113
  §8.5 的 CONNECT、经 SOCKS 的 `nc -N`）是单独的后续工作。
- 在 macOS 上，对端 FIN 到达后 `shutdown(Both)` 会以 `ENOTCONN` 失败，所以已关闭连接自己的 FIN 要等 socket
  被释放时才发出，保留的 `Conn` 克隆会推迟它（这一阶段之前就是如此）；测试在等这个 FIN 的地方不保留克隆。

## 影响

- 转发场景不再需要手写背压代码，也不会因为漏掉"已暂停"标志而重复注册回调。
- 应用的 `hold_reads` 和 `on_drain` 与转发的节流互不干扰。
- 在 `low = high / 2` 时恢复读，消除了等待队列完全清空造成的空档，高带宽时延积链路上的吞吐应该会改善
  （需要测量确认）。
- 第一、二阶段只增加接口，不改变已有接口的行为。第三阶段改变的只是"覆盖了 `on_eof` 的 handler"的
  EOF 处理。

## 测量与测试

- **测试**：
  - 对端是"先能写才读"的 echo 服务时不会死锁（akio-socks 已有的场景）。
  - 对端完全不读时，发送队列积压的上限是 `high` 加一轮读到的数据（最多 16 次读）。
  - 应用暂停与转发暂停叠加：应用 `hold_reads(true)` 之后，转发恢复读不会解除应用的暂停。
  - `on_queued_below`：已经低于阈值时返回 false；多个等待者都被调用；连接关闭时被调用；不影响 `on_drain`。
  - `Pending`：早到的数据按顺序发出；拨号失败时客户端写完已排队的数据后关闭。
  - 第三阶段：一侧半关闭后，另一侧的回复完整送达，之后两侧都关闭。
- **同轮 A/B**（gpu51，对比 main，交替进行）：SOCKS 隧道的大块传输和 64 B echo，epoll 事件循环、io_uring、
  工作窃取三种模式都测。关注吞吐、每次请求的 CPU、每连接内存。另外测一个慢读客户端的大文件下载，
  分别用 `low = high / 2` 和"完全清空才恢复"，确认阈值通知的收益。

### 第一、二阶段的结果（gpu51，2026-11-29）

测试：`crates/akio/tests/relay.rs` 覆盖了上面除第三阶段以外的各项（对端是"先能写才读"的 echo 上游，每个方向
16 MiB；对端完全不读时，客户端被暂停期间积压不超过 `high` 加 16 次读，之后转发恢复读不会解除应用的暂停；
早到的数据先发且有序；拨号失败时客户端写完回复后关闭；`on_queued_below` 已低于阈值时返回 false、每个等待者
都在自己的阈值处执行、关闭时执行、不影响 `on_drain`；两种原因的暂停叠加），外加两个 loom 模型。它们在 macOS
上通过，在 gpu51 上的工作窃取、事件循环和 io_uring 下与 akio-core、akio、akio-socks、akio-turn、akio-epoll、
akio-uring、akio-http、akio-ws 的测试一起通过。

与 `main`（`006a7945`）同轮 A/B，交替 5 轮取中位数（docs/BENCHMARKS.zh-CN.md"转发节流辅助"）：经 akio-socks
（现在用 `Relay` 转发）的 SOCKS 上传与 64 B echo，在工作窃取、事件循环、io_uring 上为 0.99–1.05 倍，每 GB 与
每次往返的 CPU 在 ±1.2% 以内：没有回退。每条空闲隧道内存 +155 字节（+4%）：转发自己的状态（80 字节加它的
`Arc`，手写的节流不保存这份状态），以及每条连接 16 字节。第一版是 +500 字节（13–16%），在最终轮次之前压缩过
（等待者装箱、转发的两个方向不做缓存行填充、转发放进 akio-socks 的上游槽位）。

经 `akio::relay` 的慢读客户端下载（2 GiB，高水位 256 KiB）在每种调度下，`low = high / 2` 与 `low = 0`
（清空才恢复）速度相同：回环上 socket 的内核缓冲盖住了空档，所以这台主机看不出降到一半就恢复的收益。它应当在
带宽时延积大的链路上显现，这一项还有待测量。

### 第三阶段的结果（gpu51，2026-11-29）

测试：`crates/akio/tests/relay.rs` 新增：客户端发送 1 MiB 请求后半关闭，完整收到 8 MiB 回复（半关闭期间按
64 KiB 水位节流），上游 FIN 之后两侧都关闭；上游先半关闭，客户端继续发送；拨号期间到达的 EOF 在早到数据之后
传过去；`half_close(false)` 时两侧一起关闭。`crates/akio/tests/eof.rs` 在每个后端上覆盖普通 handler 的
`on_eof`：默认实现写完已排队数据后关闭；覆盖的实现只调用一次；半开连接回复、关闭发送方向后自动关闭；从其他
线程发送并关闭发送方向；`on_eof` 里 panic；半开连接被对端重置（Linux epoll 的两种调度）。这些测试在 macOS
（工作窃取、kqueue 事件循环）上通过，在 gpu51 上随整个 workspace 测试在工作窃取、事件循环和 io_uring 下通过。

与 `main`（`1e31d4fa`）的同次 A/B，`quiet.sh` 下 5 轮交替，取中位数（docs/BENCHMARKS.zh-CN.md，"半关闭"）：
SOCKS 大块上传与 64 B echo（`relay-bench`），每个连接都以客户端 EOF 结束的连接周转，以及 64 B echo
（`crates/akio/examples/eof-bench.rs`），在工作窃取、事件循环和 io_uring 下为 −1.4% 到 +0.9%，单位 CPU
在 ±1.6% 以内，每一项都在各轮的波动范围内：没有退化。

## 隧道把半关闭传下去（akit A312，2026-11-29）

第三阶段之后，akio-socks 和 akio-turn 的隧道仍在流结束时关闭。akit 的正向代理请求 akio-socks 支持半关闭（其需求
A312）：客户端在 HTTP/1 `CONNECT` 或 SOCKS 隧道后发送请求并关闭自己的发送方向，之后收不到任何回复。

- **akio-http：`RawHandler::on_eof(&mut self, &RawConn)`**，默认 `close_after_responses`（与之前相同）。连接被
  接管为原始字节流后，服务端会话和客户端的隧道状态把 EOF 交给原始 handler；接管之前，以及 WebSocket、
  HTTP/2 和普通 HTTP/1 都不变。同时新增 `RawConn::shutdown_write_after_send`，供回复后关闭自己发送方向的原始
  handler 使用。
- **akio-socks：HTTP/1 `CONNECT` 隧道（`Tunnel`）、SOCKS 会话和上游覆盖 `on_eof`**，对自己一侧调用
  `Relay::eof`：已中继到另一侧的数据写完后关闭另一侧的发送方向，回复继续送回；两个方向都结束后两侧都关闭（与
  `relay::Peer` 相同）。`ProxyConfig::half_close`（以及 `Socks::half_close`）默认 `true`，决定中继的
  `RelayConfig::half_close`；`false` 时在第一个 EOF 处关闭两侧，与之前相同。RFC 9110 §9.3.6 规定任一侧"关闭了
  连接"时关闭隧道，而代理无法区分 FIN 表示的关闭与半关闭；把 FIN 传下去是 RFC 9113 §8.5 在 HTTP/2 上的做法，
  也是 `nc -N` 和 HTTP/1.0 客户端需要的，所以作为默认。客户端如果是关闭而不是半关闭，会在第一次向它发送数据时
  （收到 RST）被发现；上游什么也不发也不关闭时，由隧道的空闲超时（默认 5 分钟）兜底。
- **不传递的情况**：SOCKS 握手期间、UDP 关联的控制连接、还没有对端的 BIND（都与之前一样关闭），以及拼接
  （splice）的隧道（`ProxyConfig::sockmap`：内核 sockmap 重定向不能单独关闭一个方向；拨号期间到达的 EOF 会让
  隧道留在用户态，与早到数据一样）。HTTP/2 和 HTTP/3 的 `CONNECT` 流原本就把 END_STREAM 作为 FIN 传下去（A134）。
- **早到数据移到隧道的 slot 中。** 上游连上之前客户端在请求后面发送的数据，原来由客户端的 handler 保存，只在
  它下一次读到数据时才发出，所以客户端把请求与 `CONNECT`（或 SOCKS 请求）放在同一次写里发送然后等待（无论是否
  半关闭）时，这些数据永远不会送达。现在由 slot 保存它，以及先于上游到达的 EOF，上游的 `on_open` 在 slot 的锁内
  把两者传下去，早于客户端之后的任何读取。客户端已经离开后才连上的上游会立即关闭。
- **akio-turn 的 TCP 中继（RFC 6062）仍在流结束时关闭。** RFC 6062 第 5.5 节规定一条连接关闭时关闭另一条，而
  客户端或对端的数据连接没有自己的空闲超时（与分配同生命周期），半开的连接可能一直留着。改变的是关闭本身：
  原来立即关闭另一侧（`close`），丢掉为它排队的数据；现在在这些数据写完后关闭（`close_after_send`，与
  `Relay::closed` 相同），所以对端（或客户端）发送后关闭时，数据会完整送达。

测试：`crates/akio-socks/tests/proxy.rs`（HTTP `CONNECT` 和 SOCKS5 各一遍）：客户端发送 1 MiB 后半关闭，完整
收到 4 MiB 回复和 EOF，上游看到代理关闭；请求和 EOF 与 `CONNECT` 在同一次写中、上游连上之前发送；上游先半关闭，
客户端继续发送；`half_close(false)` 时客户端 EOF 关闭隧道且没有回复。`crates/akio-turn/tests/tcp.rs`：对端和客户端
数据连接各自发送 8 MiB 后在另一侧读取之前关闭，另一侧完整收到（之前收到的更少）。中继中隧道的数据路径不变（每次
客户端读取锁一次 slot，与之前相同），所以没有做 A/B（规则 16、20）；slot 增加了早到数据缓冲的互斥锁和一个标志（HTTP 隧道自己的缓冲去掉了）。
