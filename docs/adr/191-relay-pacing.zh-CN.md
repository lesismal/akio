# ADR-191：连接之间的转发：通用的节流辅助、读暂停的原因位、发送队列阈值通知与半关闭

[English](191-relay-pacing.md) | 简体中文

状态：第一、二阶段已实现（2026-11-29）；第三阶段仍为提议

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
