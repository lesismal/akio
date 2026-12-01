# ADR-220：Linux 上事件循环默认使用 io_uring

[English](220-event-loops-default-to-io-uring.md) | 简体中文

状态：已被 ADR-224 取代（2026-12-02；从未发布）：epoll 是默认后端，只有被选择时才使用 io_uring。原为：已采纳（2026-12-01），取代 ADR-217 的决定（2）。

## 背景

自 ADR-004 起，没有选择后端的 TCP 或 Unix 域 listener 都运行在 epoll 上（macOS 上是 kqueue）。
io_uring 可以通过 `.backend(Backend::IoUring(..))` 或诊断开关 `AKIO_DEFAULT_BACKEND=uring`
（ADR-029）选用。自 ADR-104 起默认调度是 work stealing，它只运行在 epoll 上，所以这里涉及的是
使用事件循环的 listener：调用了 `.scheduling(Scheduling::EventLoops)` 的，或在
`AKIO_DEFAULT_SCHEDULING=event-loops` 下的全部 listener。

gpu51 上两次同次运行的 HttpArena A/B，用同一个事件循环构建比较了两个后端：

- ADR-216 的补充（`main` 加上 io_uring 在批次中途触发定时器），io_uring 对 epoll：`async`
  1.229×（798k 对 649k），`baseline` 1.133×（p99 7.1 → 约 4 ms），`echo-ws` 1.06–1.12×，
  `pipelined` 1.066×，`json-comp` 1.05–1.06×。
- ADR-217（大队列由循环直接写出），io_uring 对 epoll，21 个 profile 与连接数组合：`echo-ws`
  1.06–1.12×（512 连接：1.46M，aegon 1.50M 的 0.97），`echo-ws-pipeline` 1.06–1.12×，`baseline`
  1.13×，`async` 1.35×，`json-comp` 1.04×；在 `static-h2`（0.98–0.99×）、`json-tls` 与
  `static-tls`（0.99×）、`baseline-h2`（0.99×）和 `echo-ws-limited`（0.99–1.00×）上落后约 1%。

这些工作的 profile 中，akio 的 io_uring 循环在 `baseline`（1.26M 对 1.21M）和 `limited-conn`
（870k 对 858k）上也超过了 aegon。ADR-217 当时出于两个原因保留 epoll 为默认：TLS 和 HTTP/2 上
1% 的差距，以及容器会拒绝 io_uring。此后，小消息和普通 HTTP/1.1 profile 上的领先在两次独立运行中
都成立。1% 的落后在轮次间噪声（±1%）的边缘，而领先是 5–35%。拒绝可以靠回退处理，对显式的非
strict 选择，后端本来就会回退。

## 决定

1. **Linux 上，没有选择后端、使用事件循环的 TCP 或 Unix 域 listener 运行在 io_uring 上**
   （`UringConfig::default()`，非 strict）。这包括已接受和继承来的 socket，以及共享组的 listener
   （ADR-130）。以下情况不适用：
   - 调用了 `.backend(..)` 的 listener；
   - work stealing；
   - BPF 引导（`Accel::Ebpf`）；
   - UDP 和数据报 listener；
   - 只用于客户端的线程（`dial`）；
   - macOS。
2. **它自己回退到 epoll。** 后端的探测（Linux 5.19+、允许 `io_uring_setup`、所需 opcode 和
   provided-buffer ring）现在每个进程只运行一次。探测失败时回退：旧内核、seccomp、
   `kernel.io_uring_disabled`。探测通过、但组的环建不起来时也回退：连 27b1ef02 的 256 项环也
   `ENOMEM`，或资源限制。epoll 同样会遇到的错误（地址被占用、不可用、无权限、参数无效）照旧返回。
   因为应用没有要求 io_uring，回退以 info 而不是 warn 级别记录。应用自己选择的 io_uring 保留它的
   警告和 `strict`。
3. **`AKIO_DEFAULT_BACKEND` 仍然优先。** `epoll` 现在就是 epoll：它让使用事件循环的 listener 留在
   epoll 上，而之前它与未设置相同。`uring` 不变。未知的值照旧被忽略，因此适用新的默认。

## 后果

- 使用事件循环的应用不改代码就能得到上面 io_uring 的数字。以 TLS 为主，或因其他原因（工具、
  `strace` 式调试、io_uring 有缺陷的内核）更想用 epoll 的应用，可以对单个 listener 设置
  `.backend(Backend::Epoll)`，或对整个进程设置 `AKIO_DEFAULT_BACKEND=epoll`。
- 随后端不同的行为，现在对事件循环来说默认就不同。两个例子：排队字节何时离开计数（环形发送要等
  它的完成事件被收割后才不再计数：见 `WsSender::queued_bytes` 的说明），以及每线程
  provided-buffer ring 占用的内存。工作区测试自 ADR-029 起就在 io_uring 上运行
  （`AKIO_TEST_BACKEND=uring`），现在也是。
- **可撤回。** 撤回只需删除 `bind_one` 中设置 `by_default` 的那段代码，默认就回到 epoll。
  `AKIO_DEFAULT_BACKEND=epoll` 不用发版就能恢复旧行为。公开 API 没有变化：`UringConfig` 多了一个
  私有字段，而它本就是 `#[non_exhaustive]`。
- 测试：`default_backend` 在有无开关时检查默认值：未设置或为空时，内核支持就是 io_uring；
  `epoll` 是 epoll；未知的值被忽略。gpu51 上整个工作区在三种设置下运行：work stealing、
  `AKIO_DEFAULT_SCHEDULING=event-loops`（现在在 io_uring 上），以及
  `AKIO_DEFAULT_SCHEDULING=event-loops AKIO_DEFAULT_BACKEND=epoll`（旧的事件循环路径，仍被覆盖）。

## 考虑过的方案

- **保留 epoll，在文档中介绍 io_uring**（ADR-217 的决定）。为了避免 TLS profile 上约 1% 的损失，
  所有不读调优章节的人都错过 5–35%。
- **按协议选择**（listener 不服务 TLS 就用 io_uring）。后端在绑定时选定，那时还不知道 acceptor
  的协议。一个 listener 可能两者都服务，而 1% 在噪声以内。
- **work stealing 也用 io_uring。** work stealing 的 worker 按设计轮询 epoll（ADR-104）。io_uring
  版本需要单独设计，不是一个默认值的问题。
- **默认 strict**（io_uring 被拒绝就失败）。容器常常拒绝它，在那里启动失败的默认值比 epoll 更糟。
