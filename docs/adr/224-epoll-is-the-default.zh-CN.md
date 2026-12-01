# ADR-224：epoll 是默认后端；只有被选择时才使用 io_uring

[English](224-epoll-is-the-default.md) | 简体中文

状态：已采纳（2026-12-02）。取代 ADR-220；恢复 ADR-217 的决定（2）。

## 背景

ADR-220（2026-12-01，未发布）让 Linux 上使用事件循环、没有选择后端的 listener 运行在 io_uring 上，
不可用时自己回退到 epoll。维护者否决了这一做法：每个 listener 默认运行在 epoll 上（macOS 上是
kqueue），只有应用或运维人员要求时才使用 io_uring。

## 决定

1. **没有选择后端的 listener 运行在 epoll 上**，无论是 work stealing 还是事件循环，Linux 和 macOS
   （kqueue）都一样。这就是 ADR-220 之前的行为。
2. **只有被选择时才使用 io_uring**：listener 上的 `.backend(Backend::IoUring(..))`，或进程级的
   `AKIO_DEFAULT_BACKEND=uring`（ADR-029 的测试与诊断开关）。显式选择的行为不变：内核不支持
   io_uring 时打印警告并回退到 epoll，设置了 `strict` 时返回 `Unsupported`。
3. `AKIO_DEFAULT_BACKEND=epoll` 仍然接受：它显式地指定默认值（不会因未知取值而警告）。

## 后果

- 删除 ADR-220 为其默认值加入的代码：`bind_one` 中的默认 io_uring、私有字段
  `UringConfig::by_default`，以及默认 ring 建不起来时的静默回退。应用自己选择的 io_uring 在 ring
  建不起来时和以前一样返回错误。保留：io_uring 探测每个进程只做一次。
- 公开 API 不变；ADR-220 从未发布，因此直接删除它的 CHANGELOG 条目，而不是再写一条撤回。
- ADR-220 和 BENCHMARKS（“事件循环默认使用 io_uring”）中的数据，对为事件循环选择 io_uring 的应用
  依然成立：相对 epoll 事件循环，`async` 1.23–1.35×，`baseline` 1.13×，`echo-ws` 1.06–1.12×。
  book 的性能章节指引这类应用使用 `.backend(Backend::IoUring(..))`。
- 测试：`default_backend` 检查未设置、空值、`epoll` 和未知取值都让使用事件循环的 listener 运行在
  epoll 上，`uring` 只作用于没有显式选择后端的 listener。gpu51 在 work stealing、事件循环（epoll）
  和 io_uring（`AKIO_TEST_BACKEND=uring AKIO_DEFAULT_BACKEND=uring`）下运行整个 workspace。

## 考虑过的其他方案

- **保留 ADR-220。** 被维护者否决：默认后端是 epoll。
