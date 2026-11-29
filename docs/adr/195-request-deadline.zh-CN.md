# ADR-195：挂起或分离请求上的超时

[English](195-request-deadline.md) | 简体中文

状态：已采纳（2026-11-29）。akit 的 A296。

## 背景

处理函数在别处（akit 的媒体库，在它的文件线程池上）干活时挂起请求，超过 `timeout` 后必须以 `503` 应答
（fit 的 `vod` 用 `time.AfterFunc`）。akit 请求"处理函数能在其引擎上设置的定时器"，建议
`Suspended::deadline(d, f)` 或 `Context::after(d, f)`，在此之前用自己的线程顶着。

akio 早已有公开的定时器：`akio::timer::after`（ADR-103）在调用它的 I/O 线程自己的时间轮上运行闭包（无锁、
不涉及其他线程）；`akio::timer::after_send`（ADR-154）从任意线程把 `Send` 闭包交给进程级定时器线程，可以
`SendTimer::cancel`。处理函数两者都能用。它们都不提供的，是容易出错的那部分：请求归应答者所有
（`Suspended::resume` 与 `Detached::respond` 都接受 `self`），所以工作与定时器必须竞争它，输的一方要发现
它已不在；应答时不能持锁，定时器也不能比应答活得更久。

## 决定

不新增核心定时器。在 akio-http 中：

- `Suspended::deadline(self, after, on_expiry) -> Deadline<Suspended>` 与
  `Detached::deadline(self, after, on_expiry) -> Deadline<Detached>`：请求移入由返回的 `Deadline` 与一个
  定时器共享的槽。`Deadline::take(self) -> Option<T>` 把请求交给完成工作的代码并取消定时器；`after` 过后
  由定时器取走请求并以它调用 `on_expiry`，此后 `take` 返回 `None`。`Deadline::expired` 说明是哪种情况。
  没有 `take` 就丢弃的 `Deadline` 把请求留给 `on_expiry`。
- 定时器是 akio-http 自己的定时器线程（`crate::timer`，即客户端与服务端超时所用的那个）：设置与取消不取
  任何与其他线程共享的锁（每个线程把消息排进自己的分片），被取消的任务在 10 ms 内而不是到期时释放它持有
  的东西（akit 的 A171）。`on_expiry` 在那个线程上运行，必须很快：恢复请求并应答
  （`s.resume(|ctx| ctx.text(503, ..))`、`d.respond(..)`，把响应交给连接的线程）就足够快。
- 槽是 `Mutex<Option<T>>`，每一方各取一次；持锁期间不调用任何东西。

其他计时需要，`Context::after(d, f)` 就是处理函数所在 I/O 线程上的 `akio::timer::after`，或任意线程上
（可取消）的 `after_send`；本 ADR 与文档指向它们，而不是再加第三个。

## 影响

- akit 的 `vod` 在挂起的请求上设置超时，去掉自己的超时线程。
- 不使用的请求没有任何开销：`Suspended` 与 `Detached` 不变；一个超时花费一个 `Arc<Mutex>`、一个装箱的
  任务和发往定时器线程分片的两条消息。

## 验证

`crates/akio-http/tests/deadline.rs`：在 HTTP/1.1 上，工作永远不结束的挂起请求在至少延迟之后由超时以
`503` 应答，工作一方随后发现它已过期（`take` 为 `None`）；工作先取走的请求以 `200` 应答（三次，30 秒的
定时器都被取消）；设置了超时的分离请求由超时以 `504` 应答。
