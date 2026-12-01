# ADR-219：接受的连接从监听套接字继承 `TCP_NODELAY`，并由 `accept4` 直接设为非阻塞

[English](219-accept-path.md) | 简体中文

状态：已采纳（2026-12-01）。2026-12-01 HttpArena 报告的 EventLoops 后续第 2 项（HTTP/1.1 小请求路径），
在 ADR-215 的基础上进行。

## 背景

ADR-215 已经减少了每个 HTTP/1.1 请求在用户态的工作。在 gpu51 上对剩下的部分做了剖析（HttpArena 的
`baseline` 和 `limited-conn`，4,096 连接，负载下 `perf`）：

- **每个请求**已没有可省的东西。epoll 下一个请求是一次 `recvfrom` 加一次 `sendto`，这是就绪式 I/O 的最低限度。
  io_uring 下 akio 在两项上都已超过 aegon（`baseline` 1.26M 对 1.21M req/s，`limited-conn` 870k 对 858k）；
  akio 的用户态代码约占采样的 15%，aegon 是 10.5%，其余都在内核。
- **每个连接**还有一些。`limited-conn` 每个连接跑 10 个请求就关闭，建连在它的开销里占了实在的一块。epoll 下每个
  接受的连接要调用 `accept4`、`ioctl(FIONBIO)`（`set_nonblocking`）、`setsockopt(TCP_NODELAY)`、两次 `epoll_ctl`，
  结束时再 `shutdown` 和 `close`。`EPOLL_CTL_DEL` 和 `shutdown` 必须保留：应用仍持有的 `Conn` 会让描述符保持打开，
  只 `close` 既不会把它从 epoll 移除，也不会结束连接。
- **epoll 循环一开始就分配读缓冲区**，即使这个循环从不读（只做客户端的组里的备用循环、没分到连接的循环）。
  ADR-210 已经让工作窃取的 worker 在第一次读时才分配。

## 决定

1. **监听的 TCP 套接字设置 `TCP_NODELAY`**（`akio_sys::set_listener_nodelay`）。Linux 上接受的连接会从监听套接字
   继承这个选项，不需要再单独 `setsockopt`。I/O 组扩容时新建的套接字（`SO_REUSEPORT`）和工作窃取的监听套接字
   也一样。监听套接字不接受这个选项时，它的连接仍像以前一样自己设置。
2. **连接以非阻塞、close-on-exec 的方式接受**：epoll 下（事件循环和工作窃取）通过 `akio_sys::accept_tcp` 调用
   `accept4(SOCK_NONBLOCK | SOCK_CLOEXEC)`，io_uring 下在 multishot accept 的 SQE 里带上同样的标志。之后不再
   `ioctl(FIONBIO)`。
3. **只有来自这类监听套接字的连接（`ready`）才省掉这两次调用。** 主动拨出的连接、Unix 域套接字，以及从没有该选项的
   监听套接字转交到别的循环的连接，仍按原来的做法。
4. **epoll 事件循环在第一次读时才分配读缓冲区**，和工作窃取的 worker（ADR-210）一样。运行中修改 `read_buffer`
   仍在两批事件之间生效。

每个接受的 TCP 连接少两次系统调用，所有后端和调度方式都是如此。请求处理没有任何变化。新测试
`accepted_connections_inherit_nodelay`（IPv4 和 IPv6）检查本改动依赖的 Linux 行为：接受的套接字带有 `TCP_NODELAY`
且是非阻塞的，客户端一侧则不会继承。

## 结果

gpu51 上的 HttpArena 同次运行 A/B：`main`（`2d769862`）对本改动，分别在 epoll 事件循环、io_uring 事件循环和
工作窃取下运行；每项取 3 次中最好的一次，3 轮，顺序轮转，同一个 `quiet.sh` 窗口。比值取各轮比值的中位数。
完整数字见 BENCHMARKS 的“accept 路径”。

- `limited-conn`：工作窃取 **1.012 倍**（各轮 1.009–1.014），epoll 事件循环 1.002 倍（1.000–1.004），
  io_uring 事件循环 1.003 倍（0.999–1.009）。
- `baseline`：三种模式都在 0.997–1.001 倍。它的连接只接受一次。
- `pipelined`：epoll 事件循环 1.014 倍，io_uring 0.995 倍，工作窃取 1.002 倍。这些连接同样只接受一次，所以这是
  两次构建之间的波动，不是本改动带来的。
- 负载下容器内存没有变化（各模式都在 2 MiB 以内）。延迟分配读缓冲区省下的是每个空闲循环的一块缓冲区，这几项里每个
  循环都在读，看不出来。

收益很小，和剖析的预期一致：每个连接服务 10 个请求，epoll 上 10 个请求的系统调用从 27 次减到 25 次。保留它，是因为它在任何路径上都没有
代价，而且是去掉工作，不是把工作挪到别处。

## 第 2 项还剩什么

没有便宜可做的了。事件循环下每个请求的开销现在取决于后端（epoll 上每请求一读一写，io_uring 上成批提交）。
事件循环跑在 io_uring 上时，akio 在两项小请求测试上都领先 aegon。事件循环是否默认使用 io_uring 是另一个决定
（由 ADR-217 之后的后续工作负责），这里不做。

## 其他方案

- **在 `close` 之前去掉 `EPOLL_CTL_DEL` 和 `shutdown`**：不安全。应用持有的 `Conn` 会让描述符保持打开，内核会
  继续投递它的事件，连接也不会结束。
- **对每个接受的套接字用一次批量调用设置选项**：Linux 没有这样的调用；从监听套接字继承就是批量。
