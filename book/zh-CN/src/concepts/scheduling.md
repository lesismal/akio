# 调度模式：与 tokio、Pingora、fib 的比较

akio 的 TCP listener 有两种调度方式：**工作窃取**（`Scheduling::WorkStealing`，epoll/kqueue 上的默认值）
和**事件循环**（`Scheduling::EventLoops`，io_uring、DPDK、BPF 引流和 UDP listener 唯一的方式）。本章把
它们和 tokio 的多线程 runtime（Pingora 用的就是它）、fib（Go）的做法放在一起比较：调度的单位是什么、
怎样用 epoll、阻塞任务放在哪里、背压怎样形成，以及每种选择的代价。设计细节见 ADR-001（事件循环）、
ADR-104（工作窃取）、ADR-191（转发节流）。

## 一览

| | akio 工作窃取 | akio 事件循环 | tokio 多线程（Pingora） | fib（Go） |
|---|---|---|---|---|
| 调度单位 | 连接的一"轮"（刷出、读、`on_data`、写） | 连接固定在一个 I/O 线程上，回调内联执行 | task（`Future`），一个连接通常是一个或几个 task | goroutine 执行一个连接的一轮；poller 本身是专门的 goroutine |
| 谁调用 `epoll_wait` | 空闲 worker 轮流持有 driver（锁保护），忙碌 worker 每 61 轮非阻塞地轮询一次 | 每个 I/O 线程各有自己的 epoll | 空闲 worker 持有 driver（锁保护），每 61 个 task 轮询一次（`event_interval`） | 每个 poller 一个 goroutine；其 epoll fd 嵌套进 Go 的 netpoll |
| epoll 触发方式 | 边沿触发，注册一次，读写都用 `EPOLLET` | 水平触发，用 `epoll_ctl(MOD)` 开关 `EPOLLOUT` 和读暂停 | 边沿触发（mio），注册一次 | 边沿触发 |
| 每次读多少 | 每轮最多 16 次读，没读空就把读事件放回待处理位、排到队尾 | 每个事件最多 16 次读，水平触发会再报告 | 由 task 自己决定；协作预算约 128 次操作后强制让出 | 读到短读或 `EAGAIN` 为止 |
| 同一连接的顺序 | 待处理位 + `scheduled` 标志：同一时刻最多一个 worker 执行它 | 天然串行（只属于一个线程） | task 状态机：同一时刻最多一个 worker poll 它 | 每连接串行 |
| 窃取 | 每个 worker 一个队列，空闲时偷一半，自旋 64 次后 park | 无（ADR-105 只在 accept 时平衡连接数） | 每个 worker 一个本地队列 + 全局队列，偷一半；有 LIFO 槽 | Go runtime 窃取 goroutine |
| 阻塞任务 | 逻辑线程池（`akio-pool`）：最多 核数×8 个线程，队列 65536，空闲 30 s 回收 | 同左 | `spawn_blocking` 线程池：默认最多 512 个线程，空闲 10 s 回收 | 直接阻塞 goroutine，runtime 会补线程 |
| 背压 | 推模型：`send` 不阻塞，靠水位暂停读（高水位、`hold_reads`、`Relay`） | 同左 | 拉模型：不 `read().await` 就不读，天然形成 | 推模型：`HoldReads`、`NotifyOutput`、`Relay` |

## 工作窃取：akio 与 tokio 的相同点

两者的骨架几乎一样，akio 的 ADR-104 有意照搬了 tokio 已经验证过的几条规则：

- **没有专门的 poller 线程。** epoll 实例是一个由锁保护的 driver，没有任务的 worker 拿到它并阻塞在
  `epoll_wait` 里；忙碌时每 61 轮非阻塞地轮询一次。ADR-104 实测过专门 poller 线程的方案：256 个连接时
  p99 4.1 ms，改成 worker 轮询后降到 0.92 ms。
- **每个 worker 有本地队列，空闲时偷别人一半。**
- **唤醒规则：** 一次轮询发现的第一个任务由轮询者自己执行，之后每多一个任务才唤醒一个 park 的 worker；
  有 worker 在自旋时不唤醒。轻负载下一轮请求不需要任何线程唤醒另一个线程。
- **一个连接不会被两个线程同时处理。** 事件先合并进连接的待处理位，只有把 `scheduled` 从 false 置为
  true 的一方才把连接放进队列。所以虽然相邻两轮可能在不同线程上执行，回调永远是串行的，`Handler`
  只需要 `Send`，不需要 `Sync`，状态也不用加锁。tokio 的 task 状态机（IDLE / NOTIFIED / RUNNING）保证
  的是同一件事。

所以 "多个 worker 轮流 `epoll_wait`，同一个 fd 的 I/O、解析和回调分散在多个线程上会不会不一致" 的
答案是：会分散，但不会并发，并且线程切换处有 happens-before（入队与出队的同步），不会读到旧状态。
唯一的限制是 handler 不能跨回调依赖线程局部变量。

## 工作窃取：akio 与 tokio 的不同点

| | akio | tokio | 原因 |
|---|---|---|---|
| 调度对象 | 连接（fd 级的一轮） | 任意 `Future` | akio 是回调模型，一个连接的一轮就是"刷出、读、`on_data`、写"这一段固定流程；tokio 不知道 task 里有没有 fd |
| 读的主动权 | 框架在一轮里替 handler 读 | task 调用 `read().await` 时才读 | 推模型与拉模型的区别，见下文背压 |
| 公平性 | 每轮最多 16 次读、4 遍，超出则把读放回待处理位、排到队尾 | 协作预算（约 128）用完后 I/O 返回 `Pending` | 都是防止一个忙连接独占 worker |
| LIFO 槽 | 没有 | 有：被唤醒的 task 放在 LIFO 槽里优先执行 | tokio 的 LIFO 槽对"一个 task 唤醒另一个 task"的消息传递模式有利；akio 里从 worker 上发起的轮次本来就进入该 worker 自己的队列 |
| accept | 每个 worker 一个 `SO_REUSEPORT` socket，accept 也是一个任务 | 通常一个 accept task 循环 | akio 把 accept 分散到各 worker，accept 和关闭都不经过 driver |
| 写 | 一轮结束时把 cork 住的输出一次写出 | 每次 `write().await` 各写一次（除非用户自己缓冲） | 合并写减少系统调用 |

两者各有一个"等价物"：tokio 的 worker 与 akio 的 worker 是同一类（执行非阻塞工作、互相窃取），tokio
的阻塞线程池与 akio 的逻辑线程池是同一类（可以阻塞、按需扩线程、空闲回收）。区别在默认上限：akio
是核数×8（至少 8），队列满了返回 `Error::Overloaded`，过载时拒绝而不是无限排队；tokio 是 512 个线程，
队列不设上限。

### Pingora

Pingora 每个 service 建一个 tokio runtime。`threads` 的默认值是 1，所以不改配置时一个 service 的
I/O、TLS、HTTP 解析和各阶段回调都在一个线程上，任何阻塞都会拖住所有连接；生产环境应把 `threads` 配成
接近核数。`work_stealing` 默认为 true（多线程 runtime）；设为 false 时改为多个单线程 runtime，每个
连接固定在一个线程上，相当于 akio 的事件循环。

所以 Pingora 的工作窃取模式可以理解为：driver 把每个 fd 的就绪事件记到对应 task 上，task 若不在运行就
放进 worker 队列。这与 akio 工作窃取的形状相同，区别只在上表：akio 调度的是"连接的一轮"，tokio 调度的
是 task。

## epoll 的用法

### 边沿触发下"每轮 16 次读"会不会丢数据

不会。边沿触发的风险在于：没把 socket 读空就停下，而对端不再发数据，就不会有新的边沿，剩下的数据永远
读不到。akio 工作窃取的处理是：

- 读到短读（返回的字节数少于缓冲区）或 `EAGAIN` 才认为读空，清掉 `read_ready`。
- 16 次读用完还没读空时，**把 READ 放回连接的待处理位并重新入队**，不依赖内核再报告一次。下一轮会
  接着读。

tokio 的规则类似：读到 `WouldBlock`（或短读）时清掉这个 fd 的就绪位，否则就绪位一直保留，下次
`poll_read` 直接去读；协作预算用完时 task 让出，但就绪位还在。fib 一次读到短读或 `EAGAIN` 为止，没有
次数上限。

### 为什么事件循环用水平触发、工作窃取用边沿触发

- **工作窃取**：一个连接在不同 worker 之间流转，如果用水平触发，每轮都要 `epoll_ctl` 关掉读兴趣（否则
  别的 worker 会被同一个 fd 反复唤醒），轮末再打开，每轮两次系统调用。边沿触发注册一次就不用再动，
  读空与否由连接自己的 `read_ready` 记录。
- **事件循环**：连接只属于一个线程，水平触发不会造成跨线程的重复唤醒。暂停读和等待可写时用
  `epoll_ctl(MOD)` 改兴趣集，这只在背压和写不完时发生，不在热路径上。水平触发的好处是没读完时内核会
  再报告，16 次的公平上限不需要额外的"放回"逻辑。

把事件循环改成边沿触发能省掉背压时的 `MOD`，但要引入工作窃取那套待处理位和"放回"逻辑，而 `MOD` 本来
就不在热路径上，收益很小，所以没有改。

### fib 为什么不改成工作窃取的 driver

fib 的 poller goroutine 只负责收集事件，处理交给 goroutine，Go runtime 本身就会在 P 之间窃取
goroutine，空闲的 P 也会去轮询 netpoll。也就是说 fib 已经有了工作窃取，只是窃取发生在 runtime 层。
在用户态再实现一套 worker 和队列，等于和 runtime 的调度器重复，而且 goroutine 之间无法像 akio 的
worker 那样直接持有 epoll 锁。

## 背压：推模型与拉模型

tokio 是拉模型：task 不调用 `read().await` 就不读，socket 的接收缓冲满了，TCP 窗口就会通知对端放慢。
一个 `copy_bidirectional` 写不出去时停在 `write().await` 上，自然也就不再读，背压不需要任何额外代码。

akio 和 fib 是推模型：框架读到数据就交给 `on_data`，`send` 永远不阻塞，只是放进队列。好处是一轮里
读、处理、写可以合并，热路径没有 `Future` 状态机，也不需要每个连接一个 task。代价是背压必须显式写：

- 单个连接：排队数据达到 `Config::write_high_watermark`（默认 256 KiB）时框架暂停这条连接的读，降到
  四分之一时恢复；超过 `Config::max_queued_bytes`（默认 64 MiB）时 `send` 返回 `Error::Overloaded`。
- 两条连接之间转发：用 `akio::relay::Relay`（ADR-191）。对端积压超过 `high` 时暂停这一侧的读，降到
  `low`（默认 high/2）时恢复；它用自己的读暂停位（`HoldBy::Relay`），不会解除应用自己的 `hold_reads`，
  也不占用应用的 `on_drain`。fib 对应的是 `fib.Relay`、`HoldReadsFor` 和 `NotifyOutput(limit, fn)`。

推模型能不能做到"像 tokio 一样天然"？不能完全做到，因为数据已经被框架读出来了。但只要转发都走
`Relay`，效果与拉模型相同：积压有上限（`high` 加一轮最多 16 次读），恢复读的时机在积压降到一半时，
没有空档。gpu51 上同轮 A/B 显示，`Relay` 与原来手写的节流相比，吞吐和 CPU 没有可测的差别。

## 优缺点与选择

**akio 工作窃取**（默认）

- 优点：负载按工作量分摊，少数重连接不会跑满一个线程而让别的线程空闲；ADR-104 实测连接少或负载不均时
  吞吐高 15%~100%，尾延迟缩短 2~4 倍。一个慢回调只占一个 worker，排在它后面的连接会被偷走。
- 缺点：每轮有一次交接（入队、可能的唤醒、缓存在核之间迁移）；连接多且均匀、事件循环已经跑满所有 CPU
  时，吞吐低约 6%。不支持 io_uring、UDP、`set_threads`。

**akio 事件循环**

- 优点：没有交接开销，连接多而均匀时最快；handler 可以依赖线程局部状态；io_uring、DPDK、UDP 都只能用它。
- 缺点：连接一旦分配就不能迁移，负载取决于内核哈希；一个慢回调会拖住同线程的所有连接。

**tokio / Pingora**

- 优点：通用：任何 `Future` 都能调度，背压天然形成，生态大。
- 缺点：每个连接至少一个 task，读写各是一次 `await` 和一次系统调用；Pingora 的 `threads` 默认值是 1，
  不调大就是单线程。

**fib**

- 优点：借用 Go runtime 的调度和窃取，写法简单；边沿触发、一次读空。
- 缺点：调度粒度由 runtime 决定，无法像 akio 那样控制 driver 与 worker 的配比；背压同样要显式写。

**合理性**：akio 把工作窃取设为默认，是因为真实服务里连接数和每连接负载往往不均匀（HTTP/2、gRPC、代理
上游），这时工作窃取的收益远大于 6% 的交接成本；保留事件循环，是因为 io_uring 等后端需要它，而且在连接
多而均匀的场景下它更快。选择方式：

- 默认用工作窃取。
- 连接多而均匀、追求极限吞吐，或要用 io_uring、DPDK、UDP 时，选 `Scheduling::EventLoops`。
- 两种模式下，会阻塞的工作都放到逻辑线程池（[阻塞任务](blocking.md)），转发都用 `Relay`
  （[背压](backpressure.md)）。
