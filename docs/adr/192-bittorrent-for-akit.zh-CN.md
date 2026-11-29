# ADR-192：akit 的 BitTorrent 角色对 akio-bittorrent 的需要

[English](192-bittorrent-for-akit.md) | 简体中文

状态：已接受（2026-11-29；akit A283–A288）

## 背景

akit 有几个 BitTorrent 角色（客户端、tracker、种子文件的流式播放、管理 API 和页面），fit 用 fib
的客户端和 tracker 实现它们。akit 的请求 A283–A288 列出了 akio-bittorrent 为此缺少的东西：在调用方的
engine 上运行客户端、按地址拒绝 peer 并限制连接数、运行时修改限额、tracker 存储的上限、磁力链接自己的
目录、种子数据的读取器、文件优先级、tracker 与 web seed 的状态以及重新校验。下面每一节对应一个请求，
各自单独提交。

## A284：peer 过滤、连接与拨号上限、就地修改限额

### 决定

- `ClientConfig::filter: Option<PeerFilter>`（`Arc<dyn Fn(&SocketAddr) -> bool>`，`true` 为允许），
  可用 `Client::set_filter` 替换，用 `Client::refilter` 重新询问。被拒绝的 peer：TCP 连接一打开（握手前）
  就关闭；入站 uTP 连接被忽略（`on_accept` 返回 `None`，不发任何应答）；永不拨号，也不从 tracker、PEX、
  LSD 或 DHT 记下它；它的 DHT 查询得不到应答。`refilter` 关闭过滤器现在拒绝的已连接 peer，并忘掉被拒绝的
  地址。过滤器收到的是规范地址（IPv4 映射地址按 IPv4 给出）；过滤器 panic 视为拒绝。
- `ClientConfig::max_conns`（200）、`max_half_open`（32）、`disk_queue_bytes`（64 MiB），取 fib 的默认值。
  一个共享的 `Gate` 持有这些上限（原子变量）和三个计数，每个计数由一个守卫对象维持，`Drop` 时归还名额，
  任何路径都不会漏计：
  - 握手完成的 peer 持有 `ConnSlot`（在 `Peer` 中），种子丢弃它时归还；
  - 一次拨号从 `connect_more` 起持有 `DialSlot`（用比较交换在 `max_half_open` 和 `max_conns - conns`
    两个上限之内预留），直到握手结束或失败（由 TCP 拨号的 acceptor 或会话持有）；
  - 下载完的分片从 `verify_and_write` 起持有 `DiskBytes`，直到它的任务运行完。
  超过 `max_conns` 的入站连接一打开就关闭；`add_peer` 也拒绝超出的连接。
- `disk_queue_bytes`：超过后不再向 peer 和 web seed 请求块（`fill_requests` 和 `web_seed_work` 直接返回），
  种子在自己的分片写完时重新请求（其他种子在下一个 tick）。fib 的做法是暂停读 peer；akio 的 peer 是 TCP
  连接和 uTP 流，uTP 没有暂停读，而不再请求同样能限住字节数：最多是上限加上已请求的块（每个 peer 一条
  64 块的流水线）。
- `Limits`（`max_conns`、`max_half_open`、`max_peers_per_torrent`、`upload_slots`、`disk_queue_bytes`、
  `rate_limits`），配 `Client::limits`/`set_limits`；`TorrentLimits`（`max_peers`、`upload_slots`：`None`
  跟随客户端；`rate_limits`），配 `Torrent::limits`/`set_limits`。修改时保留 peer：调低上限后，传输字节最少的
  peer 被断开（先按每个种子自己的上限，再按整个客户端的 `max_conns`），上传名额立即重新选择，调高上限后
  开始新的拨号。
- `Client::connections`、`half_open`、`disk_queued` 报告这些计数。

### 后果

- 连接总数超过 200 的客户端（四个种子各 50）现在停在 200，除非调高 `max_conns`：这是 fib 的默认值，
  也是 akit 要求的。
- 测试：`tests/limits.rs`（放行之前从不拨号、入站被拒 peer 被关闭、`refilter`、就地调高调低上限、
  在暂停写入的存储后面磁盘队列有界）。
