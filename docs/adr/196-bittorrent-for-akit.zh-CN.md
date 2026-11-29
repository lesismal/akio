# ADR-196：akit 的 BitTorrent 角色对 akio-bittorrent 的需要

[English](196-bittorrent-for-akit.md) | 简体中文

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

## A287：种子数据的读取器与文件优先级

### 决定

- `Torrent::set_file_priorities(&[FilePriority])`（`Skip`、`Normal`、`High`）和 `file_priorities`。在磁力链接的
  info 字典到达之前设置的，到达后生效。每个分片取其中各文件的最高优先级（与需要的文件共享的分片照样下载）；
  `Skip` 的分片既不向 peer 也不向 web seed 请求，也不使客户端对 peer 感兴趣。`Torrent::is_wanted_complete`
  表示需要的分片都已拥有；这样的种子仍是 `Downloading`（它并不完整）。
- `Torrent::reader(file) -> Reader`，`Reader::read_at(offset, len, done)`：`done` 在磁盘池线程上拿到数据
  （和下载完的分片一样用 `Pool::resume`，已接纳的读不会因队列满被拒绝）；分片已有则立即，否则等它们下载并
  校验之后。等待中的读所需的分片是紧急的（rank 4）；其后直到 `Reader::readahead`（默认 4 MiB，
  `set_readahead`）的分片是该读取器的预读窗口（rank 3）；然后是 `High`（2）、`Normal`（1）。选片时取某 peer
  拥有的最高 rank 的新分片，紧急和窗口分片按顺序取（播放器从那里往后读），其余照旧最稀有优先；读取器的分片
  还没开始时，较低 rank 的未完成分片先等着；web seed 也先取紧急和窗口分片。读有上限（每个种子最多 1,024
  个在等，之后返回 `WouldBlock`）；种子被移除或客户端关闭时，等待中的读以 `Interrupted` 失败。读取器被丢弃
  时它的窗口随之结束。
- 回调从不在种子的锁内运行：`Cx::later` 保存它们直到锁释放。

### 后果

- akit 的 `bt_stream` 用 `read_at` 回答一个范围请求，不在 I/O 线程上等待；临时种子只流式播放一个文件，
  其余文件跳过。
- 测试：`tests/reader.rs`（跳过的文件不下载，之后重新需要；所有文件都跳过时，一次读只拿到它的分片和预读的
  两个分片，没有别的，且在池线程上回调；文件末尾的读；移除种子使等待中的读失败）。

## A286：磁力链接自己的存储目录

### 决定

`AddOptions::dir`（info 字典确定后，在该目录下而不是 `ClientConfig::data_dir` 下创建种子的 `FileStorage`）和
`AddOptions::storage_opener`（`StorageOpener`，即 `Arc<dyn Fn(&Info) -> Arc<dyn Storage>>`，对应 fib 的
`StorageOpener`，用于文件以外的存储）。两者都交给种子的存储工厂，而这个工厂本来就在磁力链接的 info 到达时
运行；`storage` 仍优先于两者，opener 优先于 `dir`。opener 只调用一次，在种子的锁内：不得阻塞，也不得调用该种子。

### 后果

akit 的临时方案（磁力种子拿到 info 后移除，再按分类目录重新添加）可以去掉。测试：`tests/storage_dir.rs`。

## A288：调用方看到的 tracker、peer 来源和 web seed，重新校验，按所选文件构建

### 决定

- `Torrent::trackers() -> Vec<TrackerState>`：每个 tracker（混合种子每个哈希各一个）的上一次 announce（成功或
  失败）、下一次时间、间隔、是否正在进行、成功次数、连续失败次数与最后的错误，以及上一次应答中的 peer、做种者和
  下载者数。`Torrent::reannounce` 立即 announce。
- `PeerInfo::source: PeerSource`（`Tracker`、`Dht`、`Pex`、`Lsd`、`Incoming`、`Manual`）：地址的来源，与地址一起
  记录；对方发起的连接为 `Incoming`。
- `Torrent::web_seeds() -> Vec<WebSeedState>`：正在获取的分片、已提供的字节、连续失败次数、最后的错误，以及退避
  期间距下次尝试的时间。
- `Torrent::recheck()`：就地进行，在磁盘池上。断开 peer（它们被告知过已有哪些分片；之后立即重新拨号它们的地址），
  丢弃正在下载的分片，不管存储声称有什么都逐个读回并做哈希校验（`start_check_with(full)`），之后按原先是否暂停
  继续；等待中的读由校验找到的分片唤醒。info 字典之前或校验进行中返回 `false`。
- 为 akit 的 I156（发布一个目录）：`Builder::build_path_files(root, files)` 用 `root` 下列出的文件构建种子（排序，
  每个都须是安全路径上的普通文件），由调用方去掉它排除的文件；`Builder::stop_flag(Arc<AtomicBool>)` 让构建在下一次
  64 KiB 读取时以 `MetaError::Stopped` 结束。

### 后果

测试：`tests/state.rs`（一个可用和一个不可用的 tracker、双方的 peer 来源、不可用的 web seed 退避、重新校验发现
损坏的分片并重新下载、按文件列表构建与被停止的构建）。

## A285：tracker 存储的 peer 总上限、就地修改设置、列出其种子

### 决定

- `TrackerConfig::max_total_peers`（500,000，即 fib 的 `max_peers`；约 80 MiB）：所有 swarm 的 peer 总数，
  由一个原子计数记录，peer 到来、离开和过期时增减；超过后新 peer 仍能拿到 peer 列表，与超过
  `max_peers_per_swarm` 时一样。akio 的 `max_peers` 已表示一次应答给出的 peer 数（fib 的 `MaxNumWant`），
  所以这个上限换了名字；akit 把它的 `max_peers` 映射到这里。
- 设置放在 `RwLock<Arc<TrackerConfig>>` 后面，每个请求读一次：`TrackerServer::set_config` 替换设置并保留
  swarm（调低上限后，在足够多的 peer 离开前拒绝新来者，不会为此删除已记录的；新的 TTL 在下次过期处理时生效），
  `config()` 读取设置。`peers()` 统计 peer 数；`range(f)` 按分片遍历 swarm，`f` 运行时不持有分片的锁。
- 为了让 akit 直接使用 `http()` 和 `udp()`，应答与 fib 的 tracker 一致：除非 `compact=0` 否则紧凑格式；缺少
  `left` 视为下载者；缺少 `numwant` 或为 -1 时给 `default_num_want`（50）个 peer；HTTP 应答带 `min interval`
  （`TrackerConfig::min_interval`）和 `external ip`；`tracker is full` 和 `unregistered torrent`；错误查询用 fib 的
  原因（`invalid info_hash`、`invalid peer_id`、`invalid port`、`invalid number`、`invalid event`、
  `invalid query string`）；HTTP scrape 以 `max_scrape`（64）为限；UDP 应答不超过 1,400 字节（230 个 IPv4 或
  76 个 IPv6 peer）；连接 ID 不属于该客户端的 UDP 请求被丢弃而不应答（其地址可能是伪造的）。
- 钩子：`TrackerConfig::allow_fn`（与 `allow` 列表同时存在时两者都须允许）和 `authorize`（`TrackerAuth`：远端地址、
  是否 UDP、scrape 还是 announce、哈希、peer ID、URL 及其 passkey，即 `passkey` 参数或倒数第二个路径段），
  其错误即失败原因。进程内调用 `TrackerServer::announce` 检查 allow 钩子但不检查 `authorize`（后者需要请求的
  URL）。这里的 UDP 请求不带 URL（不读取 BEP 41 的 URL 数据）：`authorize` 看到的是空 URL。

### 后果

- 行为变化：连接 ID 过期的 UDP 请求不再得到应答（以前得到错误）；不带 `compact` 的 HTTP announce 现在得到
  紧凑格式的 peer，不带 `left` 的视为下载者（以前视为做种者）。
- `TrackerConfig` 现在含有闭包，不再是 `UnwindSafe`，与已有 `on_event` 的 `ClientConfig` 一样；
  akio-bittorrent 不在 docs/api-stability.md 的任何受保障层级中。
- 测试：tracker 的单元测试（`total_peers_set_config_range`、`http_answers_like_fib`、
  `allow_fn_authorize_and_udp_size`）。

## A283：在调用方的 engine 上运行客户端

### 决定

- `ClientConfig::engine: Option<Arc<Engine>>`，一个已启动的 engine。客户端用 `Engine::add_listener` 添加自己的
  TCP listener（`ClientConfig::threads` 个线程），用 `Engine::bind_udp` 在同一端口号上绑定 UDP socket（端口 0：
  选一个 TCP 和 UDP 都空闲的端口，期间被占则重选）；engine 既没有 `udp_client_threads` 也没有 UDP listener
  时拒绝（`InvalidInput`），并收回已加的 TCP listener。拨号、tracker 客户端和 web seed 的 HTTP 客户端都在该
  engine 上运行。
- `UdpPort::attach_binding`：运行时添加的 listener 不能用于 `dial_udp_from` 发送（engine 的 UDP listener 在构建
  时固定），所以绑定 socket 上的端口向还没有连接的地址发数据报时用 `UdpBinding::send_to`；对方的应答在该绑定上
  打开 peer 的连接，之后 uTP 和 DHT 照旧使用它。
- 在调用方 engine 上，`Client::close` 暂停各种子（关闭其连接），移除自己的 listener（`shutdown_listener`，不排空）
  并关闭 UDP socket，engine 继续运行；之后才连上的拨号立即关闭（`Session::start` 检查关闭标志）。它无法等待
  engine 的线程，所以客户端的 handler 仍可能因连接关闭而被调用，但什么也不做。

### 后果

akit 的客户端角色加入 `Host::engine`，端口与各 listener 同在。测试：`tests/engine.rs`（一个 engine 上的两个及
第三个客户端经 TCP 和 uTP 传输，关闭其中一个而 engine 自己的 listener 和其他客户端照常运行，没有 UDP 线程的
engine 被拒绝）。
