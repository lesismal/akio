# ADR-197：akio-media 支撑 akit 的流媒体角色

[English](197-media-streaming-roles.md) | 简体中文

状态：2026-11-29 采纳。akit 的 A263、A264、A265、A266、A267、A295、A297、A298。

## 背景

akit 把 fit 的流媒体网关（fib 的 `media` 包）移植到 akio-media 上。fit 做的八件事在 akio-media
里没有对应物，akit 为每一件都做了临时方案：

- RTMP 服务端的消息上限固定为 16 MiB，拒绝码是它自己的，客户端只需按时完成握手，不必发布或播放（A263）；
- RTSP 服务端没有逐请求的钩子，fit 的认证（自有 nonce 的 Digest、Basic、查询串里的令牌；401、403、503）无处运行（A264）；
- SRT 流 ID 访问控制语法的资源把查询串留在了 hub 路径里（A265）；
- HTTP-FLV 与 HLS 从整个路径取流，一个 `Hls` 只服务一种分片格式（A266）；
- 对没有发布者的流的 WHEP offer 立即 404，发布者离开的观看者立即被关闭（A267）；
- 探测 MP4 文件要读取并解析整个 `moov`，连同索引（A295）；
- RTMP 客户端不能拨 `rtmps://`（A297）；
- RTMP 与 SRT 客户端在会话开始、结束时不告诉其拥有者（A298）。

每项改动都是增量的，不设置就保持原有行为；除非下文某节另有说明（A263 的拒绝码与开始期限）。

## 决定

### 1. RTMP 服务端：消息上限、fit 的拒绝方式、开始期限（A263）

- `RtmpConfig::max_message_bytes`（默认 `DEFAULT_MAX_MESSAGE_BYTES`，16 MiB，即原上限；至少按 1 KiB
  计）限定客户端的消息；分块读取器持有的未完整消息以其两倍为界。声明更大的消息在其头部到齐时即关闭连接。
- hub 钩子的拒绝（`HubError::Denied`）对发布回 `NetStream.Publish.Unauthorized`，对播放回
  `NetStream.Play.Failed`，描述为钩子给出的原因（原来是带 "denied: …" 的 `NetStream.Publish.Denied`
  与 `NetStream.Play.StreamNotFound`）。其他错误的码不变。原因即钩子原文：fit 的"密码仍在校验，请重试"
  由它携带。RTMP 客户端对 `.Unauthorized` 与 `.Denied` 一样不重试。
- 播放的 StreamBegin、`Play.Reset`、`Play.Start` 与 `|RtmpSampleAccess` 在订阅建立后才发出，被拒的播放
  只收到错误（以前先收到 `Play.Start`）。订阅送出的 GOP 可能来自 `subscribe` 本身，也可能紧接着来自发布者的
  线程；前导只发一次，在锁内由会话与出口中先到的一方发出，因此媒体不会排在它之前。
- `RtmpConfig::start_timeout`（默认 30 秒，`Duration::ZERO` 关闭）：从接受连接到第一次被接受的发布或播放
  （等待发布者的播放也算）。只连接而从不发布或播放的客户端，无论还发了什么都会被关闭；以前只有
  `idle_timeout` 约束它，一直说话的客户端永不关闭。媒体期限监视器为此增加了开始期限。

### 2. RTSP 服务端：逐请求钩子（A264）

见[更新 1](#更新-1rtsp-请求钩子a264)。

### 3. SRT：访问控制资源的查询串（A265）

`StreamId::parse` 在 `r=` 值的第一个 `?` 处把它分为 `resource` 与 `query`，与普通流 ID 一样，于是
`#!::r=live/cam?token=T,m=publish` 发布 `live/cam`，钩子在 `PeerInfo::query` 里看到 `token=T`
（fit 的 `parseStreamID`）。`params` 保留 `r=` 原样。只有查询串的 `r=` 没有资源，予以拒绝。

### 4. HTTP-FLV 与 HLS 位于前缀之下，一个 HLS 服务两种格式（A266）

- `HttpFlvConfig::prefix` 与 `HlsConfig::prefix`（默认空）：请求路径中流之前的部分。会被规范化（去掉
  末尾 `/`、补上开头 `/`；`""` 与 `/` 都表示没有）。路径为 `/hls` 或以 `/hls/` 开头才在 `/hls` 之下，其余
  404。多码率播放列表也在前缀下提供。播放列表只含相对 URI，因此不变。
- `HlsConfig::formats`（默认空）：同一个 `Hls` 在 `format` 之外再提供的分片格式。播放列表
  （`index.m3u8`、`iframes.m3u8`、多码率列表）与密钥用 `?format=ts|fmp4` 选格式（不给则为 `format`）；
  分片、part 与 I 帧按扩展名（`.ts`、`.m4s`；`init-<n>.mp4` 为 fMP4）。未提供的格式、未知名称或扩展名为
  404。分片 URI 仍是相对且无查询串的：相对 `index.m3u8?format=fmp4` 解析到同一目录，由扩展名指明格式。
  rendition report 与多码率 URI 携带请求的查询串（与以前相同），所以阻塞式刷新或切换码率时格式不变。
  密钥 URI 是唯一无法靠扩展名区分的名字，当复用器的格式不是默认格式时带上 `?format=<name>`。
- 一个 `Hls`、一张按路径与格式为键的复用器表、一个空闲定时器。流以每种被播放的格式各运行一个复用器，
  与 fib 的 handler 一样，各有自己的分片、密钥与 `max_bytes`：以两种格式播放的流最多占用两倍 `max_bytes`。
  没有采用共享预算，因为一种格式的增长会挤掉另一种格式的分片。只有请求了某格式的播放列表，该格式的复用器
  才启动。`SegmentFormat::name` / `from_name` 给出格式名。

### 5. WHEP 等待发布者（A267）

- `WhipConfig::play_wait`（默认零，即今天的立即 404）与 `max_play_waiters`（默认
  `DEFAULT_MAX_PLAY_WAITERS`，1,024，同 fib；0 表示不让任何 offer 等待）。对没有发布者的流的 offer
  会分离其请求（I/O 线程继续工作），并以 `start_wait = play_wait` 订阅该流。订阅的第一个事件（音视频轨，
  或等待结束）在流的互斥锁内运行，因此它把应答交给媒体定时器线程（`webrtc.rs` 已有的做法）；在那里关闭
  等待订阅、再次检查 `max_sessions`，并请引擎播放。应答：流有了轨道时 201；超时无人发布 404；超过
  `max_play_waiters`、醒来时达到 `max_sessions`、或 hub 已关闭时 503；否则为 hub 自身的拒绝（403、503）。
  事件、客户端离开（释放其名额）与 `close_all`（503）三者中恰有一个作答。等待中的 offer 不计入
  `max_sessions`。被等待的 offer 会两次询问 hub 的 `on_subscribe`（等待订阅一次，观看者订阅一次）。
  `WhipServer::play_waiters` 给出其数量。
- `RtcMediaConfig::republish_wait`（默认零，即今天的立即关闭）：观看者的订阅等待下一个发布者这么久。下一个
  发布者在同一个 peer 上播放，使用应答协商好的编解码器（换了编解码器的轨道不发送；不重新协商）；时间线
  重新开始，时间戳保持递增。akit 设为 fit 的 10 秒。

### 6. MP4：跳过样本表的探测（A295）

- `mp4::Prober` 与 `Locator` 一样是 sans-io 的（`new(file_size, &limits)` 或
  `at(&MoovLocation, &limits)`；`next_read() -> (offset, len)`；`feed(&[u8])`），读取到 `moov` 为止的
  box 头，以及除样本表之外的 `moov`，样本表只读其条目数。它给出 `ProbedMovie`（brand、timescale、时长、
  位置、`ProbedTrack`：handler、语言、名称、编解码 `Track`、编辑表、偏移与 `TableCounts`），而不是没有
  索引的 `Movie`（规划器会把那样的 movie 切错）。要提供文件的调用者整块读取 `location()` 并调用
  `Movie::parse`。
- 读取内容：每个 box 头；`mvhd`、`tkhd`、`mdhd`、`hdlr` 的定长前缀；`elst` 最多 `max_edits` 项；`stsd`
  整个；每个表 8 到 12 字节。读取只向前，字节数不随样本增长：测试素材用 52 到 55 次读取、1.1 到 3.6 KiB。
  没有新限制：`Movie::parse` 接受的，探测也接受（box、轨道、样本与编辑表的限制按同样方式计数）。它检查读取
  能判断的内容（布局、限制、重复、分片文件、轨道所需的表、每个计数是否容得下其 box）；表之间是否一致只有
  条目才能说明，因此探测通过的文件仍可能被 `Movie::parse` 拒绝。
- `SampleIndex::estimate_bytes(&TableCounts)` 与 `ProbedTrack` / `ProbedMovie::index_bytes_estimate()`：
  索引将占用的堆字节数，从不低于实际值；只在计数无法判断之处偏高（`stsz` 的大小按每样本 4 字节计，而索引
  可能只存 1 或 2 字节）。

### 7. 基于 TLS 的 RTMP 客户端（A297）

`RtmpUrl::parse` 接受 `rtmps://`（`RtmpUrl::tls`；未写端口时为 `DEFAULT_TLS_PORT`，443）。`push` 与
`pull` 通过 akio-tls 的客户端 acceptor 包住自己的 acceptor 去拨号，以 URL 的主机名作为校验的服务器名并在
SNI 中发送；重连同样如此。`RtmpClientConfig::tls` 给出 TLS 配置；`None` 时用系统根证书校验，每个进程在
第一个未提供配置的 `rtmps://` 客户端上读取一次（在调用线程上读取，该线程本就要解析主机名）。
`ClientError::Tls` 报告无法读取根证书或主机不是合法服务器名；握手失败与其他情况一样结束连接
（`Disconnected`）。没有新增依赖：akio 重新导出了 akio-tls。

### 8. 告知拥有者的客户端（A298）

- `RtmpClientConfig::on_state(ClientState, Option<&ClientError>)`：依次告知进入的每个状态，
  `Reconnecting` 与 `Closed` 带上结束会话的错误（主动关闭为 `None`）。状态变化在客户端锁内排队，释放锁后
  由一个线程依次告知（钩子里关闭自己的客户端时，`Closed` 在钩子返回后告知）。`RtmpClient::stats` 给出
  所有会话累计的发送、接收字节与建立的连接数。因凭据被拒时，即使设了 `Reconnect` 也结束客户端，告知为
  `Closed`，由拥有者按自己的退避重试，与 fit 相同。
- `srt::push_with(.., SrtPushConfig { on_connect, on_close, source_wait })`（`push` 即取默认值的它）：
  握手完成；会话结束只告知一次，无论是否连上过（握手被拒为 `SrtError::Rejected`，主动关闭为 `None`），
  同样在会话锁外告知；没有钩子的会话每个事件只付一次 `Option` 检查。`SrtSession::stats` 照旧统计字节。
  akio-media 不为 SRT push 做重连：拥有者在 `on_close` 中按自己的节奏重新拨号，这正是 akit 网关的做法。

## 后果

- akit 去掉临时方案：RTMP 监听设置 `max_message_bytes` 与 `start_timeout`；RTSP 在请求钩子中运行 fit 的
  认证；带资源查询串的 SRT 流 ID 被接受；`httpflv` 与 `hls` 不再改写路径，一个 `Hls` 提供两种格式；WHEP
  会等待（`streaming.webrtc.play_wait`，10 秒的重新发布等待）；媒体库每个文件只读几 KB 来探测，并按估算
  决定缓存准入；推流目标接受 `rtmps://`，并从钩子读取状态。
- 不设置也会改变的行为：RTMP 钩子拒绝变为 `Unauthorized` / `Play.Failed` 并给出原因原文；被拒的 RTMP
  播放不再先收到 `Play.Start`；从不发布或播放的 RTMP 客户端 30 秒后被关闭。
- 以两种格式经 HLS 播放的流，每种格式各占一个复用器与最多 `max_bytes`。
- 每个包上，RTMP 出口多检查一个 `Option`（前导），RTMP 客户端多加一次计数；SRT 会话每个事件多一次
  `Option` 检查。DEV-PLAN 第 4 节列出需要测量的内容。

## 更新 1：RTSP 请求钩子（A264）

- `RtspConfig::on_request: Option<RequestHook>`，`RequestHook = Arc<dyn Fn(&RequestInfo<'_>) ->
  Option<Response>>`，在连接的 I/O 线程上、每个请求处理之前调用，所有方法都会经过。`RequestInfo` 带有
  方法、URI、头字段（`header(name)`）、连接有会话期间的会话路径（从 ANNOUNCE 或成功的 SETUP 到
  TEARDOWN）、该会话是否在录制、`credentials` 校验过的用户以及对端；`path_and_query()` 按服务端的方式
  拆分 URI。返回的 `Response` 原样发送（加上 `CSeq`），此外什么也不做：被钩子应答的 PLAY 不会开始播放。
  授权 PLAY 或 RECORD 的钩子应读取会话路径，与 fib 的 `OnRequest` 相同。
- 顺序：先 `credentials`（未通过的请求回 401 并带两种质询，不会到达钩子），再钩子，与 fib 的
  `OnRequest`"认证之后"运行一致。OPTIONS 仍不会被 `credentials` 拒绝；钩子能看到它。
- DESCRIBE 在查找流之前询问 hub 的 `on_subscribe`（协议 `rtsp`、对端、URL 的查询串），被拒的客户端
  无法探知哪些流存在；拒绝按播放的方式应答（`Denied` 为 403）。PLAY 的订阅会再次询问。
- `Content-Base` 保留查询串：不含查询串的 URL，加 `/`，再加 `?query`（`rtsp://h/live/cam/?token=T`），
  这样既适用于直接追加 control 的客户端（`…/cam/?token=T/trackID=0`，ffmpeg），也适用于解析 control
  的客户端（`…/cam/trackID=0?token=T`）。没有查询串时与以前相同（fib 是在整个 URL 后加 `/`）。
- 查询串之后的轨道 control（`?token=T/streamid=0`，ffmpeg 在带查询串的 ANNOUNCE 之后这样写录制的
  SETUP）：`url_path` 把查询串最后形如 `trackID=N`、`streamid=N` 或 `track=N` 的一段移入路径（fib 的
  `rtspPath`），录制的 SETUP 也会在那里找任何已宣告的 control。钩子拿到的查询串不含这一段。
- `RtspConfig::idle_timeout: Option<Duration>`：`None`（默认）全程沿用 `session_timeout`；`Some(d)`
  约束没有会话的连接（从接受起，以及 TEARDOWN 之后），有会话时适用 `session_timeout`；
  `Some(Duration::ZERO)` 关闭它。`Session` 头的 `timeout=` 不变。期限监视器可以在运行时改变空闲期限；
  更短的期限会立即启动新的检查定时器（以 epoch 停掉旧的，25% 的延迟上界仍成立），且在没有任何期限生效
  时检查定时器会停下，而不是每 10 毫秒空转。
- 采用 fit 无状态 nonce 的 Digest、其 realm 与 `auth_methods` 留在 akit 中，基于该钩子实现；内置的
  `credentials` 仍使用每连接的 nonce。
