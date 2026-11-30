# ADR-213：超越第 2 类的 WebDAV：流式上传、区域锁、持久化状态、ACL、版本控制、SEARCH

[English](213-webdav-beyond-class-2.md) | 简体中文

状态：已采纳（2026-12-01）。解除了 ADR-212 列出的限制；ADR-214 完成了它未做的部分，并把版本移到了独立的 URL。

## 背景

ADR-212 的服务端有这些限制：
- `PUT` 的请求体被缓冲，上传大小受 `HttpConfig::max_body_bytes` 限制。
- 锁和死属性只保存在内存中。
- 整棵树上的修改由一把 `RwLock` 串行化。
- 多个字节范围按整个内容应答。
- 没有配额属性、ACL、版本控制和 `SEARCH`。

## 决定

**流式 `PUT`。** `WebDav::body_mode` 要求以流的方式接收 `PUT` 的请求体。
- `FileSystem::create_writer(path)` 返回一个 `FileWriter`（先 `write`，最后 `commit`）。默认实现返回
  `None`，这时服务器在内存中收集请求体，最后调用 `write`。
  - `LocalFs` 在目标所在目录写临时文件（`.~akio-put-<随机>`，列表中不显示），`commit` 时重命名覆盖目标。
  - `MemFs` 保存这些字节，并在数据到达时检查容量。
- 请求先在逻辑池上检查，此时请求体可能已经开始到达。数据块在 I/O 线程上排队，由池上的作业写出。同一时刻
  只有一个作业在运行，且作业不等待数据：没有作业在运行时到达的数据块会启动一个作业。
  - 排队超过 4 MiB 时暂停连接的读取（`BodyReads::hold`），低于 1 MiB 时恢复。
- 请求体结束后，请求会被再次检查：锁、ACL 和父集合在上传期间可能已经变化。然后提交写入器。文件要么整体替换，
  要么保持不变；失败或被拒绝的上传会丢弃写入器，临时文件随之删除。
- `WebDav::max_put_bytes` 限制请求体大小（413，通过 `Context::limit_body`）。除此之外没有其他限制：
  `HttpConfig::max_body_bytes` 不再作用于 `PUT`。

**区域锁** 取代整棵树的锁。
- 请求一次性获取它要读和改的区域：一个路径本身，或该路径及其下所有内容，共享或独占。例如 `PUT` 独占其文件、
  共享其父集合，`DELETE` 和 `MOVE` 独占子树，带深度的 `PROPFIND` 共享其子树。
- 两个区域重叠且至少一个是独占时才冲突。请求在条件变量上等待（区域释放时被唤醒），直到它的区域都不冲突。
  由于所有区域一次性获取，两个请求不可能各自持有对方等待的区域。
- 流式 `PUT` 只在检查和提交时持有区域，请求体到达期间不持有。

**持久化状态。** `WebDav::persist(dir)` 把死属性、锁（连同按挂钟时间的过期时刻）、ACL、所有者和版本历史保存在
`dir/state` 中，这是一个按行组织、字段经过百分号编码的文本文件。
- 每个改变状态的请求之后，整个文件先写到临时名字再重命名，整体重写。
- 启动时读取该文件。已不存在的资源的条目会被丢弃，过期的锁也是。
- 版本内容放在 `dir/versions/<历史>/<n>` 下。

**范围。** 多个字节范围会先排序，重叠或相邻的范围合并。
- 合并后只剩一个范围时，按单个范围应答。
- 多个范围时应答 `multipart/byteranges`，按各自偏移从文件读取。
- 超过 16 个范围或总计超过 64 MiB 时，应答整个内容。

**配额（RFC 4331）。** `FileSystem::quota(path)` 返回一个 `Quota`（`used`、`available`），默认为 `None`。
- `LocalFs` 报告其文件系统的空间（`akio_sys::fs::space`）。
- `MemFs` 报告其容量。
- `DAV:quota-used-bytes` 和 `DAV:quota-available-bytes` 只在按名字请求时返回。

**访问控制（RFC 3744）。**
- `WebDav::authenticate(f)` 确定请求的用户：`Ok(None)` 为匿名，`Ok(Some)` 为某个用户，`Err` 表示凭据错误
  （401）。`basic_auth(realm, check)` 构造一个 HTTP Basic 认证器，用 akio-crypto 的 base64 解码。
- `Ace { principal, grant, privileges, protected }`：
  - 主体：`All`、`Authenticated`、`Unauthenticated`、`User(name)`（`DAV:href` 为 `<principals>/<name>`，默认
    `/principals/`），以及 `Owner`（创建该资源的用户）。
  - 权限：RFC 3744 的 11 个，以及它们的聚合关系（`all`、`write`、`read-acl`）。
- 作用于一个资源的 ACE 依次是它自己的，然后是各祖先的（由近到远），根没有 ACL 时再加上 `default_acl`。第一个
  匹配用户且覆盖该权限的 ACE 决定结果；没有任何 ACE 匹配时拒绝。默认 ACL 把所有权限授予所有人，并且在没有设置
  任何 ACL 时跳过检查。
- 所需权限：
  - `read`：GET、HEAD、PROPFIND、SEARCH、REPORT，以及 COPY 的源；
  - `write-content`：对已有文件的 PUT、LOCK，以及版本控制；
  - 父集合上的 `bind`：创建；
  - 父集合上的 `unbind`：DELETE，以及 MOVE 的源；
  - `write-properties`：PROPPATCH；
  - `unlock`：UNLOCK；
  - `write-acl`：ACL。
- 拒绝时，若用户为匿名且配置了认证器，回 401 并带质询；否则回 403 并带 `DAV:need-privileges`。PROPFIND 中用户
  无权读取的成员得到一个 403 的 response。
- `ACL` 方法设置资源的 ACE。它拒绝：`invert`（`DAV:no-invert`）、继承来的 ACE、未知权限
  （`DAV:not-supported-privilege`）、未知主体（`DAV:recognized-principal`），以及修改受保护的 ACE
  （`DAV:no-protected-ace-conflict`）。`WebDav::set_acl` 在代码中做同样的事。
- 属性（按名字请求时返回）：`owner`、`acl`（需要 `read-acl`）、`current-user-privilege-set`（需要
  `read-current-user-privilege-set`）、`supported-privilege-set`、`acl-restrictions`、`inherited-acl-set`、
  `principal-collection-set`，以及 `current-user-principal`（RFC 5397）。

**版本控制（RFC 3253 核心）。**
- `VERSION-CONTROL` 为文件开始一段线性历史，版本 1 保存其当前内容。集合回 403。
- `CHECKOUT` 和 `CHECKIN` 按 RFC 工作。`CHECKIN` 创建新版本，回 201 并带新版本的 `Location`，同时带走文件上的
  死属性 `DAV:comment`。
- `UNCHECKOUT` 把检出时的版本写回文件。
- 版本是只读资源，地址为 `<url>?version=N`：支持 GET、HEAD 和 PROPFIND，其他方法回 405 并带
  `DAV:cannot-modify-version`。
- 对已检入文件的 `PUT` 会产生新版本（自动版本化）。`WebDav::auto_version(false)` 改为拒绝，回 409 并带
  `DAV:cannot-modify-version-controlled-content`。
- `REPORT DAV:version-tree` 列出各版本，包括 `version-name`、`creator-displayname`、`comment`、
  `predecessor-set`、`successor-set` 和 `checkout-set`。
- `MOVE` 带走历史，`DELETE` 删除历史。
- 属性：`checked-in`、`checked-out`、`auto-version` 和 `supported-report-set`。

**SEARCH（RFC 5323），`DAV:basicsearch`。**
- `select` 支持 `prop` 或 `allprop`。`from` 支持一个或多个范围（相对或绝对路径），可指定深度。
- `where` 支持 `and`、`or`、`not`、`eq`/`lt`/`gt`/`lte`/`gte`（两边都是数字时按数值比较，日期属性按日期比较，
  其他按文本比较，可用 `caseless`）、`like`（`%`、`_`、`\`）、`is-collection`、`is-defined`，以及 `contains`。
  `contains` 对不超过 16 MiB 的文件按内容匹配，不区分大小写。`language-*` 永不成立。
- `orderby` 支持多个排序键，每个可升序或降序。`limit` 支持 `nresults`。
- 用户无权读取的结果被排除。不存在的范围得到一个 404 的 response。
- 不是 basicsearch 的查询回 422（`DAV:search-grammar-supported`），格式错误的 XML 回 400。
- `OPTIONS` 声明 `DASL: <DAV:basicsearch>`，集合带 `DAV:supported-query-grammar-set` 属性。

`OPTIONS` 声明 `DAV: 1, 2, access-control, version-control`。

## 影响

- 任意大小的上传直接写入磁盘。慢速上传在请求体到达之前只占用它自己的连接。
- 每次修改都重写状态文件，耗时与状态大小成正比；适合数千条目，不适合数百万条目。不调用 `persist` 时不写任何东西。
- `SEARCH` 运行期间共享整棵树，修改需要等待它完成。
- 未实现：
  - 主体资源：主体 URL 在 ACL 中标识用户，但服务器不提供这些资源；
  - RFC 3744 的 `principal-match` 和 `acl-principal-prop-set` 报告；
  - RFC 3253 核心之外的部分：工作区、基线、标签、合并，以及版本化的集合；
  - `SEARCH` 的查询模式发现；
  - `LOCK` 的 `Depth: 1`，RFC 4918 没有定义（回 400）。

## 验证

- 单元测试（`cargo test -p akio-webdav`，40 个）：
  - 区域冲突，以及释放时等待者被唤醒；
  - ACL 求值、继承、聚合权限和主体解析；
  - SEARCH 解析、`like`、比较和日期；
  - 内存和磁盘上的版本存储；
  - 状态文件往返，过期条目被丢弃，损坏的文件被拒绝；
  - 多个范围的合并。
- `tests/features.rs`（12 个）通过真实的 HTTP/1.1 连接运行：
  - 24 MiB 的 `PUT` 和分块编码的 `PUT` 写入磁盘，不残留临时文件；
  - `max_put_bytes`（413）和写满的 `MemFs`（507）保留原有内容；
  - 慢速上传期间 GET、PUT、深度 infinity 的 PROPFIND 和同级 PUT 都能完成，文件在请求体完整前不存在；
  - 上传途中加锁会使提交被拒绝（423）；
  - 内存和磁盘上的多段范围；
  - 配额属性；
  - Basic 认证（401 及质询）、ACL 方法、带 `need-privileges` 的 403、PROPFIND 列表中的 403、ACL 属性、所有者
    权限，以及错误的 ACL 请求；
  - 带排序、`like`、`contains` 和数量限制的 SEARCH；
  - 端到端的版本控制，开启和关闭自动版本化两种情况；
  - 重启后仍在的状态：属性、仍然生效的锁、仍然拒绝的 ACL、所有者，以及各版本。
- ADR-212 的 17 个集成测试仍然通过。
- 用 curl 对 `examples/webdav-serve.rs` 验证：带 `Expect: 100-continue` 的 50 MB 上传逐字节一致，两个范围应答
  `multipart/byteranges`，`SEARCH` 返回该文件。
