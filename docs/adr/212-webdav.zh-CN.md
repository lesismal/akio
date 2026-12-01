# ADR-212：WebDAV 服务端（akio-webdav）

[English](212-webdav.md) | 简体中文

状态：已采纳（2026-12-01）。“影响”中列出的限制已由 ADR-213 解除。

## 背景

WebDAV（RFC 4918）让文件管理器（Finder、Windows 资源管理器、GNOME Files）、同步客户端（rclone、Cyberduck）
和办公套件通过 HTTP 读写远端目录树。它在 HTTP 之上增加了方法（`PROPFIND`、`PROPPATCH`、`MKCOL`、`COPY`、
`MOVE`、`LOCK`、`UNLOCK`）、头部（`Depth`、`Destination`、`Overwrite`、`If`、`Lock-Token`、`Timeout`）和 XML
消息体。akio-http 可以服务任何 `Service`，并把扩展方法保留为 `Method::Other`，但 akio 里还没有组件实现这个协议。

写第一个测试时发现了 akio-http 的一个缺陷：启用 HTTP/2 时（默认如此），服务器会嗅探连接的头几个字节，寻找
HTTP/2 前言。一旦收到 24 个字节，既不是前言，也不是 RFC 9110 九个方法之一的开头，它就回 `GOAWAY` 并关闭连接。
以 `PROPFIND` 或 `MKCOL` 开头的连接因此被拒绝。

## 决定

**akio-http。** 嗅探时，只要请求行以方法 token（RFC 9110 的 `tchar`）开头，并在前 24 个字节内跟着一个空格，
就当作 HTTP/1。不是请求行的字节仍然得到 `GOAWAY`。只服务 HTTP/2 的服务器（`http1: false`）不变。

**akio-webdav**，基于 akio-http 的新 crate：

- `WebDav` 是一个 `Service`。存储是 `FileSystem` trait，包含九个单资源操作：`metadata`、`read_dir`、`read`、
  `write`、`create_dir`、`remove_file`、`remove_dir`、`rename`，以及有默认实现的 `copy_file`。递归操作（集合的
  `DELETE` 和 `COPY`）由服务器用这些操作组合而成，父集合也由服务器自己检查。随附两个实现：`LocalFs`（一个目录）
  和 `MemFs`（内存中的目录树，可设容量上限，便于测试 507）。
- 文件系统会阻塞，所以每个请求都在引擎的逻辑池上运行（`detach_to_pool`）。没有池时（`serve_local` 未给池），
  请求在调用方线程上运行；`WebDav::handle(&Request)` 可以在任何线程上应答。一个请求的检查和修改作为一步执行：
  八个会修改内容的方法独占一把 `RwLock`，其余方法共享它。
- 方法：
  - `OPTIONS`：`DAV: 1, 2`。
  - `GET`/`HEAD`：支持 RFC 9110 的前置条件和单个字节范围。`LocalFs` 直接发送文件本身（`FileBody`）。对集合的
    `GET` 返回 HTML 列表。
  - `PUT`：201 或 204；没有父集合时 409；对集合 405。
  - `DELETE`：只支持深度 infinity；先删成员；失败项列在 207 中。
  - `MKCOL`：带消息体时 415。
  - `COPY` 和 `MOVE`：`Destination` 必须在本服务器且位于前缀之下（否则 502），支持 `Overwrite`（412），
    `COPY` 的 `Depth` 为 0 或 infinity。`MOVE` 使用 `rename`；`rename` 返回 `Unsupported` 或
    `CrossesDevices` 时改为先复制再删除。
  - `PROPFIND`：`Depth` 为 0、1 或 infinity，infinity 可配置为以 403 和 `DAV:propfind-finite-depth` 拒绝；
    支持 `allprop`、`propname` 和 `prop`。
  - `PROPPATCH`：按顺序应用全部指令，要么全部生效，要么都不生效。活属性回 403，请求中其余项回 424。
  - `LOCK`/`UNLOCK`：写锁，独占或共享，深度 0 或 infinity。不带消息体的 `LOCK` 刷新锁。锁定未映射的 URL
    会在那里创建一个空资源（7.3 节）。冲突时回 423 并带 `DAV:no-conflicting-lock`。
- 活属性：`resourcetype`、`creationdate`、`getlastmodified`、`getcontentlength`、`getcontenttype`、`getetag`、
  `supportedlock` 和 `lockdiscovery`。死属性（其他任何名字，包括 `DAV:displayname`）按路径保存在内存中；
  `COPY` 复制它们，`MOVE` 移动它们，`DELETE` 删除它们。
- 锁保存在内存中，令牌为 `urn:uuid:`，取自系统随机数生成器。默认超时一小时，最长授予一天（`Infinite` 得到的
  就是一天）。过期的锁在下次读锁表时丢弃，不运行定时器。修改被锁的资源时，请求必须提交一个覆盖它的锁的令牌
  （同一资源上的共享锁，提交其中一个即可）。深度修改（`DELETE`、`MOVE` 的源、被覆盖的目标）还须为其下每个被锁的
  资源提交令牌。增删成员时，父集合上的锁也要算在内。
- `If` 头：支持带标签和不带标签的列表、`Not`、状态令牌和实体标签。格式错误时回 400；没有任何一个列表成立时回
  412。成立的列表中的令牌即为已提交的令牌。列表可以成立而不提交令牌，比如 `(Not <DAV:no-lock>)`；这时修改回 423。
- 路径：每一段都经过百分号解码，必须是 UTF-8，且不含 `/`、`\` 或 NUL。`.` 和空段被丢弃，会越过根的 `..` 回
  403。`LocalFs` 检查每个路径已存在的部分规范化后仍在根目录内，因此指向外部的符号链接什么也不提供，悬空链接也
  不会被写穿。
- XML：自己实现的小型命名空间感知读写器。它拒绝 DOCTYPE，因此不会展开任何实体；嵌套深度限制为 64 层。死属性以
  元素形式保存，写回时在元素上声明它的命名空间。

## 影响

- akio 支持 WebDAV，除 akio-http 和 akio-crypto（生成随机令牌）外不引入其他依赖。
- 请求体会被缓冲，所以 `HttpConfig::max_body_bytes`（默认 1 MiB）限制 `PUT` 的大小。示例把它调到 256 MiB。
  把大文件上传以流的方式写入文件系统留作后续工作。
- 锁和死属性的生命周期与 `WebDav` 值相同。重启后会丢失，`LocalFs` 也不在旁路文件中保存属性。
- 整棵树上的修改是串行的，简单、正确，但限制了并发写入。
- 不支持：
  - 多个字节范围（返回整个内容）；
  - `PROPFIND` 的 `include`：接受但不起作用，因为 `allprop` 已返回全部活属性；
  - ACL（RFC 3744）、版本控制（RFC 3253）、配额属性（RFC 4331）、`SEARCH`；
  - `LOCK` 的 `Depth: 1`，RFC 4918 没有定义（回 400）。
- 启用 HTTP/2 的 akio-http 服务器现在能应答扩展方法，其他基于扩展方法的协议同样需要这一点。

## 验证

- 单元测试（`cargo test -p akio-webdav`）：
  - XML：命名空间、实体、CDATA、被拒绝的文档、深度限制，以及往返（包括高位 Unicode）；
  - 路径：规范化、目录穿越、前缀，以及能解析回原路径的 href；
  - 两种文件系统跑同一套脚本，以及 `LocalFs` 拒绝指向根目录外的链接；
  - 锁冲突、检查、不依赖定时器的过期、`Timeout`，以及 `If` 解析；
  - 死属性随复制、移动和删除的变化；
  - 日期、范围和实体标签。
- `tests/server.rs` 通过真实的 HTTP/1.1 连接驱动服务器：
  - 每个方法；
  - 状态码 400、403、404、405、409、412、415、416、423、502 和 507；
  - 独占锁、共享锁、深度 0 的锁和集合锁，配合带标签的 `If` 列表；
  - `PROPPATCH` 的全有或全无；
  - 编码和未编码的目录穿越尝试；
  - 挂载前缀；
  - 本地目录，包括从磁盘发送并带范围请求的 200 KB 文件，以及指向根目录外的链接；
  - 进程内的 `handle`。
- akio-http 的 `tests/h2.rs` 检查以 `PROPFIND`、`MKCOL`、`LOCK` 和 `X-CUSTOM_1` 方法开头的连接得到 HTTP/1 应答，
  不是请求行的字节仍然得到 `GOAWAY`。
- 用 curl 对 `examples/webdav-serve.rs` 做了互操作检查（`MKCOL`、`PUT`、`COPY`、`PROPFIND`、`LOCK`，以及被 423
  拒绝的 `MOVE`）。没有运行 litmus：开发机上没有安装它。
- 互操作，2026-12-02，对象是 `examples/webdav-serve.rs`，分别基于 `MemFs` 和带状态文件的 `LocalFs`：
  - litmus 0.18（`basic`、`copymove`、`props`、`locks`、`http`）：两种文件树上 106 项全部通过，无警告；
  - rclone 1.76（`copy`、`check`、`sync`、`moveto`、`copyto`、`mkdir`、`purge`、`delete`、`about`），
    含 50 MB 文件以及带空格、`%` 和中日韩字符的文件名；
  - cadaver 0.28（`mkcol`、`put`、`get`、`lock`、`discover`、`unlock`、`propset`、`propget`、`propnames`、
    `copy`、`move`、`rm`、`rmcol`）；
  - macOS `mount_webdav`（访达使用的客户端）：目录、写入、追加、改名、复制、50 MB 文件、空文件、扩展属性
    （以 `._` 文件保存）。它的 `statfs` 显示 0 字节：该客户端从不请求 RFC 4331 的配额属性。
  - 由此发现并修复一个缺陷：`Content-Length: 0` 的 `PUT`（rclone 或访达上传空文件）得不到应答。没有请求体的
    请求即使 `body_mode` 要求流式，akio-http 也整体分发，于是上传的 sink 永远收不到 `End`；现在只有
    `Context::body_streams` 表明请求体尚未到达时，`PUT` 才走流式（`tests/server.rs` 的 `put_empty`）。
