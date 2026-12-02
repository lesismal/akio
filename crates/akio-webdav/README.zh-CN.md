# akio-webdav

[English](README.md)

[`akio`](https://github.com/lesismal/akio) 的 WebDAV 服务端，基于 akio-http，存储可自选。

- `WebDav` 是一个 `akio_http::Service`：可以单独服务（`serve(dav)`），也可以配合 `prefix("/dav")` 挂在路由下。
- RFC 4918 第 1 类和第 2 类：
  - `OPTIONS`、`GET`/`HEAD`（条件请求；单个和多个字节范围）；
  - `PUT`，流式写入文件系统，结束时整体替换文件；
  - `DELETE`、`MKCOL`、`COPY`/`MOVE`；
  - `PROPFIND` 和 `PROPPATCH`；
  - `LOCK`/`UNLOCK`（独占和共享写锁，以及 `If` 头）。
- RFC 3744 访问控制：
  - `basic_auth` 或 `authenticate` 确定用户；
  - ACL 来自 `ACL` 方法、`set_acl` 和 `default_acl`，沿目录树向下继承；
  - 所有者，以及 ACL 相关属性。
  - 主体资源和组（`directory`），以及 RFC 3744 报告。
- 完整的 RFC 3253（DeltaV）：版本控制及 `PUT` 时自动生成版本、版本历史、工作区、`UPDATE`、`LABEL`、工作资源、
  `MERGE`、基线、活动，以及版本化集合。这些资源位于 `<prefix>/.webdav/` 下。
- 支持 `DAV:basicsearch` 及其查询模式的 RFC 5323 `SEARCH`，以及 RFC 4331 配额属性。
- `persist(dir)` 让锁、死属性、ACL、所有者和版本在重启后保留。
- 存储是 `FileSystem` trait。`LocalFs` 服务一个目录，并拒绝指向目录外的符号链接；`MemFs` 是内存中的目录树，
  可设容量上限。请求路径经过规范化，会离开目录树的 `..` 回 403。
- 涉及目录树中不相关部分的请求可以同时运行（区域锁）。
- 供网关处理器使用（ADR-232）：`pool`（有界线程池，等待超时答 503 并带 `Retry-After`）、`read_only`、
  `hide`、`listing`、`max_xml_bytes`、`max_propfind_responses`、只提供 RFC 4918 的 `extensions(false)`、
  `principal`（锁属于其用户）、`on_put`、自建的 `LockSystem` 或有上限的 `MemLocks`，以及
  `state`/`with_state`，与同一目录树上的另一个服务器共享锁、属性和区域占用。

`cargo run -p akio-webdav --example webdav-serve -- DIR ADDR STATE` 把一个目录作为 WebDAV 服务。

按 RFC 4918 的要求，`LOCK` 的 `Depth: 1` 回 400。不支持：DeltaV 分叉控制、子活动和内容合并。设计见 ADR-212、ADR-213、ADR-214、ADR-232。
