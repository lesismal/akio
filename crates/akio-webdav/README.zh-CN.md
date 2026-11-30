# akio-webdav

[English](README.md)

[`akio`](https://github.com/lesismal/akio) 的 WebDAV 服务端（RFC 4918，第 1 类和第 2 类），基于 akio-http，
存储可自选。

- `WebDav` 是一个 `akio_http::Service`：可以单独服务（`serve(dav)`），也可以配合 `prefix("/dav")` 挂在路由下。
- 方法：
  - `OPTIONS`（`DAV: 1, 2`）；
  - `GET`/`HEAD`（条件请求、单个字节范围）、`PUT`、`DELETE`、`MKCOL`；
  - `COPY`/`MOVE`（`Destination`、`Overwrite`、`Depth`）；
  - `PROPFIND`（深度 0、1 或 infinity；`allprop`、`propname`、`prop`）；
  - `PROPPATCH`（死属性，全有或全无）；
  - `LOCK`/`UNLOCK`（独占和共享写锁、令牌、超时、刷新、`If` 头）。
- 存储：`FileSystem` trait（九个单资源调用）。`LocalFs` 服务一个目录，并拒绝指向目录外的符号链接；`MemFs` 是
  内存中的目录树，可设容量上限。
- 请求路径经过百分号解码和规范化（`DavPath`）；会离开目录树的 `..` 回 403。

`cargo run -p akio-webdav --example webdav-serve -- DIR` 在 8080 端口把一个目录作为 WebDAV 服务。

锁和死属性保存在内存中，生命周期与 `WebDav` 值相同。请求体会被缓冲，所以 `HttpConfig::max_body_bytes` 限制
`PUT` 的大小。不支持：多个范围、ACL、版本控制、配额、`SEARCH`。设计见 ADR-212。
