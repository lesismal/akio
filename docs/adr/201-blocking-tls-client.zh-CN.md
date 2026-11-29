# ADR-201：基于调用方阻塞传输的 TLS 客户端

[English](201-blocking-tls-client.md) | 简体中文

状态：已接受（2026-11-30）。akit 的 A328。

## 背景

akit 的 Sync 连接器在自己的线程上（从不在 akio 的 I/O 线程上）讲数据库协议，通过阻塞适配器读取 akio
连接。其中几种协议在自身交换之中启动 TLS：PostgreSQL 在 `SSLRequest` 之后，MySQL 在服务端握手包之后，
SQL Server（TDS 7.4）把握手放在 pre-login 包里，握手之后是普通的记录。`Tls::client` 包装 acceptor，在连接
建立时启动 TLS，这些都用不上。akio-tls 已有一个基于任意 `Read + Write` 的阻塞流（`stream::Stream`），隐藏着，
供测试和互通工具使用。

## 决定

公开 `akio_tls::BlockingTls<S: Read + Write>`：`client(&ClientConfig, server_name, transport)`、
`handshake()`、`info() -> TlsInfo`（版本、ALPN、服务端证书链）、`close()`、`get_ref()`、`get_mut()`（用于改变
传输承载字节的方式，例如 TDS 在握手完成后停止分帧）、`Read` 和 `Write`。它包装那个隐藏的流，后者仍然隐藏
（其服务端和内核 TLS 用于测试）；该流新增 `get_mut`。`ClientConfigBuilder` 的 `tls12_only` 和 `alpn` 已能满足
这些协议的要求（pre-login 中的 TDS 7.4 限于 1.2；TDS 8 提供 `tds/8.0`）。

## 影响

- akit 的数据库客户端在自己的线程上、基于 akio 连接运行 TLS，无需自带 TLS 库。
- 没有新的协议代码：握手和记录与 `Tls` 的相同。
