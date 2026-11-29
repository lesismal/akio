# ADR-193：客户端响应的对端证书链，以及客户端拒绝的证书

[English](193-client-peer-certificates.md) | 简体中文

状态：已采纳（2026-11-29）。akit 的 A277。

## 背景

fit 的集群管理端在每次握手时自己检查成员的证书（Go 的 `VerifyConnection`）：对照 pin、成员的 CA 或系统
根证书，并且无论结果如何都保留证书：被拒绝的证书连同指纹展示给人，以便 pin 住它；总览页展示每个成员的
证书。akio 的 HTTP 客户端给出的响应不带连接握手验证过的证书链；akio-tls 的客户端在拒绝证书时让握手失败
并丢弃证书链：请求以 `Io` 或 `Closed` 失败，证书被拒和连接被拒无从区分。akit 的权宜之计是另开一个不做
任何验证的 TLS 连接去读证书链。

## 决定

1. **akio-tls 保留它拒绝的证书链。** 服务器证书验证失败时（没有匹配的 pin、证书链对根证书验证不过、
   stapled OCSP 响应不满足 `ocsp_policy`），客户端把服务器发来的证书链、原因
   （`Refusal::{PinMismatch, Untrusted, Revocation}`）、发出的 alert 和说明保存为 `RefusedCertificate`。
   握手失败后（在 `on_close` 中）`akio_tls::refused_certificate(&ConnInner)` 返回它；服务端、握手尚未
   失败、或因别的原因失败时为 `None`。`RefusedCertificate` 实现了 `Error`，可以作为 `io::Error` 的
   source 传递。证书链是服务器发来的原样：握手到此为止，服务器并未证明它持有私钥。它用于展示和 pin，
   不能据此信任。
2. **akio-http 客户端。** `ClientResponse::peer_certificates` 与 `ResponseHead::peer_certificates`
   （`Option<Arc<[Vec<u8>]>>`，叶证书在前）携带应答所在连接的握手验证过的证书链，每条连接读一次（与
   服务端的 `Request::peer_certificates` 相同，ADR-109），由该连接的响应共享：HTTP/1.1 与 HTTP/2。
   连接握手拒绝了证书的请求以新增的 `ClientError::Tls(Box<RefusedCertificate>)` 失败，而不是
   `Io`/`Closed`；`H2Client::dial`/`connect` 以 source 为 `RefusedCertificate` 的 `io::Error`
   （`InvalidData`）失败。

未采用：`ClientConfigBuilder` 上的回调（配置由所有连接共享，调用方无法知道它对应哪个请求）；以及把证书链
放进现有的 `Io` 错误（调用方按变体匹配）。

## 影响

- akit 的集群传输从每次调用的响应读证书，从错误读被拒的证书，不再需要探测连接。
- 开销：TLS 连接上每个响应一次 `Arc` 克隆（明文连接在第一次之后没有）；`ClientResponse` 与
  `ResponseHead` 各增加 16 字节；拒绝检查只在请求失败且连接没有收到任何数据时执行。TLS 客户端多一个
  `None` 字，直到发生拒绝。服务端不变。

## 验证

`crates/akio-http/tests/peer_certificates.rs` 的
`client_responses_carry_the_servers_chain_and_refused_certificates`：HTTP/1.1 响应携带服务器的叶证书（同一
连接上两次），明文时没有；不受信的证书链和 pin 不符都以 `ClientError::Tls` 失败，带着被拒的叶证书和原因；
连接被拒仍是 `Io`；HTTP/2 响应携带证书链，被拒的 `H2Client` 拨号以 `RefusedCertificate` 作为错误的
source。`crates/akio/tests/tls.rs` 的 `a_pinned_certificate_replaces_roots_and_name` 在普通 TLS 连接的
`on_close` 中读取 `refused_certificate`。
