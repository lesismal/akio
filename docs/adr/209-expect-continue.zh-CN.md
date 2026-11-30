# ADR-209：HTTP/1 客户端的 `Expect: 100-continue`，以及服务端按顺序发送的 `100 Continue`

[English](209-expect-continue.md) | 简体中文

状态：已接受（2026-11-30）。akit 的 A332（I209，Doris 与 StarRocks 的 Stream Load）。

## 背景

Stream Load 请求先发到 frontend，frontend 不读请求体就回复 `307`，给出一个 backend 的地址；客户端随后把请求重新发给 backend。带 `Expect: 100-continue` 时，客户端先只发请求头，收到 `100 Continue` 后才发请求体，这样一次导入（最多为 akit 的 `max_request_bytes`，16 MiB）只在网络上传一次。akio 的 HTTP/1 客户端不管请求头里写了什么，都把请求体和请求头一起发出，并跳过中间响应。因此每次经过 frontend 的导入都把请求体发了两次，frontend 也只好读取或丢弃一个它并不需要的请求体。akit 的临时办法是带上这个字段（frontend 要求有它），但请求体仍然立即发送。fib 的客户端和 Go 一样有 `ExpectContinueTimeout`。

服务端这边，akio-http 对缓冲的请求体会回复 `100 Continue`，除非声明的长度超过 `max_body_bytes`（此时回复 `413`，不发 `100`）。对流式请求体，它在处理函数运行之前就回复 `100`，所以流式处理函数无法只根据请求头作答（重定向、拒绝）而不先招来请求体。两种情况下它都用普通的 `Conn::send` 发送，不经过连接的有序响应位置，所以在流水线请求中，它可能跑到更早请求的响应前面。

## 决定

**客户端**（`akio_http::client`，HTTP/1）：

1. `ClientOptions::expect_continue_timeout: Option<Duration>`（默认 `None`），以及 `ClientRequest::expect_continue_timeout` / `ClientRequest::expect_continue_timeout(d)`，后者按请求覆盖前者，与响应头超时和空闲超时的做法一致。
2. 对请求体整体给出、非空、`Expect` 字段含 `100-continue` 且设置了等待时间的请求：先只发请求头，请求体暂扣。收到 `100 Continue` 立即发送请求体。等待时间过去仍无应答时照样发送请求体（RFC 9110 §10.1.1：服务器可能不认识这个期望；即 Go 的 `ExpectContinueTimeout`）。这个等待是连接截止时间的一个单独阶段（`PHASE_CONTINUE`），与响应头超时和空闲超时用同一个计时器（ADR-108）：它是协议规定的超时，不是重试。响应头超时从请求体发出后开始计算。
3. 若先收到最终响应，请求就以该响应结束：请求体始终不发送，连接在响应之后关闭而不复用，因为服务器可能仍在等待它被告知的请求体。随后的重定向（按客户端的重定向规则，`307` / `308` 保留请求体）把请求体带到目标，请求体只在网络上传一次。
4. 不在范围内：流式请求体（`ClientRequest::streamed`）由生产者自行控制节奏，不会被暂扣；`H2Client` 不等待（HTTP/2 在这里没有值得省下的往返）。不设置等待时间时行为不变，无论请求头字段写了什么。

**服务端**（`akio_http` 的 HTTP/1 会话）：

5. `100 Continue` 占用一个自己的响应位置（`Conn::reserve_response`），因此它排在更早的流水线请求的响应之后、自己请求的响应之前。
6. 对缓冲的请求体，照旧发送（在大小检查之后：超过限制回复 `413`，不发 `100`）。对流式请求体，处理函数先根据请求头运行；只有它仍需要请求体时才发送 `100`：如果它已经发出响应、停止了请求体（`limit_body`）或要关闭连接，就不发送，其响应位置填入空内容。取走响应权以便稍后作答的处理函数（`detach`、`suspend`，如把请求体流式转发给上游的反向代理）仍需要请求体，会收到 `100`。客户端仍然发来的内容会被读取并丢弃，与处理函数提前作答的其他请求体一样。

## 影响

- akit 的 `akit-sync-doris` 设置一秒（fib 的默认值），并去掉临时办法：被 frontend 重定向的导入只把请求体发送一次，发给 backend。
- 带该字段并设置了等待时间的请求，多一次计时器设置，并在发送前保留一份请求体的副本（如今请求体本来就会被复制进请求字节）；其他请求不变。服务端的改动是每个 `Expect: 100-continue` 请求多占一个响应位置。
- 测试（`crates/akio-http/tests/expect_continue.rs`）：请求体等待 `100`；先收到最终状态时不发请求体并关闭连接；请求体之前的重定向使请求体只发给目标一次；无应答时等待结束后发送请求体；不设等待时请求体随请求头发送；流式处理函数根据请求头作答时不发 `100`，连接继续服务下一个请求；读取请求体的处理函数会收到 `100`；流水线中的 `100` 保持其位置；akio 的客户端和服务端一起使用。

## 相关

- [ADR-101](101-streamed-bodies-linked-backpressure.zh-CN.md)：边生产边写入的请求体
- [ADR-108](108-client-timeouts-cancel-client-gone.zh-CN.md)：客户端的响应超时
