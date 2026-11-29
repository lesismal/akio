# ADR-194：进程内发起、由 `Service` 应答的请求

[English](194-serve-local.md) | 简体中文

状态：已采纳（2026-11-29）。akit 的 A306。

## 背景

位于 NAT 后的成员主动连接管理端，管理端对成员 Admin API 的调用以消息形式经这条 WebSocket 到达：方法、
路径、头字段和 body（fit 的 I149）。fit 在进程内调用其 Admin API 的 `http.Handler` 应答它们。akit 的
Admin API 是一个 `akio_http::Service`，其处理函数接受只有 akio-http 才能创建的 `Context`（为从连接读到的
请求而建），所以 akit 把每次调用转发到自己在回环地址上的监听器，这迫使 API 必须监听 TCP。

akio-http 本来就通过 crate 之外的传输服务 `Service`（akio-h3 中的 HTTP/3）：`transport::dispatch_conn`
为一个 `Request` 运行服务并通过 `ConnSink` 应答，`start_conn` 用于 body 稍后才到的请求。

## 决定

`akio_http::serve_local(&service, req: Request, reply: impl FnOnce(Response) + Send)` 与
`serve_local_with(.., pool: Option<LocalPool>, ..)`，基于上述传输接口和它们自己的 sink：

- 处理函数在调用线程上运行，如同一次读完的请求：`ctx.body()` 即 `req.body`，`Request::peer`/`local` 是
  调用方所设，`Context::connection` 为 `None`。
- `reply` 恰好被调用一次：带着处理函数立即给出的响应，或稍后在任意线程上经 `Detached`/`Suspended` 给出的
  响应；处理函数既不应答也不分离时为 `500`（与连接上相同），`Detached` 未应答就被丢弃时也是 `500`（sink 的
  最后一个克隆被丢弃时应答仍未发出）。
- 流式响应被收集起来，结束后整体交出，trailer 放在 `Response::trailers`（去掉
  `Content-Length`/`Transfer-Encoding`）；未结束就被丢弃或重置的流以 `500` 应答。文件 body
  （`Response::file`）被读入 `Response::body`。
- 流式接收请求 body 的服务（`BodyMode::Stream`）把 `req.body` 作为一个分块收到，然后是结束。
- `LocalPool`（`Arc<dyn Fn(Job) -> Result<(), Job>>`）是 `detach_to_pool` 与 `Context::executor` 运行
  工作的地方：比如调用方传入其连接的 `ConnInner::execute`。没有它时，`detach_to_pool` 以 `503` 应答，如同
  线程池已满。
- 不施加任何连接限制（body 大小、超时）：调用方自行限制交进来的内容。

`Request` 由调用方构造（`Request::new` 及其公开字段），而不是再定义一个复制这些字段的 `LocalRequest`。

## 影响

- akit 在进程内用 Admin API 应答管理端经链路发来的调用，去掉回环中转（以及 API 必须监听 TCP 的要求）。
- 任何连接的路径都不变：新增一个 sink 类型和两个函数。

## 验证

`crates/akio-http/tests/local.rs`：路由应答带路由参数、查询串、头字段和给定 peer 的请求；body 回显；404；
在另一线程上分离应答；什么都不做的处理函数与被丢弃的 `Detached` 得到 `500`；收集流式响应及其 trailer；
流式服务把 body 作为一个分块收到；没有线程池时 `detach_to_pool` 应答 `503`，给了线程池就在其上运行。每个
测试都检查应答恰好一次。
