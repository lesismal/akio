# ADR-239：akio-webdav 流式输出大的 PROPFIND multistatus

[English](239-webdav-streamed-multistatus.md) | 简体中文

状态：已采纳（2026-12-04）。akio-webdav；来自 akit 的 WebDAV 基准（akit
`bench/results/webdav-2026-12-03`）。

## 背景

akit 的 `webdav` 处理器与 fit 对比的基准中，akit 的峰值 RSS 为 595 MB，fit 为 269 MB。单独运行 akit、
在每个用例后读取 `VmHWM`，可以看到内存去了哪里：对含 10,000 个文件的集合做 `PROPFIND` `Depth: 1`、
8 个并发，进程从 175 MB 涨到 570 MB，且不再归还。

`Inner::propfind` 把整个 multistatus 构建在一个 `String` 中（allprop 下这 10,000 个文件为 6.9 MB），按倍数
增长，并带长度答复。每个请求都持有它、它的重新分配以及发送时响应的副本；而 glibc 在 mmap 阈值升过这个
大小之后，会从线程的 arena 中分配这种大小的内存，释放后留在构建它的池线程的 arena 里。fit 下的 Go
`x/net/webdav` 则是边生成边把 multistatus 写入响应。

## 决定

经服务器（`Service`）答复的 `PROPFIND` 超过 256 个资源（`STREAM_MIN`）时以流式输出。`Inner::answer`
对它返回 `Answer::List`，带着遍历得到的资源（路径与元数据），而不是 `Response`；遍历之前请求的文件系统
工作不变。分发器开始一个流式响应（`Detached::stream_response`，207，`application/xml; charset=utf-8`；
HTTP/1.1 保持连接时为 chunked，否则写到连接关闭），并在池上以约 64 KiB 一段写出 multistatus：

- 每一段在请求的区域下读取其资源的属性（死属性、锁、ACL），区域只为这一段获取，因此慢客户端永远不会
  挡住写者。
- 为客户端排队超过 256 KiB 时，写者停下并离开池；流的 `on_drain` 在请求的池上恢复它（服务器的 `pool`，
  或引擎的逻辑池，`resume`）。慢客户端既不占用 worker，也不会占用超过约 320 KiB 的答复。
- 客户端在答复中途离开时，下一次写入失败：流被丢弃，请求以 `End::Gone` 结束。
- `max_propfind_responses` 仍然限制遍历；它对请求 URL 的 507 结束这个流。

不超过 256 个资源时，multistatus 照旧整体构建并带长度答复。`WebDav::handle`（进程内、不流式）用同一个
写出函数整体构建每个 multistatus，因此两种方式的字节相同。

## 后果

- 请求为 `PROPFIND` 占用的内存是其资源列表（每个资源约 100 字节）加一段，而不是整个 multistatus；
  multistatus 的分配小到可以来自 mmap 或被重用。
- 大的 multistatus 没有 `Content-Length`。客户端都能读 chunked 正文（litmus、rclone、cadaver、Finder、
  Explorer 都可以）；fit 来自 Go 的答复同样是 chunked。
- 大答复的属性是逐段读取的，而不是在一次持有区域时读取：写出期间到来的 `PROPPATCH` 或 `LOCK` 可能出现在
  后面的段中。资源及其元数据仍然来自同一次遍历。Go 的 `x/net/webdav` 在写出时不持有任何东西。

## 测量

gpu51，akit 的 `webdav` 处理器（akit `c2da38cf`）分别基于 akio `78d9e2fc` 和本改动，epoll，服务器在
CPU 0-7，akit 的 Go 压测客户端在 8-15，allprop `PROPFIND` `Depth: 1`，预热 2 s，测量 8 s，在独占
基准锁下交替跑两轮（两轮每秒请求数相差 1% 以内、内存相差 25 MB 以内；此处为第 1 轮）。同一进程依次跑三个用例，每个用例后读取
`VmHWM` 与 `VmRSS`：

| 用例 | 之前 ops/s | 之后 ops/s | 之前 p99 ms | 之后 p99 ms | 之前峰值 / RSS MB | 之后峰值 / RSS MB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 个文件，16 并发 | 1,547 | 1,491 | 19.3 | 20.1 | 55 / 55 | 29 / 28 |
| 10,000 个文件，8 并发 | 144 | 146 | 70.2 | 81.2 | 313 / 219 | 79 / 74 |
| 10,000 个文件，64 并发 | 151 | 152 | 532 | 512 | 495 / 419 | 116 / 98 |

峰值降到原来的四分之一，之后留下的内存也是四分之一；10,000 个文件时吞吐持平（两者都约 1 GB/s 的
XML），1,000 个文件时低 3.7%，分段让每字节的写入次数更多；10,000 个文件、8 个客户端时 p99 高 11-17 ms
（首字节更早发出，末字节稍晚）。
