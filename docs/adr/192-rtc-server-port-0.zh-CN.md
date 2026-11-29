# ADR-192：监听在端口 0 上的 `RtcServer`

[English](192-rtc-server-port-0.md) | 简体中文

状态：已采纳（2026-11-29）。akit 的 A268。

## 背景

应答中的 host 候选写的是对端到达服务器的地址，所以 `RtcServer::new(addrs)` 在创建服务器时就取走它们，
早于它所服务的监听器被绑定（`Listener::udp(addr).serve(server)`）。监听在端口 0 上的监听器（fit 的测试、
`"listen": "127.0.0.1:0"` 这样的配置）要等引擎绑定时才拿到端口，而那时服务器早已存在。akit 和 akio-media
自己的测试先绑定一个探测 socket 找空闲端口，关掉它再把监听器绑上去；其间别的进程可能抢走这个端口。

## 决定

`RtcServer::set_host_candidates(&self, addrs)` 用 `addrs` 替换服务器 component 1 的 UDP host 候选（即
`new` 取走的那些），对此后创建的 peer 生效。它接受 `&self`，在任何克隆上、监听器绑定之后都能调用：
创建服务器时不给地址（或给端口 0 的地址，`new` 照旧略过），绑定监听器（`EngineBuilder::listen` 或
`Engine::add_listener`），从 `Engine::local_addrs` / `Engine::listeners` 读出端口，再把地址交给它。
未指定地址与端口 0 照 `new` 的规则略过；TCP（ICE-TCP）、RTCP（component 2）、server-reflexive 与
relayed 候选保留。已创建的 peer 保留它们开始时的候选。

未采用：为调用方自己绑定的 socket 提供 `Listener::udp_from_std`（为一个调用方在 akio 里新增一条监听路径）；
以及端口 0 的候选在监听器收到第一个数据报时再解析（写明端口的应答在任何数据报之前就已发出）。

## 影响

- akit 按配置绑定 WebRTC 监听器，不再需要探测 socket。
- 除这次调用外没有任何路径上的开销：候选本来就是创建 peer 时读取的 `Mutex<Vec<_>>`。

## 验证

`crates/akio-webrtc/tests/loopback.rs` 的 `a_server_on_a_listener_bound_to_port_0`：服务器先于监听器
创建，监听器以端口 0 加入；调用前的应答不含 host 候选，调用后恰好一个（调用两次：替换而非追加），端口为
绑定所得，数据通道经它连通并回显。
