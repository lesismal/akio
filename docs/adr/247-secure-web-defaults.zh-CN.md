# ADR-247：默认同源 WebSocket、签名 CSRF 令牌与有界限流器

[English](247-secure-web-defaults.md) | 简体中文

状态：已接受（2026-12-07）。akio-http（`WsOptions::origin_allowed`、
`Context::upgrade_websocket`、`middleware::csrf`、新增的 `middleware::csrf_with_key`、
`middleware::limiter`、新增的 `middleware::LIMITER_MAX_CLIENTS`）。任务 M13-T22。

## 背景

对整个工作区的安全审查（任务 M13-T21 与 M13-T22）发现 akio-http 有三个默认行为，应用若不知道要改，
就会暴露风险：

- **WebSocket 来源。** `WsOptions::origin_allowed` 未设置时，任何 `Origin` 的 WebSocket 握手都会被
  接受。浏览器无论哪个页面发起 WebSocket 握手都会带上该站点的 cookie，因此任何网页都能打开一个带
  用户身份的连接并读取其中的消息（跨站 WebSocket 劫持）。
- **CSRF 令牌。** `middleware::csrf` 是朴素的双提交 cookie：`csrf_token` cookie 里任意 32 位十六
  进制值，只要在 `X-CSRF-Token` 里重复一遍就能通过。能为该站点设置 cookie 的人（兄弟子域名、同一
  主机上的明文 HTTP 页面、HTTP 请求的中间人）可以植入自己选定的令牌，再用它伪造请求。
- **限流器。** `middleware::limiter` 为每个客户端地址保存一个令牌桶，数量没有上限，每个分片每
  1024 个请求才清理一次空闲项；并且每个 IPv6 地址都算一个独立客户端，持有一个 /64 的主机就有
  2^64 个新桶可用，既能绕过限流，又能让表无限增长。

## 决定

1. **默认同源 WebSocket。** `origin_allowed` 未设置时，带 `Origin` 的握手只有在来源与请求自身的
   主机和端口（其 `Host`，HTTP/2 与 HTTP/3 下为 `:authority`）相同（不区分大小写）时才被接受；
   来源的 scheme 只用来给出默认端口（`http`/`ws` 为 80，`https`/`wss` 为 443），本身不比较，因为
   TLS 可能在服务器前面就终止了。不透明来源（`null`）、其他 scheme、带路径的来源一律 403。没有
   `Origin` 的握手（非浏览器客户端）照旧接受。设置了 `origin_allowed` 时由它单独决定，与以前一样。
2. **`__Host-` cookie 中的签名 CSRF 令牌。** 令牌是一个 128 位随机 nonce、一个点，以及该 nonce
   在某个密钥下的 HMAC-SHA256（`nonce.tag`，32 + 1 + 64 个十六进制字符）。`csrf()` 在构建时随机
   生成密钥，令牌在进程存活期间有效；`csrf_with_key(key)` 接受外部密钥，使令牌在重启后、在共享
   该密钥的所有实例上都有效。cookie 为 `__Host-csrf_token=<token>; Path=/; Secure;
   SameSite=Lax`：浏览器只接受带 `Secure`、`Path=/` 且没有 `Domain` 的 `__Host-` cookie，因此
   子域名和明文 HTTP 页面都无法设置它。只有标签校验通过的令牌才会被使用；不安全方法仍需在
   `X-CSRF-Token` 中重复 cookie 的值。
3. **按 /64 计、有上限的限流器。** 一个客户端是一个 IPv4 地址，或一个 IPv6 地址的 /64（IPv4 映射的
   IPv6 地址按其 IPv4 地址计）。最多保存 `LIMITER_MAX_CLIENTS`（65 536）个桶，分布在 16 个分片
   上；新客户端到达已满的分片时，先丢弃空闲到足以回满的客户端，若仍满，再一次性丢弃最久未出现
   的八分之一。

## 影响

- **WebSocket 服务的行为变化**：页面与 WebSocket 端点不同源（不同主机、端口，或前端在自己的域名
  上）的服务，这类握手现在得到 403。这样的服务应把 `origin_allowed` 设为提供页面的那些来源。
- **`csrf()` 的行为变化**：cookie 名和令牌格式改变，且 cookie 带 `Secure`，浏览器只为 HTTPS 来源
  （以及 `localhost`）保存它。在其他地方通过明文 HTTP 提供的页面将拿不到 CSRF cookie，不安全请求
  得到 403，需要改用 HTTPS。旧版本的令牌（`csrf_token` cookie）不再被接受：升级前渲染、升级后提交
  的表单会得到一次 403，下一次安全请求会签发新 cookie。使用 `csrf()` 时，重启或负载均衡后面的另一
  个实例会使不是它签发的令牌失效：多实例部署应使用 `csrf_with_key` 并共享密钥。
- **`limiter` 的行为变化**：同一 IPv6 /64 下的所有主机共享一个桶（与 nginx 和多数 CDN 按前缀限流
  一致），因此同一 /64 后的大量客户端（少见：运营商 NAT 是 IPv4）会被一起限流。最近客户端超过
  65 536 个时，最旧的会被遗忘并以满桶重新开始：面对地址洪泛，限流器保持有界，对被遗忘的客户端
  放行，而不是无限增长。
- 这些是 0.x 中对不安全默认值的修复，按 API 稳定性策略对行为变化的要求记录在此与变更日志中；没有
  签名变化，新增两项（`csrf_with_key`、`LIMITER_MAX_CLIENTS`）。
