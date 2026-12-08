# 外部安全审查：审查材料

[English](README.md) | 简体中文

这里是 akio 的外部审查方开始工作所需的一切：审查什么、威胁模型、入口点与信任边界、`unsafe` 代码、已做过的测试、已知限制、如何构建和运行测试，以及 akio 自己的审查发现了什么。可能的审查方、要问他们的问题以及合作的进展见 [engagement.zh-CN.md](engagement.zh-CN.md)。

任务 M14-T01。由 akit 以 [A225](https://github.com/lesismal/akit/blob/main/docs/akio-api-requests.zh-CN.md) 提出，对应其威胁模型的限制 L15：akit 服务的每个连接都经过 akio 自己的 TLS、X.509、密码学和 HTTP 解析器，它们都不是广泛审查过的库，迄今只经过 akio 的内部审查。

## 审查对象

| | |
|---|---|
| 仓库 | <https://github.com/lesismal/akio> |
| 版本 | `1.0.0-rc.1`（`Cargo.toml` 中的工作区版本） |
| 提交 | 材料基于 `d1565ea0` 准备；受审提交在合作开始时确定，并写入 [engagement.zh-CN.md](engagement.zh-CN.md#状态) |
| 语言 | Rust，edition 2024，MSRV 1.86（开发使用 1.95.0：`RUSTUP_TOOLCHAIN=1.95.0`） |
| 平台 | Linux（epoll、io_uring）和 macOS（kqueue）；x86_64 和 aarch64 |
| 依赖 | 范围内的 crate 没有工作区之外的依赖（只用 `std`）；仅测试用的 crate（rustls、ring、RustCrypto、rcgen、rustls-webpki、ml-kem）是 dev-dependency，作为对照参考 |
| 安全策略 | [SECURITY.zh-CN.md](../../SECURITY.zh-CN.md) |

## 范围

按 akit 建议的顺序（A225）；每一部分都可以是同一次合作中的一个独立阶段。

### 阶段 1：密码学、TLS 与 X.509

| Crate | 规模（src 行数） | 内容 |
|---|---:|---|
| `akio-crypto` | 35,500 | 各协议用到的全部原语，只基于 `std` 用 Rust 实现：SHA-1/2/3、MD5、BLAKE2b、SHAKE；HMAC、HKDF、PBKDF2、Argon2id、bcrypt；AES（AES-NI/ARMv8 或 fixslice）、AES-GCM、ChaCha20-Poly1305、XChaCha20-Poly1305、SEED；X25519、X448、Ed25519、Ed448、P-256/P-384/P-521 ECDH 与 ECDSA、RSA（PKCS#1 v1.5、PSS、OAEP；带盲化的 CRT）、DSA 验签；**ML-KEM-768**（FIPS 203）；DER、PEM、PKCS#8/SEC1/PKCS#1/SPKI 密钥；操作系统随机数和基于 ChaCha20 的 DRBG |
| `akio-tls` | 19,800 | TLS 1.3（完整握手与 PSK 握手、HRR、KeyUpdate、客户端证书、带防重放的 0-RTT、轮换密钥下的票据）和 TLS 1.2（只有 ECDHE + AEAD、扩展主密钥、拒绝重协商）；组 X25519MLKEM768、X25519、P-256、P-384、X448、P-521；OCSP stapling、CRL、证书压缩、`record_size_limit`；kTLS 卸载（feature `ktls`） |
| `akio-x509` | 5,800 | 严格的 DER 证书解析、路径构建与验证（RFC 5280 的子集：约束、密钥用途、EKU、名称约束、策略）、RFC 6125 名称匹配、CRL（完整、增量、间接）、OCSP 响应、CSR、证书生成 |

阶段 1 内的优先级：

1. **TLS 1.3 与 1.2 状态机**（`akio-tls/src/proto/client.rs`、`server.rs`、`conn.rs`、`session.rs`）：消息顺序、transcript、密钥调度、降级保护、PSK binder 与会话恢复（必须满足配置的客户端认证：M13-T22 已修复）、0-RTT 的接受与重放、HelloRetryRequest、KeyUpdate、告警。
2. **记录层**（`proto/record.rs`、`proto/codec.rs`）：长度检查、填充、序列号、握手前后的明文（握手后未加密的告警现在会被拒绝：M13-T22）、AEAD 输出直接写入 Vec 的空闲容量（`akio-crypto/src/fill.rs`）。
3. **证书验证**（`akio-x509/src/verify.rs`、`cert.rs`、`name.rs`、`policy.rs`、`crl.rs`、`ocsp.rs`）以及 akio-tls 如何使用它（`proto/sig.rs`、`trust.rs`、`system.rs`）。
4. akio-crypto 的**常数时间路径**：域与标量运算、标量乘、RSA 私钥运算与 OAEP 解码、AEAD 标签检查、`ct.rs`，以及手写汇编（`ec/hw.rs`、`ec/hw_aarch64.rs`、`curve25519/hw*.rs`、`bignum/hw.rs`、`bignum/ifma.rs`、`gcm/hw/vaes.rs`、`chacha/hw/avx512.rs`、`chacha/hw/ifma.rs`）。
5. **ML-KEM-768**（`mlkem768.rs`）：对 FIPS 203 的符合性、隐式拒绝、Barrett 方式的 `Compress`（KyberSlash）、混合密钥在 `akio-tls/src/proto/kx.rs` 中的组合方式。
6. 各种密钥与签名编码下的**签名验证**（`pkey.rs`、`der.rs`、`rsa.rs`、`ec/`、`ed25519.rs`、`ed448.rs`、`dsa.rs`）：可延展性、严格性、DER 边界情况。

### 阶段 2：HTTP/1 与 HTTP/2 解析器

| 文件 | 规模（行） | 内容 |
|---|---:|---|
| `akio-ws/src/http1.rs` | 840 | HTTP/1 请求头和响应头解析器（与 WebSocket 握手共用） |
| `akio-http/src/parse.rs` | 660 | 其上的请求分帧：`Content-Length`、`Transfer-Encoding`、chunked 请求体、trailer、chunk 扩展 |
| `akio-http/src/session.rs` | 1,360 | HTTP/1.1 连接状态机：keep-alive、pipelining、`Expect: 100-continue`、升级（h2c、WebSocket）、超时、限制 |
| `akio-http/src/h2.rs` | 3,130 | HTTP/2 服务端连接：帧、流、双向流量控制、CONTINUATION、trailer、扩展 CONNECT、GOAWAY、h2c 升级、滥用限制 |
| `akio-http/src/hpack.rs` | 1,430 | HPACK 编码器与解码器、双向 Huffman（akio-h3 的 QPACK 也使用） |
| `akio-http/src/client.rs`、`h2client.rs` | 6,020 | 客户端的响应解析（响应分帧、请求拆分：M13-T22） |

这一阶段的问题：akio 与前端或后端之间的请求走私与失步（CL/TE、过时的行折叠、空白、单独的 CR 或 LF、重复头部、`Transfer-Encoding` 列表、chunk 大小与扩展、trailer、pipelining、`Upgrade`）；做代理的应用把 HTTP/2 转成 HTTP/1 时的问题（伪头部、连接级头部、`content-length` 与 DATA 不符）；HPACK 表与整数处理；每个连接的流量控制与内存；已知的 HTTP/2 拒绝服务（Rapid Reset CVE-2023-44487、CONTINUATION 洪泛、CVE-2019-95xx 系列：`H2Config::max_resets`、`max_control_frames`、`max_conn_pending_bytes`）。

### 阶段 3（合作可以延长时）：akio-wasm

`akio-wasm`（10,400 行）：akit 的插件运行时，WebAssembly 的解码器、验证器、翻译器和带计量、资源有界的解释器。问题是恶意模块能否突破沙箱的边界（内存、表、栈、燃料、宿主调用）或让宿主崩溃。

### 不在范围内

其余 40 个 crate（QUIC、HTTP/3、DTLS、WebRTC、媒体、BitTorrent、DPDK、I/O 后端等），除非阶段 1 或阶段 2 的组件用到它们；工具、基准和示例；需要超出所配置限制的资源才能造成的拒绝服务。范围外的发现同样欢迎。

## 威胁模型与攻击者能力

akio 是一个库：应用选择配置，是受信任的；对端不是。

| 组件 | 攻击者 | 能够 | 必须做不到 |
|---|---|---|---|
| TLS 服务端 | 匿名网络客户端 | 以任意顺序、任意速度发送任意字节；打开大量连接；重放截获的流量（包括 0-RTT）；提供任意版本、套件、组、扩展 | 读取或伪造应用数据；冒充需要认证的客户端；恢复配置不应接受的会话；使服务端在文档所述窗口之外接受重放的 0-RTT；导致崩溃、挂起或超出限制的内存消耗 |
| TLS 客户端 | 恶意服务端或中间人 | 出示任意证书链、装订任意 OCSP 响应、选择它可以选的任意参数、发送任意记录 | 对它没有有效证书的名称被接受；降级版本或组；不被察觉地截断数据流 |
| X.509 | 任何提供证书、CRL 或 OCSP 响应的人 | 构造 DER、证书链、名称约束、策略、CRL | 让 RFC 5280（在文档所述子集内）会拒绝的证书链被接受；触发 panic、二次方复杂度的路径构建或无界内存 |
| akio-crypto | 对操作计时的网络观察者；选择公开输入（点、签名、密文、密钥）的对端 | 从网络或同机进程测量握手和记录解密的耗时；提交无效或畸形输入 | 通过计时（超出协议本身透露的信息）或故障行为获知私钥、nonce 或明文；让伪造的签名通过验证；让进程崩溃 |
| HTTP/1 服务端 | 匿名客户端，可能位于另一代理之前或之后 | 慢速或快速、以 pipelining 方式发送任意头部和请求体 | 让 akio 与对端代理把一个请求读成两个（或把两个读成一个）；超出头部、请求体和时间限制；让连接所在的 I/O 线程崩溃或挂起 |
| HTTP/2 服务端 | 匿名客户端 | 发送任意帧序列、任意 HPACK、大量流、重置、窗口 | 超出限制地耗尽内存或 CPU；破坏 HPACK 状态；绕过请求校验 |
| HTTP 客户端 | 恶意上游服务器 | 发送任意响应 | 使连接池失步（某个响应被当成另一个请求的一部分读取） |
| akio-wasm（阶段 3） | 不受信任的插件模块 | 提供任意模块字节并调用任意导出函数 | 读写宿主内存、超出预算、让宿主崩溃 |

不在模型内：在进程、内核或硬件中拥有代码执行能力的攻击者（物理侧信道、功耗分析、Rowhammer），以及计时之外的跨进程微架构攻击（Spectre 类、共享核心上的缓存攻击：akio-crypto 的目标是常数时间，而不是抵御所有缓存侧信道）。密钥在 drop 时不清零。

## 入口点与信任边界

来自网络的一切都跨过同一条边界：套接字上的字节在连接所在的 I/O 线程上进入处理器的 `on_data`（一个线程运行许多连接；在那里 panic 会拖垮所有这些连接，所以对端输入导致的 panic 就是拒绝服务）。

| 边界 | 入口点（不受信任的输入进入之处） | 模糊测试目标 |
|---|---|---|
| TLS 记录 | `akio-tls/src/proto/record.rs`（`RecordLayer`）：对端发送的每个字节 | `tls_record` |
| TLS 握手，服务端 | `proto/server.rs`，从 ClientHello 开始 | `tls_server` |
| TLS 握手，客户端 | `proto/client.rs`，从 ServerHello 开始 | `tls_client` |
| 握手中的证书 | `proto/sig.rs`、`trust.rs` 进入 `akio-x509` 的 `Verifier` | `x509_parse`、`x509_policy` |
| CRL、OCSP、CSR | `akio-x509` 的 `crl.rs`、`ocsp.rs`、`csr.rs`（CRL 和 OCSP 可能由应用从任何地方获取） | `x509_crl`、`x509_ocsp`、`x509_csr` |
| 系统信任库（macOS） | `akio-tls/src/system.rs`（信任设置 plist） | `tls_trust_plist` |
| 密钥交换份额 | `proto/kx.rs` 进入 X25519、X448、P-256/384/521、ML-KEM-768 封装密钥和密文 | `crypto_mlkem` |
| 签名与密钥 | `akio-crypto` 的 `pkey.rs`、`der.rs`、`pem.rs` | `crypto_sig_verify`、`crypto_ed448_dsa` |
| AEAD 记录 | `gcm`、`chacha` 的 open | `crypto_aead` |
| 哈希、base64 | `hash`、`base64`（PEM、cookie、令牌） | `crypto_hash`、`crypto_base64` |
| HTTP/1 头部 | `akio-ws/src/http1.rs`，经 `akio-http/src/parse.rs` | `http1_request`、`http1_server` |
| HTTP/1 请求体 | `parse.rs` 的 chunked 解码器 | `http1_chunked` |
| HTTP/1 响应（客户端） | `akio-http/src/client.rs` | `http1_client` |
| HTTP/2 帧 | `akio-http/src/h2.rs` 的 `Core` | `h2_server`、`h2_websocket` |
| HPACK | `akio-http/src/hpack.rs` 的 `Decoder` | `hpack` |
| Cookie、PROXY 协议 | `cookie.rs`、akio-core 中的 PROXY 头 | `cookie_parse`、`proxy_header` |
| WASM 模块（阶段 3） | `akio-wasm` 的解码、验证、执行 | `wasm_decode`、`wasm_exec`、`wasm_diff`、`wasm_smith_config` |

来自应用、受信任的：TLS 与 HTTP 配置、证书链与私钥、根证书库、票据密钥与防重放存储、处理器。配置仍会被检查（构建器返回错误），但恶意配置不在模型内。

并发：每个连接的协议状态归其 I/O 线程所有；HTTP/2 一个连接的状态（`Core`，在互斥锁之后）与从其他线程应答的处理器共享，且持锁时从不调用用户代码。

## `unsafe` 代码

范围内的 crate 都是 `#![forbid(unsafe_code)]`，只有 `akio-crypto` 是 `#![deny(unsafe_code)]`，仅在使用 CPU 指令的模块和 `fill` 中允许 `unsafe`。在 `d1565ea0` 上运行 `python3 -I tools/unsafe-inventory.py` 的结果：

| Crate | `unsafe` 块 | `unsafe fn` | `unsafe impl` |
|---|---:|---:|---:|
| `akio-crypto` | 167 | 83 | 0 |
| `akio-tls`、`akio-x509`、`akio-http`、`akio-ws`、`akio-wasm` | 0 | 0 | 0 |

akio-crypto 中按文件（`unsafe ` 出现次数）：`aes/hw.rs` 70、`gcm/hw.rs` 48、`crc/hw.rs` 25、`hash/hw.rs` 22、`ec/hw.rs` 18、`chacha/hw.rs` 16、`ec/hw_aarch64.rs` 9、`bignum/hw.rs` 9、`cpu.rs` 7、`gcm/hw/vaes.rs` 6、`chacha/hw/avx512.rs` 6、`curve25519/hw.rs` 5、`curve25519/hw_aarch64.rs` 5、`fill.rs` 4、`bignum/ifma.rs` 4、`chacha/hw/ifma.rs` 2、`aes/vaes.rs` 2。它们是运行时 CPU 检测（`cpu.rs`）之后的 intrinsic 和 `asm!`，每处都有可移植的回退实现（`AKIO_CRYPTO_PORTABLE=1` 强制使用），以及 `fill.rs`：它让记录层直接在 Vec 的空闲容量中加密和解密，而不必先填零。每处都有 `SAFETY:` 注释（`tools/unsafe-inventory.py --check`）。流程和 akio 1.0 的 `unsafe` 审查（发现 F1-F12，都不在这些 crate 中）：[unsafe-review.zh-CN.md](../unsafe-review.zh-CN.md)。

启用 `ktls` feature 时，`akio-tls` 通过 `akio-sys` 把密钥交给内核（不在范围内；已在 `unsafe` 审查中审过）。

## 已有的测试与分析

| 内容 | 位置 | 覆盖 |
|---|---|---|
| 模糊测试（cargo-fuzz、libFuzzer） | `fuzz/fuzz_targets/`（132 个目标，范围内 28 个：见上表），种子语料在 `fuzz/corpus/`，字典在 `fuzz/dict/`；`fuzz/run-all.sh`；CI 任务 `fuzz` 在每次预发布时把每个目标跑 5 分钟 | 上述入口点；WASM 的差分目标（`wasm_diff`） |
| 已知答案与差分测试 | `akio-crypto/tests/`：NIST CAVP（AES、GCM、SHA、HMAC、DSA）、ACVP ML-KEM-768（密钥生成、封装/解封装）、Wycheproof（AES-GCM、ChaCha20-Poly1305、P-256/384/521 上的 ECDH 与 ECDSA、Ed25519、HKDF 等），与 RustCrypto、ring、`ml-kem` 和 Go 对比（`compat.rs`、`pk_compat.rs`、`mlkem_compat.rs`、`sig_diff.rs`） | 原语的正确性、验证器的边界情况 |
| 常数时间，统计方法 | `tools/ct-dudect`（对真实二进制做 dudect 式 Welch t 检验，硬件与可移植两条路径）；方法与结果见 [constant-time.zh-CN.md](../constant-time.zh-CN.md)；CI 任务 `ct-dudect`（仅供参考） | 秘密标量路径、RSA、AEAD 标签检查、HMAC verify、`ct.rs` |
| 常数时间，人工检查 | `akio-crypto/src/ct.rs`（反汇编方法，以及秘密标量路径中条件分支的最新清单） | x86_64 与 aarch64 的点运算 |
| TLS 互通 | `tools/interop/tls/run.sh`：OpenSSL 3、Go `crypto/tls`、GnuTLS，双向，每个套件、组和证书类型，会话恢复、HRR、0-RTT、OCSP、压缩 | 符合性 |
| BoGo | `tools/interop/tls/bogo.sh` 加 shim `akio-tls/examples/bogo-shim.rs`；固定提交的 BoringSSL runner；禁用的领域与已知失败及其理由在 `bogo_config.json`（109 条） | 负面和边界情况的握手 |
| tlsfuzzer | `tools/interop/tls/tlsfuzzer.sh` | TLS 1.3 与 1.2 的协议符合性脚本 |
| PKITS | `tools/pkits/prepare.sh` + `akio-x509/tests/pkits.rs`（第 4 节的每个测试，吊销检查硬失败；不支持的测试列出并说明理由） | 路径验证 |
| X.509 差分 | `akio-x509/tests/interop.rs`，对照 rustls-webpki | 验证结论 |
| h2spec | `tools/h2spec/run.sh`（strict），CI 任务 `h2spec` | HTTP/2 符合性 |
| HTTP 测试 | `akio-http/tests/`（走私用例在 `http.rs`、`features.rs`、`client.rs`；帧在 `h2_frames.rs`、`h2_client_frames.rs`；限制、慢速对端、中途断开在 `body_limit.rs`、`timeouts.rs`、`chaos.rs`） | 行为与限制 |
| Sanitizer、Miri | `tools/sanitizers/`（工作区测试上的 ASan + LSan、TSan，CI 任务 `sanitizers`）；纯 Rust crate 上的 Miri（CI 任务 `miri`） | 内存安全，包括 ASan 下的硬件密码学路径 |
| 供应链 | `cargo deny check`、`cargo audit`（CI 任务 `supply-chain`），[deny.toml](../../deny.toml) | 依赖 |
| 覆盖率 | `tools/coverage/run.sh`（cargo-llvm-cov，两种 I/O 后端），CI 任务 `coverage` | 测试触及哪些行 |

## 已知限制

已知且有文档记录；欢迎审查方对每一条发表看法，但它们不是新发现。

- **常数时间是论证的，而不是强制的。** 掩码经过 `black_box`；没有任何机制阻止编译器在 Rust 代码中重新引入分支（点运算的汇编检查过条件分支）。密钥在 drop 时不清零。
- **ML-KEM-768 解封装的时间取决于数据，原因未知。** 它的常数时间声明（没有依赖秘密的分支、索引或除法；Barrett 方式的 `Compress`）依据的是代码。第一次 dudect 运行（2026-12-08，[constant-time.zh-CN.md](../constant-time.zh-CN.md)）显示有效密文对无效密文处在噪声下限（|t| 5.2–6.3，220,000 个周期中差几个周期），但只要输入重复就有很大差异：密钥和密文每次相同时约 138,000 个周期，密钥变化时 179,000，密文变化时 221,000（|t| 达数千，特殊固定类和固定随机类都是如此）。x86_64 反汇编中没有依赖数据的分支或除法。尚未解释；特别欢迎审查者关注这一点。
- **全零标量的 `x25519-keygen`** 在部分 dudect 运行中 |t| 超过 4.5，另一些运行中没有（约 42,000 个周期中差 0.1 到 2.5 个周期；用固定的随机标量时没有差异）。[constant-time.zh-CN.md](../constant-time.zh-CN.md) 将其解读为一个几乎全是单位点常量的操作数流所引起的、依赖数据的功耗或时钟效应，而不是代码路径，但它尚未得到解释或修复。可移植路径上的 `p256-sign` 处于边缘（一次 5.26，未能复现）。在安静的主机上、固定核心频率下做一次更长的运行仍有待完成。
- **P-521 没有做反汇编检查**：它的常数时间论证只有源码和 dudect 测量。
- **`rsa2048-oaep-decrypt-check`** 只在 Apple M 系列 Mac 上测量过，没有在 x86_64 基准主机上测量。
- **X.509 子集**：不支持签名的 OCSP 请求、不做网络获取（由应用获取 CRL 和 OCSP）、DNS、IP、directoryName、rfc822Name 和 URI 之外的名称约束形式按失败处理、不支持 DSA 参数继承、名称按 DER 字节链接（不做 RFC 4518 折叠）。吊销检查默认关闭。
- **TLS 1.2** 只提供 ECDHE 与 AEAD 套件（没有 RSA 密钥交换、没有 CBC），拒绝重协商。没有 ECH；DTLS 不在范围内。
- **HTTP/2 流式请求体**没有自身的大小限制（以流方式接收请求体的处理器自行设置）；缓冲的请求体受 `max_body_bytes` 限制。
- **kTLS 硬件卸载**（`Ktls::Hardware`）尚未在真实网卡上验证（任务 M13-T04）。

## 构建与运行测试

```sh
git clone https://github.com/lesismal/akio && cd akio && git checkout <commit>
export RUSTUP_TOOLCHAIN=1.95.0
cargo build -p akio-crypto -p akio-tls -p akio-x509 -p akio-http
cargo test -p akio-crypto -p akio-tls -p akio-x509 -p akio-ws -p akio-http
AKIO_CRYPTO_PORTABLE=1 cargo test -p akio-crypto     # 可移植的回退实现
```

Linux 上的 io_uring 后端：`AKIO_TEST_BACKEND=uring AKIO_DEFAULT_BACKEND=uring cargo test ...`。长时间运行通过 `tools/test-timeout.sh` 作为 cargo runner（它会报告并终止挂起的测试二进制）。

模糊测试（nightly 与 cargo-fuzz）：

```sh
cargo +nightly fuzz list --fuzz-dir fuzz
fuzz/run-all.sh 600 8 tls_server tls_client tls_record x509_parse h2_server hpack http1_request
```

常数时间（安静的机器，绑定到一个核心）：

```sh
cargo build --release -p ct-dudect
taskset -c 2 target/release/ct-dudect --seconds 60 --json hw.json
AKIO_CRYPTO_PORTABLE=1 taskset -c 2 target/release/ct-dudect --seconds 60 --json portable.json
```

互通与符合性：`tools/interop/tls/run.sh`（OpenSSL 3、Go）、`tools/interop/tls/bogo.sh`、`tools/interop/tls/tlsfuzzer.sh`（Docker）、先 `tools/pkits/prepare.sh /tmp/pkits` 再 `PKITS_DIR=/tmp/pkits cargo test -p akio-x509 --test pkits -- --ignored`、`tools/h2spec/run.sh`（Docker）。Sanitizer：`tools/sanitizers/run.sh --docker address akio-crypto akio-tls akio-http`。`unsafe`：`python3 -I tools/unsafe-inventory.py --check`。

维护者的基准主机不属于这次合作；欢迎审查方在自己的机器上做负载测试。

## akio 迄今的自我审查

- **1.0 的 `unsafe` 审查**（[unsafe-review.zh-CN.md](../unsafe-review.zh-CN.md)）：按检查清单审查每个 `unsafe` 位置，Miri，sanitizer；修复了 12 个发现（F1-F12），都不在范围内的 crate 中。
- **常数时间工作**（[constant-time.zh-CN.md](../constant-time.zh-CN.md)）：秘密标量路径的反汇编检查和 dudect 测试框架及其健全性检查。
- **2026-12-07 对整个工作区的内部安全审查**（由维护者借助代理完成），当天修复：
  - **高危**（M13-T21，提交 `15ed55bf`）：WebDAV PUT 请求体在内存中无上限；QUIC 乱序的 STREAM 和 CRYPTO 数据无上限地占住收到的包；两个 DPDK 栈可以轮询同一个队列。
  - **中危**（M13-T22，提交 `be4abef1`，[ADR-247](../adr/247-secure-web-defaults.zh-CN.md)）：本范围内的有：akio-tls 与 akio-dtls 拒绝握手后未加密的告警，并让会话恢复满足配置的客户端认证；akio-x509 在规范化的 DNS 名称上比较名称约束，并用主机排除来排除通配符；akio-http 拒绝含非数字字符的和互不相同的 `Content-Length`（HTTP/2 上也是）、含控制字符或超过 4 KiB 的 chunk 扩展、客户端中分帧有歧义的响应，以及通过客户端的 URL、方法和头部名称进行的请求拆分。范围外的还有：默认同源的 WebSocket、签名的 `__Host-` CSRF 令牌、默认有界并按 /64 计的限流器（ADR-247），以及 akio-epoll、akio-quic、akio-h3、akio-regex、akio-webdav、akio-bittorrent 和 akio-uring 中的修复。
  - 详情见 [CHANGELOG.zh-CN.md](../../CHANGELOG.zh-CN.md) 未发布部分的 “Security” 条目。审查的原始笔记没有公开；维护者可以提供给审查方。

这些都是由写代码的人完成的，这正是需要外部审查的原因。

## 我们希望了解的

1. 在构建器允许的配置下，网络对端有没有办法在任一角色中破坏 TLS 承诺的机密性、完整性或认证。
2. akio-x509 有没有接受了本不该接受的证书链、CRL 或 OCSP 响应。
3. akio-crypto 的秘密路径（包括汇编）中有没有依赖秘密的计时，以及 dudect 方法和反汇编检查是否可靠、是否足够。
4. ML-KEM-768 和 X25519MLKEM768 混合方案是否按 FIPS 203 和 draft-ietf-tls-ecdhe-mlkem 实现。
5. 有没有 akio 与符合规范的对端分帧不同的 HTTP/1 或 HTTP/2 输入（走私），或者让它的内存或 CPU 使用超出限制的输入。
6. 范围内有没有对端输入导致的 panic、死循环或无界分配（I/O 线程上的 panic 会对其所有连接造成拒绝服务）。
7. akio-crypto 中的 `unsafe` 是否健全，尤其是运行时 CPU 分派和 `fill`。
8. 有哪些应当测试或模糊测试却没有做的，以及上述已知限制中哪些最要紧。

## 发现

按 [SECURITY.zh-CN.md](../../SECURITY.zh-CN.md#外部安全审查) 所述报告发现：通过 GitHub 的私密漏洞报告私下提交，每个发现附严重程度、受影响的代码、复现方式（测试、模糊测试输入或抓包）和建议的修复。最终报告归档在 `docs/security-review/` 下并从 SECURITY 文件链接；每个发现或者修复，或者作为已接受的发现连同理由记录在 SECURITY 文件中。
