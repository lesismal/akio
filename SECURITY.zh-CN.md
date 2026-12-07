# 安全策略

[English](SECURITY.md) | 简体中文

## 支持的版本

akio 尚未发布 1.0。在 1.0.0 发布之前，只有 `main` 分支的最新提交会得到修复。自 1.0.0 起，支持当前主版本的最新次版本；安全修复以补丁版本发布，并在适用时，于新次版本发布后的 3 个月内向前一个次版本回移植。

## 报告漏洞

**请不要通过公开的 issue、pull request 或 discussion 报告安全问题。**

请通过 GitHub 的[私密漏洞报告](https://github.com/lesismal/akio/security/advisories/new)（“Security”标签页 -> “Report a vulnerability”）私下提交，并尽量包含：

- 受影响的 crate、版本或提交、操作系统/内核版本以及后端（epoll、kqueue、io_uring）；
- 问题描述及其影响（内存安全、拒绝服务、协议走私、信息泄露……）；
- 最小复现（代码、抓包或测试用例），如有；
- 是否希望署名致谢，以及署名方式。

## 处理流程

| 步骤 | 目标时间 |
|---|---|
| 确认收到报告 | 3 个工作日内 |
| 初步评估（接受 / 需要更多信息 / 不构成漏洞） | 7 天内 |
| 已接受报告的修复或缓解 | 高危/严重：30 天内；其它：尽力而为 |
| 公开通告 | 修复发布时，与报告者协调 |

已接受的问题会以 GitHub Security Advisory 发布，并提交到 [RustSec 漏洞数据库](https://rustsec.org/)，使 `cargo audit` / `cargo deny` 的用户能收到告警。我们遵循协调披露：请在公开细节前给我们合理的修复时间（默认 90 天；若漏洞已被利用则更短）。

## 范围

在范围内：本仓库的所有 crate（`crates/*`），包括 `unsafe` 代码中的内存安全缺陷（见 [docs/unsafe-review.zh-CN.md](docs/unsafe-review.zh-CN.md)）、远端对端可触发的解析器与协议状态机缺陷（HTTP/1、HTTP/2、HTTP/3、WebSocket、KCP、QUIC 接入层、SOCKS5、gRPC、mux）、绕过文档所述限制的资源耗尽，以及 TLS 默认配置问题。

不在范围内：`tools/` 下的压测与互通工具；不影响 akio 使用方式的依赖漏洞（请向上游报告，我们用 `cargo deny` 跟踪）；需要超出所配置限制的资源才能造成的拒绝服务。

## 外部安全审查

正在安排对 `akio-crypto`、`akio-tls`（连同 `akio-x509`）以及 `akio-http` 的 HTTP/1 和 HTTP/2 解析器的外部审查（时间允许时再加上 `akio-wasm`），任务 M14-T01。审查方拿到的材料在 [docs/security-review/](docs/security-review/README.zh-CN.md)：范围、威胁模型、入口点、`unsafe` 清单、已有的测试以及已知限制；审查合作的进展见 [docs/security-review/engagement.zh-CN.md](docs/security-review/engagement.zh-CN.md#状态)。

审查发现的去向：

- **审查期间**，每个发现都按[报告漏洞](#报告漏洞)一节私下报告，每个发现（或每组相关发现）一个 GitHub 私密通告，附审查方的编号和严重程度。按上文的目标时间处理；修复连同回归测试合入 `main`，并注明对应的发现。
- **审查报告**在修复发布后归档到 `docs/security-review/`，附中英文摘要，并从这里链接。
- **不修复的发现**（接受的风险、不在威胁模型内、或等待更大的改动）记录在下文[已接受的发现](#已接受的发现)中并说明理由；如果用户需要采取措施，仍然发布通告。

## 已接受的发现

暂无。每条记录：发现的编号和严重程度、受影响的 crate、不修复的理由，以及用户可以怎么做。

## 已有的加固措施

- CI 中运行 `cargo deny check`（RustSec 漏洞通告、许可证、重复版本、来源）和 `cargo audit`；见 [deny.toml](deny.toml)。
- 尽量少用 `unsafe`（[规则 22](docs/rules.zh-CN.md)）：它存在于 `akio-sys`（系统调用与操作系统绑定）、`akio-uring`、`akio-ebpf`、`akio-dpdk`、`akio-buf` 和 `akio-crypto` 的 CPU 指令模块，以及 `akio-brotli`、`akio-zstd` 中每个解码循环的一处 CPU 分派调用；这些 crate 为 `#![deny(unsafe_code)]`，只在列出的地方允许 `unsafe`，其它 crate 一律 `#![forbid(unsafe_code)]`。每个 `unsafe` 块都用 `SAFETY:` 注释说明其不变式，由 Clippy 强制检查，并有测试覆盖。审查流程见 [docs/unsafe-review.zh-CN.md](docs/unsafe-review.zh-CN.md)。
- 纯 Rust crate 跑 Miri，`akio-core` 的并发原语跑 loom，协议解析器做模糊测试，工作区测试跑 AddressSanitizer 与 ThreadSanitizer（[tools/sanitizers](tools/sanitizers/README.zh-CN.md)）。
- 对 `akio-crypto` 的秘密相关路径做统计性的常数时间测试（[docs/constant-time.zh-CN.md](docs/constant-time.zh-CN.md)）。
- 对整个工作区的一次内部安全审查（2026-12-07）；其高危和中危发现已在任务 M13-T21 和 M13-T22 中修复（[CHANGELOG.zh-CN.md](CHANGELOG.zh-CN.md)、[ADR-247](docs/adr/247-secure-web-defaults.zh-CN.md)）。
