# ADR-246：MSRV 1.86；brotli 与 zstd 解码循环的 BMI2 副本；`unsafe` 规则

[English](246-msrv-186-bmi2-codecs.md) | 简体中文

状态：已接受（2026-12-07）。workspace 的 `rust-version`、akio-brotli（`decode`）、akio-zstd
（`decode`、`huffman`）、docs/rules.zh-CN.md 规则 22、docs/unsafe-review.zh-CN.md。任务 M13-T01。

## 背景

brotli 与 zstd 解码器的大部分时间花在位读取器上：每个符号对位缓冲做一次可变移位，再取低 `n` 位。
在没有 BMI2 的 x86_64 上，可变移位的位数必须放在 `cl` 中，并且会改写标志位；BMI2 的 SHRX 可以从任意寄存器
取位数且不动标志位，BZHI 一条指令取低 `n` 位。DEV-PLAN 中“编解码器的 BMI2 代码路径”一直未做，等待用户
决定是否提高 MSRV：在安全函数上使用 `#[target_feature(enable = "bmi2")]`（target_feature 1.1）从
Rust 1.86 起稳定，而 workspace 之前是 1.85。在此之前该属性只能用在 `unsafe fn` 上，整个循环都得是
`unsafe fn`。

两个 crate 原本都是 `#![forbid(unsafe_code)]`，docs/unsafe-review.zh-CN.md 也规定 `forbid` 的 crate
保持不变。即使在 1.86 上，从未启用 BMI2 的代码调用 BMI2 函数也是 `unsafe`（由调用方担保 CPU 支持），并且
这种调用无法用别的 crate 中的安全封装代替：一个接受 `unsafe fn` 指针和特性名的安全函数可以被传入任何函数。

## 决定

1. **MSRV 1.86**（`Cargo.toml` 的 `rust-version`；README、book、docs/api-stability.zh-CN.md 以及提到
   它的注释）。1.86 于 2025 年 4 月发布，超过 docs/api-stability 要求的六个月。CI 的 `msrv` 任务从
   `Cargo.toml` 读取版本。
2. **三个热循环的 BMI2 副本**：akio-brotli 的命令循环（`Decoder::commands`）、akio-zstd 的序列循环
   （`Decoder::sequences`）和 Huffman 字面量解码（`huffman::decode`）。每个都是一个 `#[inline(always)]`
   函数体，有两个调用者：可移植的 `#[inline(never)]` 副本（编译结果与之前的函数相同），以及 x86_64 上的
   `#[target_feature(enable = "bmi2")]` 副本。入口在 `is_x86_feature_detected!("bmi2")` 为真时走 BMI2
   副本（std 缓存了 CPUID 结果，每个元块或块只是一次读取和一次判断）。代码是同一段安全 Rust，只是编译方式
   不同。在 x86_64 release 构建中，三个循环的 BMI2 副本里所有可变 `shr %cl` 都变成了 SHRX（brotli 30 处，
   zstd 21 处和 16 处），位掩码用了 BZHI（brotli 30 处，zstd 序列循环 7 处）。头部解析、建表和编码器不变。
3. **两个 crate 中的 `unsafe` 只在分派处。**两者改为 `#![deny(unsafe_code)]`；调用 BMI2 副本的三处是唯一的
   `unsafe`，每处都有 `#[allow(unsafe_code)]` 和 `SAFETY:` 注释，并与特性检测在同一个函数中。它们已列入
   unsafe 清单。
4. **`unsafe` 规则**（用户的决定，docs/rules.zh-CN.md 规则 22，两种语言）：从“系统 crate 之外不用”改为
   “尽量少用”。没有 `unsafe` 的 crate 保持 `#![forbid(unsafe_code)]`；安全 Rust 满足不了的真实需要（系统调用
   与 FFI、内核写入的内存、运行时检测后使用的 CPU 指令、经测量的热路径收益）可以放宽为
   `#![deny(unsafe_code)]`，只在需要处允许 `unsafe`，并要有 ADR、清单条目和充分的测试：`unsafe` 代码及其回退
   路径的每条路径、不变式的边界、纯内存操作跑 Miri、处理对端输入的做模糊或差分测试。
   docs/unsafe-review.zh-CN.md 的流程和 SECURITY.zh-CN.md 已同步。

## 验证

- 两个 crate 的单元测试 `cpu::tests::bmi2_and_portable_agree`：相同的流（空、文本、不可压缩的噪声、带块切换
  的混合数据、UTF-8，多个级别；还有截断、损坏和超过上限的流）分别经两个副本解码，一次性解码器和以 97 字节
  分段输入的流式解码器都测，结果与错误一致。测试专用开关可以强制走可移植副本，因此在支持 BMI2 的 CPU 上两个
  副本都会运行。
- 两个 crate 的现有测试（往返、重放的模糊语料、参考向量）在 aarch64 上通过（只有可移植副本）；clippy 在
  aarch64 与 x86_64 上通过；整个 workspace 在 Rust 1.86 上检查通过。
- BMI2 副本只在支持 BMI2 的 x86_64 上运行，而 macOS 的 Rosetta 不报告 BMI2，因此这两个 crate 的测试在
  Linux x86_64 主机（Zen 4，支持 BMI2）上以 release 构建、在提交 44c41e3a 上运行：全部通过，包括两个
  `bmi2_and_portable_agree` 测试（当时 CI 不执行任务）。

## 影响

- 构建需要 Rust 1.86。akit 的 MSRV 跟随 akio。
- 代码体积：三个循环在 x86_64 上各有两份。
- 未测量（规则 20）：DEV-PLAN 的基准状态表中有这一行，用 `tools/codec-bench brotli|zstd` 对照 libbrotli 与
  libzstd，比较 BMI2 副本与可移植副本。
- 未做：编码器的位写入与匹配查找、解码器头部解析的 BMI2；AArch64 上的对应版本（其移位不需要特殊寄存器）。
