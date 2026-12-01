# ADR-222：AES-CTR 内核：整个循环在 AES 指令上运行，计数器在向量寄存器中生成，有 AVX-512 时用 VAES

[English](222-aes-ctr-kernels.md) | 简体中文

状态：已采纳（2026-12-01）。DEV-PLAN 中“加密：其他原语”一行的第一部分。

## 背景

`Aes::apply_ctr`（SRTP 的 AES-CM、KCP 与 kcptun 的分组加密、SRT）比它取代的 RustCrypto
`ctr` + `aes` 慢：在 gpu51 上 1400 字节为 0.91×，16 KiB 为 0.73×（BENCHMARKS 的“密码学”表）。
AES-NI 路径本来就一次加密 8 个分组，开销在它周围：

- 循环运行在普通代码中，每 128 字节调用一次 `#[target_feature]` 函数。这样的函数不能内联进没有该特性的
  代码，所以每次调用都要重新加载轮密钥，8 个计数器块也要经内存传入。
- 每个计数器块都由标量代码生成：一次 128 位加法、两次字节翻转、两次存储。

AES-GCM 已经有 VAES 内核（`gcm::hw::vaes`），单纯的 CTR 没有。

## 决定

1. **整个缓冲区只调用一次启用了 AES 的代码**（x86_64 的 AES-NI，aarch64 的 ARMv8 AES）。
2. **计数器块在向量寄存器中生成。** 计数器只做一次字节翻转（x86_64 用 `pshufb`，aarch64 用
   `vrev32q_u8`），之后每个分组只需一次 32 位加法和一次翻转回去。内核实现的是 GCM 的 `inc32`
   （最后四个字节计数并回绕），`apply_ctr32` 直接使用它。`apply_ctr` 保持 128 位大端计数器的语义：
   在低 32 位将要回绕的位置把消息切开，在两段之间向高位进位（最多每 64 GiB 一次）。`pshufb` 需要
   SSSE3，现在作为 `Feature::Ssse3` 检测；有 AES-NI 但没有 SSSE3 的 x86_64 CPU 仍用标量计数器，但
   循环仍在启用了 AES 的代码中。
3. **在有 VAES 和 AVX-512 的 x86_64 上**，完整的 256 字节组交给新内核 `aes::vaes`：每次迭代 16 个分组，
   放在 4 个 512 位向量中，每次调用把每个轮密钥广播到各自的寄存器一次，计数器按通道用 `vpaddd` 递增。
   它和 AES-GCM 的内核一样是 `asm!` 块，因为 VAES 与 AVX-512 的 intrinsic 在 MSRV（1.85）上不稳定。
   消息余下的不足 256 字节的部分走 128 位内核。选择在创建密钥时做出（用 `cpu::has`，所以
   `AKIO_CRYPTO_PORTABLE` 与 `set_portable` 都生效），每次调用前再检查一次真实的 CPU 检测结果
   （`cpu_has`）。

可移植的 fixslice 路径不变。所有路径都是常数时间：AES 指令本身如此，计数器只取决于公开的计数器块和长度。

## 后果

gpu51（Ryzen 7 7800X3D）上通过 `quiet.sh` 的同轮 A/B，`--example bench`，各版本交替运行三轮，比值是与同一
进程中测得的 RustCrypto 之比：

| AES-128-CTR | `main` | 1 + 2（AES-NI，无 VAES） | 1 + 2 + 3（VAES，AVX-512） |
|---|---:|---:|---:|
| 1400 B | 7,800 MB/s，0.92–0.95× | 10,720 MB/s，1.28–1.32× | 16,980 MB/s，2.04–2.05× |
| 16 KiB | 8,445 MB/s，0.76× | 12,540 MB/s，1.12–1.13× | 29,115 MB/s，2.61–2.62× |

只做第 1 步时（更早的一次同轮对比）为 1400 字节 1.15×、16 KiB 0.94×。RustCrypto 一侧每次调用都会重新扩展
密钥（基准每次都构造一个 `Ctr128BE`），测旧比值时也是如此；在 16 KiB 时这只占一次调用的一小部分。

- SRTP（AES-CM）、KCP 与 kcptun、SRT 在所有带 AES-NI 的 x86_64 CPU 以及 aarch64 上都受益。AES-GCM
  不变：它有自己的融合内核。
- `unsafe` 多了一个模块 `aes::vaes`（一个 `asm!` 块），以及 `aes::hw` 中的向量计数器内核。
  `docs/unsafe-review.md` 列出了它们；`tools/unsafe-inventory.py --check` 通过。
- 测试：SP 800-38A 的 F.5.1、F.5.3 与 F.5.5（AES-128、AES-192、AES-256 的 CTR）在硬件路径和可移植路径上
  都验证；`ctr_carry_positions` 让 32 位进位落在消息 40 个分组位置中的每一个上，高位分别取普通值和全 1
  （覆盖 64 位与 128 位进位），并与可移植路径比较；`ctr_hardware_matches_portable` 对随机密钥、计数器和
  长度做同样的比较；`compat` 差分测试把 `apply_ctr` 与 RustCrypto 的 `Ctr128BE` 比较，覆盖三种密钥长度、
  0 到 10,000 字节的长度，以及接近 32 位和 64 位边界的计数器。gpu51 在 VAES 内核上运行这些测试；aarch64 的
  macOS 运行 NEON 内核。

## 考虑过的其他方案

- **也做 256 位向量的 VAES 内核**（Zen 3、Alder Lake：有 VAES 没有 AVX-512）。这能让这些 CPU 在 16 KiB
  时更快，但 128 位内核在那里已经领先 RustCrypto，而第二个 `asm!` 内核意味着更多要审查的 `unsafe`。
  等有这类 CPU 的用户需要时再做。
- **用 64 位计数器通道代替 32 位。** 消息切分会更少，但 `apply_ctr32`（GCM 的 `inc32`）就要有自己的内核，
  而现在的切分最多每 64 GiB 才发生一次。
- **只把循环移进内核，计数器仍用标量生成**（只做第 1 步）。不够：16 KiB 时为 0.94×。
