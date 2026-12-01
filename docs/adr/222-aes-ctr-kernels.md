# ADR-222: AES-CTR kernels: the whole loop on the AES instructions, counters in vector registers, VAES with AVX-512

English | [简体中文](222-aes-ctr-kernels.zh-CN.md)

Status: accepted (2026-12-01). DEV-PLAN row "Crypto: other primitives", first part.

## Context

`Aes::apply_ctr` (SRTP AES-CM, KCP and kcptun's block crypt, SRT) ran behind the RustCrypto
`ctr` + `aes` crates it replaced: 0.91× at 1400 bytes and 0.73× at 16 KiB on gpu51 (BENCHMARKS,
"Cryptography"). The AES-NI path already encrypted eight blocks at a time. The cost was around
it:

- The loop ran in generic code and called the `#[target_feature]` function once per 128 bytes.
  Such a function cannot be inlined into code without the feature, so every call reloaded the
  round keys and received its eight counter blocks through memory.
- Each counter block was made in scalar code: a 128-bit add, two byte swaps, two stores.

AES-GCM already had VAES kernels (`gcm::hw::vaes`); plain CTR did not.

## Decision

1. **The whole buffer is one call into AES-enabled code** (x86_64 AES-NI, aarch64 ARMv8 AES).
2. **Counter blocks are made in a vector register.** The counter is byte-reversed once (`pshufb`
   on x86_64, `vrev32q_u8` on aarch64); each block then costs one 32-bit add and one shuffle back.
   The kernel implements GCM's `inc32` (the last four bytes count, wrapping), which
   `apply_ctr32` uses directly. `apply_ctr` keeps its 128-bit big-endian counter by splitting the
   message where the low 32 bits would wrap and carrying into the rest between the pieces (at
   most once per 64 GiB). `pshufb` needs SSSE3, now detected as `Feature::Ssse3`; an x86_64 CPU
   with AES-NI but without SSSE3 keeps scalar counters, still inside the AES-enabled loop.
3. **On x86_64 with VAES and AVX-512**, whole 256-byte groups run on a new kernel, `aes::vaes`:
   sixteen blocks per iteration in four 512-bit vectors, every round key broadcast into its own
   register once per call, counters advanced with `vpaddd` per lane. It is an `asm!` block like
   the AES-GCM kernels, because the VAES and AVX-512 intrinsics are not stable at the MSRV
   (1.85). The rest of the message, under 256 bytes, runs on the 128-bit kernel. The choice is
   made when the key is created (`cpu::has`, so `AKIO_CRYPTO_PORTABLE` and `set_portable` apply),
   and the real CPU detection (`cpu_has`) is checked again before every call.

The portable fixsliced path is unchanged. Every path takes constant time: AES instructions, and
counters that depend only on the public counter block and the length.

## Consequences

Same-run A/B on gpu51 (Ryzen 7 7800X3D) through `quiet.sh`, `--example bench`, three rounds of
each build in alternation, ratios against RustCrypto measured in the same process:

| AES-128-CTR | `main` | 1 + 2 (AES-NI, no VAES) | 1 + 2 + 3 (VAES, AVX-512) |
|---|---:|---:|---:|
| 1400 B | 7,800 MB/s, 0.92–0.95× | 10,720 MB/s, 1.28–1.32× | 16,980 MB/s, 2.04–2.05× |
| 16 KiB | 8,445 MB/s, 0.76× | 12,540 MB/s, 1.12–1.13× | 29,115 MB/s, 2.61–2.62× |

Step 1 alone, from an earlier same-run pair, was 1.15× at 1400 bytes and 0.94× at 16 KiB. The
RustCrypto rows also expand their key on every call (the bench constructs a `Ctr128BE` each
time), as they did when the old ratios were measured; at 16 KiB that is a small part of a call.

- SRTP (AES-CM), KCP and kcptun, and SRT gain on every x86_64 CPU with AES-NI, and on aarch64.
  AES-GCM is unchanged: it has its own fused kernels.
- `unsafe` grows by one module, `aes::vaes` (one `asm!` block), and by the vector-counter
  kernels in `aes::hw`. `docs/unsafe-review.md` lists them; `tools/unsafe-inventory.py --check`
  passes.
- Tests: SP 800-38A F.5.1, F.5.3 and F.5.5 (CTR with AES-128, AES-192, AES-256) on both the
  hardware and the portable path; `ctr_carry_positions` puts the 32-bit carry at each of 40 block
  positions of a message, below an ordinary high part and below an all-ones one (the 64-bit and
  128-bit carries), and compares with the portable path; `ctr_hardware_matches_portable` does so
  for random keys, counters and lengths; the `compat` differential test compares `apply_ctr` with
  RustCrypto's `Ctr128BE` for all three key sizes, lengths from 0 to 10,000 bytes and counters
  near the 32-bit and 64-bit boundaries. gpu51 runs these on the VAES kernel; macOS on aarch64 runs
  the NEON kernel.

## Alternatives considered

- **VAES on 256-bit vectors as well** (Zen 3, Alder Lake: VAES without AVX-512). It would help
  those CPUs at 16 KiB, but the 128-bit kernel is already ahead of RustCrypto there, and a second
  `asm!` kernel is more `unsafe` to review. Left until a user on such a CPU needs it.
- **A 64-bit counter lane instead of 32-bit.** It would split the message less often, but then
  `apply_ctr32` (GCM's `inc32`) would need its own kernel, and the split already happens at most
  once per 64 GiB.
- **Scalar counters with the loop moved into the kernel** (step 1 alone). That was not enough:
  0.94× at 16 KiB.

## Addendum (2026-12-01): SHA-512 and base64 encode

The next two rows of the same DEV-PLAN line, in safe code (no `unsafe`, no new CPU paths):

- **SHA-512**: the compression function is unrolled sixteen rounds at a time. The eight working
  variables are renamed from round to round instead of shifted, and the message schedule is a
  ring of sixteen words with constant indices, computed inside the rounds.
- **base64 encode**: `Engine::encode` writes into a buffer of the exact encoded length and turns
  it into the `String` once. It takes 24 input bytes per step, as four big-endian 8-byte loads of
  which six bytes are used, with one bounds check on each side. Before, it built a `Vec` with
  `extend_from_slice` per four symbols and then copied that into the `String`.
  `Engine::encode_to` reuses `encode`.

Same-run A/B on gpu51 through `quiet.sh`, three rounds, against RustCrypto `sha2` and the
`base64` crate in the same process:

| Row | `main` | this change |
|---|---:|---:|
| SHA-512, 16 KiB | 514–546 MB/s, 0.62–0.66× | 755–757 MB/s, 0.92× |
| base64 encode, 1400 B | 2,065–2,104 MB/s, 0.73–0.74× | 2,694–2,700 MB/s, 0.98–0.99× |

SHA-512 stays about 8% behind `sha2`, which computes the message schedule on AVX2 vectors on
x86_64. A message schedule on SSSE3 vectors, two words per register, computed for a block before
its rounds, was tried and measured: 0.64–0.66×, no better than `main`. The schedule then runs
before the rounds instead of in their spare slots, and each pair of words waits for the previous
one through memory. Matching `sha2` needs the vector schedule interleaved with the rounds in one
AVX2 function. That is left for a later change, with MD5, HMAC-SHA1 and PBKDF2 (the rest of the
row).

Tests: `compat` compares SHA-512 and SHA-384 with `sha2`, and base64 with the `base64` crate,
on lengths from 0 to 10,000 bytes. The unit tests cover the FIPS 180-4 and RFC 4648 vectors, and
base64 encodes and decodes every length below 256 bytes on all four engines.

## Addendum 2 (2026-12-01): PBKDF2, HMAC, MD5, SHA-512 on AVX2, one AES block; the row closed

The rest of the DEV-PLAN row:

- **PBKDF2 and HMAC on the raw hash state.** Each of HMAC's two hashes is one key block plus
  one digest, so its last block has a fixed padding. `Hash` gains a hidden provided method,
  `hmac_iterate` (PBKDF2's inner loop), plus `hmac_outer` (HMAC's outer hash). Their defaults use
  the incremental interface. SHA-1, SHA-224/256 and SHA-384/512 override them: a copy of the
  keyed inner and outer state compresses one pre-padded block each, with no buffering and no
  finalisation, and SHA-1/SHA-256 use SHA-NI where it is present. `Hmac::finalize` uses
  `hmac_outer`, and `pbkdf2_hmac` uses `hmac_iterate`. The methods are `#[doc(hidden)]`, so the
  API snapshot does not change, and other hashes (MD5, MD4, BLAKE2b) keep the generic loop.
- **MD5**, fully unrolled: every shift, message index and constant is a literal, and the four
  state words rotate by name. Before, a loop chose them per round.
- **SHA-512 on x86_64 with AVX2 and BMI2**: the message schedule runs on vectors, two words per
  register, interleaved with the scalar rounds (BMI2 `rorx`) in one function. Each pass of
  sixteen rounds computes the next pass's sixteen words, one pair after every two rounds,
  through a sixteen-entry `W + K` ring. This fixes the attempt the first addendum measured: that
  one computed a block's whole schedule before its rounds. Other CPUs keep the portable
  unrolled code.
- **AES, one block**: the hardware key schedule sits inline in `Aes` instead of behind a `Box`,
  which saves a pointer load per block. It is smaller than the portable AES-256 schedule, so
  `Aes` does not grow. The bench gains a chained row, where each ciphertext is the next
  input, as in KCP's CFB.

Same-run A/B on gpu51 through `quiet.sh`, three rounds, against RustCrypto in the same process:

| Row | `main` | this change |
|---|---:|---:|
| SHA-512, 16 KiB | 758–762 MB/s, 0.92–0.93× | 977–1,002 MB/s, 1.19–1.22× |
| MD5, 16 KiB | 685–687 MB/s, 0.84× | 822–823 MB/s, 1.01× |
| HMAC-SHA1 (STUN), 100 B | 584–586 MB/s, 0.94× | 646–648 MB/s, 1.04× |
| PBKDF2-HMAC-SHA1, 4096 rounds | 0.822–0.874 ms (RustCrypto 0.568–0.574) | 0.543–0.546 ms (RustCrypto 0.564–0.570) |
| AES-128 one block, independent blocks | 4,234–4,256 MB/s, 1.22–1.26× | 3,870–4,004 MB/s, 0.88–0.91× |
| AES-128 one block, chained (CFB) | – (row new) | 1,489–1,491 MB/s, 1.00–1.01× |

The single-block rows need reading with care. The independent-block row (the old "CFB chain"
row encrypts the same fresh block every time, so successive blocks overlap) follows code
placement more than the AES code. RustCrypto's number for it moved from 3,374–3,464 MB/s in
`main`'s bench to 4,398–4,423 MB/s in this one, with its code unchanged, and only one bench row
added. In this bench, the hardware keys held inline gave 3,870–4,004 MB/s, and the same tree
with them boxed as before gave 3,220–3,245 MB/s (a separate run), so inline is kept. The
chained row is what KCP's CFB does: each block waits for the previous one, so it measures the
AES latency, and the two implementations are at parity (1.00–1.01×). That is the number the row
closes on.

Tests: `compat` compares PBKDF2 for SHA-224, SHA-384, SHA-512 and MD5 (rounds 1, 2 and 5,
output lengths up to 150 bytes, keys longer than a block among them) and HMAC for those hashes
with RustCrypto. SHA-1 and SHA-256 were already covered, including kcp-go's 1472-byte table.
Both paths run, the hardware one and `AKIO_CRYPTO_PORTABLE=1`. The unit tests keep RFC 6070
(PBKDF2-SHA1), RFC 4231 (HMAC-SHA2) and RFC 1321 (MD5). `kernel_matches_portable` compares the
SHA-512 AVX2 kernel with the portable compression on 1 to 9 random blocks (gpu51 runs the
kernel). `unsafe-review.md` lists the new kernel in `hash::hw`.

With this the row is closed. Every item is at or ahead of the reference, or has its reason
recorded above.
