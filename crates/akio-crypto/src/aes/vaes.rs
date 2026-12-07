//! AES-CTR on VAES with AVX-512 (x86_64): sixteen blocks per loop iteration in four 512-bit
//! vectors of four blocks each, every round key broadcast into its own register once per call.
//! The counter is kept byte-reversed in each 128-bit lane, so the last four bytes of the block
//! count in the lane's low 32 bits (GCM's `inc32`: one `vpaddd` per vector, wrapping), and
//! `vpshufb` turns each lane back into a counter block. Whole 256-byte groups only; the caller
//! runs the rest on 128-bit AES-NI.
//!
//! The VAES and AVX-512 target features and intrinsics are not stable at the MSRV (1.86), so
//! the kernel is one `asm!` block with fixed registers (`clobber_abi("C")` declares every
//! vector and mask register clobbered), entered only after `cpu::cpu_has(Feature::Vaes)` and
//! `cpu::cpu_has(Feature::Avx512)` (CPUID, with the OS saving the YMM, ZMM and opmask state in
//! XCR0). AES instructions take constant time; nothing depends on the data or the key.
//!
//! Registers: zmm0-3 the states, zmm14 the byte reversal, zmm15 the step of four blocks,
//! zmm16 round key 0, zmm17-30 the other round keys aligned so that the last one is always
//! zmm30 (`k_R` in zmm30, `k_{R-j}` in zmm`30-j`), zmm31 the next four counters. GPR operands:
//! `rk` the round keys, `r` the round count, `c` the constants, `ctr` the counter block, rdi
//! the data (in place), rcx the groups left, rax the last round key.

#![allow(unsafe_code)]

/// Bytes per loop iteration: sixteen blocks.
pub(super) const CHUNK: usize = 256;

/// The kernel's constants at fixed offsets: `BSWAP` (0, reverses the bytes of each 128-bit
/// lane), `LANES` (64, lane `i` holds `i` in its low 32 bits: the counter offsets of one vector)
/// and `INC` (128, 4 in the low 32 bits of each lane: the step from one vector to the next).
#[repr(C, align(64))]
struct Consts {
    bswap: [u8; 64],
    lanes: [u32; 16],
    inc: [u32; 16],
}

const fn consts() -> Consts {
    let mut c = Consts {
        bswap: [0; 64],
        lanes: [0; 16],
        inc: [0; 16],
    };
    let mut i = 0;
    while i < 64 {
        c.bswap[i] = 15 - (i % 16) as u8;
        i += 1;
    }
    let mut l = 0;
    while l < 4 {
        c.lanes[4 * l] = l as u32;
        c.inc[4 * l] = 4;
        l += 1;
    }
    c
}

static CONSTS: Consts = consts();

const _: () = {
    assert!(core::mem::offset_of!(Consts, lanes) == 64);
    assert!(core::mem::offset_of!(Consts, inc) == 128);
};

/// One AES round with round key register `k` on the four states.
macro_rules! round4 {
    ($k:literal) => {
        concat!(
            "vaesenc zmm0, zmm0, zmm",
            $k,
            "\n",
            "vaesenc zmm1, zmm1, zmm",
            $k,
            "\n",
            "vaesenc zmm2, zmm2, zmm",
            $k,
            "\n",
            "vaesenc zmm3, zmm3, zmm",
            $k,
            "\n",
        )
    };
}

/// XORs the 256 bytes at `data` with the CTR keystream of the counter block `ctr` (32-bit
/// big-endian counter in the last four bytes, wrapping) times `groups`, in place, with the
/// AES round keys `rk` (`rounds` is 10, 12 or 14). The caller advances the counter by
/// `16 * groups` blocks.
///
/// # Safety
///
/// The CPU must support AES-NI, VAES, AVX2 and AVX-512 F/BW/VL, and the OS must save the YMM,
/// ZMM and opmask state (`Feature::Vaes` and `Feature::Avx512` of `cpu.rs`); `data` is valid
/// for reading and writing `256 * groups` bytes; `groups >= 1`; `rounds` is 10, 12 or 14.
pub(super) unsafe fn ctr32(
    rk: &[[u8; 16]; 15],
    rounds: usize,
    ctr: &[u8; 16],
    data: *mut u8,
    groups: usize,
) {
    debug_assert!(matches!(rounds, 10 | 12 | 14));
    debug_assert!(groups >= 1);
    // SAFETY: the caller guarantees the CPU and OS features and the memory range. The kernel
    // reads round keys 0 and `rounds - 13 ..= rounds` (only those >= 1 for 10 and 12 rounds;
    // `rounds <= 14`, so all lie in the 15-entry array), the 192 bytes of `CONSTS`, the 16 bytes
    // of `ctr`, and reads then writes `256 * groups` bytes at `data`, all unaligned. It uses no
    // stack and clobbers only registers declared here (every vector and mask register through
    // `clobber_abi("C")`, the flags), ending with `vzeroupper`.
    unsafe {
        core::arch::asm!(
            // Round keys: k0 in zmm16, k_R in zmm30 and down from there.
            "vbroadcasti32x4 zmm16, xmmword ptr [{rk}]",
            "mov rax, {r}",
            "shl rax, 4",
            "add rax, {rk}",
            "vbroadcasti32x4 zmm30, xmmword ptr [rax]",
            "vbroadcasti32x4 zmm29, xmmword ptr [rax - 16]",
            "vbroadcasti32x4 zmm28, xmmword ptr [rax - 32]",
            "vbroadcasti32x4 zmm27, xmmword ptr [rax - 48]",
            "vbroadcasti32x4 zmm26, xmmword ptr [rax - 64]",
            "vbroadcasti32x4 zmm25, xmmword ptr [rax - 80]",
            "vbroadcasti32x4 zmm24, xmmword ptr [rax - 96]",
            "vbroadcasti32x4 zmm23, xmmword ptr [rax - 112]",
            "vbroadcasti32x4 zmm22, xmmword ptr [rax - 128]",
            "vbroadcasti32x4 zmm21, xmmword ptr [rax - 144]",
            "cmp {r}, 12",
            "jb 3f",
            "vbroadcasti32x4 zmm20, xmmword ptr [rax - 160]",
            "vbroadcasti32x4 zmm19, xmmword ptr [rax - 176]",
            "je 3f",
            "vbroadcasti32x4 zmm18, xmmword ptr [rax - 192]",
            "vbroadcasti32x4 zmm17, xmmword ptr [rax - 208]",
            "3:",
            // The counters of lanes 0-3, byte-reversed, and the constants.
            "vmovdqu64 zmm14, zmmword ptr [{c}]",
            "vmovdqu64 zmm15, zmmword ptr [{c} + 128]",
            "vbroadcasti32x4 zmm31, xmmword ptr [{ctr}]",
            "vpshufb zmm31, zmm31, zmm14",
            "vpaddd zmm31, zmm31, zmmword ptr [{c} + 64]",
            "2:",
            "vpshufb zmm0, zmm31, zmm14",
            "vpaddd zmm31, zmm31, zmm15",
            "vpshufb zmm1, zmm31, zmm14",
            "vpaddd zmm31, zmm31, zmm15",
            "vpshufb zmm2, zmm31, zmm14",
            "vpaddd zmm31, zmm31, zmm15",
            "vpshufb zmm3, zmm31, zmm14",
            "vpaddd zmm31, zmm31, zmm15",
            "vpxord zmm0, zmm0, zmm16",
            "vpxord zmm1, zmm1, zmm16",
            "vpxord zmm2, zmm2, zmm16",
            "vpxord zmm3, zmm3, zmm16",
            "cmp {r}, 12",
            "jb 5f",
            "je 4f",
            round4!("17"),
            round4!("18"),
            "4:",
            round4!("19"),
            round4!("20"),
            "5:",
            round4!("21"),
            round4!("22"),
            round4!("23"),
            round4!("24"),
            round4!("25"),
            round4!("26"),
            round4!("27"),
            round4!("28"),
            round4!("29"),
            "vaesenclast zmm0, zmm0, zmm30",
            "vaesenclast zmm1, zmm1, zmm30",
            "vaesenclast zmm2, zmm2, zmm30",
            "vaesenclast zmm3, zmm3, zmm30",
            "vpxord zmm0, zmm0, zmmword ptr [rdi]",
            "vpxord zmm1, zmm1, zmmword ptr [rdi + 64]",
            "vpxord zmm2, zmm2, zmmword ptr [rdi + 128]",
            "vpxord zmm3, zmm3, zmmword ptr [rdi + 192]",
            "vmovdqu64 zmmword ptr [rdi], zmm0",
            "vmovdqu64 zmmword ptr [rdi + 64], zmm1",
            "vmovdqu64 zmmword ptr [rdi + 128], zmm2",
            "vmovdqu64 zmmword ptr [rdi + 192], zmm3",
            "add rdi, 256",
            "dec rcx",
            "jnz 2b",
            "vzeroupper",
            rk = in(reg) rk.as_ptr(),
            r = in(reg) rounds,
            c = in(reg) &raw const CONSTS,
            ctr = in(reg) ctr.as_ptr(),
            inout("rdi") data => _,
            inout("rcx") groups => _,
            out("rax") _,
            clobber_abi("C"),
            options(nostack),
        );
    }
}
