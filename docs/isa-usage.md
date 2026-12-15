# ISA usage

Which AArch64 extensions and system registers the native code of the
[AOSP build](system-image.md#the-aosp-build) uses, what Apple chips and
Darwin allow, and what that means for the CPU features Anzu advertises, the
[loader](loader.md)'s rewriting and the interpreter.

`tools/isa-scan.py` produces the counts: it disassembles every arm64 ELF file
of an unpacked image (`tools/fetch-system-image.py --apex all`) with
llvm-objdump, maps mnemonics to extensions, and names the functions that use
each one. `experiments/sysreg-probe` runs the same instructions on a host. The [`isa`](../.github/workflows/isa.yml) workflow runs the scanner over the pinned AOSP image in CI and checks the report against `tools/isa-expect.json` with `tools/isa-check.py`.

## What the image uses

Build 17174557, with every APEX: 2,620 arm64 ELF files, 134 million
instructions. Nothing outside Armv8.0, FP, AdvSIMD and exclusives runs
without a check first: every larger extension is behind `getauxval` (HWCAP
and HWCAP2), an ifunc resolver, compiler-rt's function multi-versioning, or
`chkfeat`.

| Extension | Files | Where | Gate |
| --- | ---: | --- | --- |
| PAuth hint forms (`paciasp`, `autiasp`) | 1,249 | everywhere | none needed: NOPs without keys |
| BTI | 1,422 | everywhere | none needed: NOPs; `PROT_BTI` only with HWCAP2_BTI |
| LSE atomics | 963 | outline-atomic helpers `__aarch64_*` | HWCAP_ATOMICS |
| CRC32 | 9 | zlib, `linker64`, scudo, zlib-rs | HWCAP_CRC32; ART's boot image needs it |
| AES, PMULL, SHA1, SHA2 | ~20 | BoringSSL, liblzma | HWCAP |
| SHA3 (`eor3`), SHA512 | ~10 | BoringSSL | HWCAP |
| DotProd | 17 | libaom, libvpx, libyuv, tflite | HWCAP_ASIMDDP |
| I8MM | 12 | libaom, libvpx, dav1d, libyuv | HWCAP2_I8MM |
| SVE, SVE2 | 4 | libjxl, AV1 encoder and decoder, libvpx | HWCAP_SVE, HWCAP2_SVE2 |
| MTE | 27 | scudo, bionic `setjmp`/`longjmp`, `linker64`, libunwind | HWCAP2_MTE and the process's tagging mode |
| SME | 9 | compiler-rt's SME ABI routines in bionic and `linker64` | FMV feature bit (from HWCAP2_SME) |
| MOPS | 9 | bionic `memcpy`/`memset` | HWCAP2_MOPS |
| GCS, CHK, PAuth_LR | 2 | libunwind | `chkfeat` |

FP16, RCPC, BF16, CSSC, HBC, the non-hint PAuth forms (`retaa`, `ldraa`),
FCMA, LUT and CPA do not appear in code. The boot image's oat header records
the instruction-set features ART compiled it for: only CRC and the
Cortex-A53 workaround, so compiled framework code uses exclusives, not LSE.

## System registers

| Register | Readers | On Darwin |
| --- | --- | --- |
| `TPIDR_EL0` | every thread-local access | not preserved; rewritten ([thread pointer](thread-pointer.md)) |
| `CTR_EL0` | bionic `sysconf` cache sizes, `__clear_cache` (libartbase, compiler-rt) | `SIGILL` |
| `MIDR_EL1` | bionic ifunc resolvers (CPU-specific `memcpy`) | `SIGILL`; read only with HWCAP_CPUID |
| `ID_AA64*` | compiler-rt FMV resolver in vendor libraries | `SIGILL`; read only with HWCAP_CPUID |
| `TPIDR2_EL0`, `SVCR` | compiler-rt SME routines | `SIGILL` without SME; with SME the register is Anzu's |
| `TCO` | `android_unsafe_frame_pointer_chase`, scudo | `SIGILL` without MTE; works on M5 (reads 0) |
| `GCSPR_EL0` | libunwind | `SIGILL`; read only after `chkfeat` |
| `DCZID_EL0`, `dc zva` | `memset`, scudo | works: 64-byte blocks |
| `CNTVCT_EL0`, `CNTFRQ_EL0` | ART tracing and timestamps, BoringSSL | works: 24 MHz |
| `dc cvau`, `ic ivau` | `__clear_cache` | works |
| `NZCV`, `FPCR`, `FPSR` | everywhere | works |

## Apple chips

Darwin reports the features in `sysctl hw.optional.arm`. No Apple chip has
SVE, MOPS, GCS or the SM3/SM4 instructions. Darwin disables the PAuth keys in
arm64 (not arm64e) processes, so `pacia` leaves its operand unchanged.

| Chip | Adds |
| --- | --- |
| A14, M1 | Armv8.4 base: LSE, LSE2, CRC32, AES, SHA1/2/3/512, RDM, DotProd, FP16, FHM, LRCPC, LRCPC2, FlagM, FlagM2, FRINTTS, JSCVT, FCMA, SB, DPB, DPB2 |
| A15, M2; A16, M3; A17 | Armv8.6: BTI, BF16, I8MM |
| A18, M4 | SME, SME2 (no SVE) |
| A19, M5 | MTE, CSSC, HBC, WFxT, SME2p1 |

## Contracts

- **Advertised features** are host ∩ interpreter, so code that runs in the
  interpreter after a fault or on a device without a translation sees the
  same CPU. By default Anzu never advertises HWCAP_CPUID, SVE, SVE2, SME,
  MTE, MOPS, GCS or BTI, whatever the host has: SME code would take over
  Anzu's `TPIDR2_EL0`, MTE and GCS need kernel support Darwin does not give
  arm64 processes, and BTI would ask for `PROT_BTI`. It always advertises
  CRC32, which the boot image needs, and LSE, which keeps outline atomics off
  exclusives. A per-app CPU feature profile ([roadmap](roadmap.md#later))
  selects `conservative` (Armv8.0 plus the always-advertised CRC32 and LSE),
  `default` (host ∩ interpreter),
  `aggressive` (full host) or custom `+`/`-` adjustments per process (or via
  `anzu run --cpu-profile`), while keeping the contract's never-advertised
  features off.
- **The loader rewrites** every `mrs` of `CTR_EL0` into a load of the value
  the runtime computes, because the read faults on Darwin and is not gated.
  It also rewrites reads of `MIDR_EL1`, `MPIDR_EL1`, `REVIDR_EL1` and the
  `ID_AA64*` registers, which are dead code while HWCAP_CPUID is off, into the
  values of the advertised CPU, and `mrs`/`msr` of `TPIDR2_EL0`, `SVCR` and
  `TCO` into what the advertised features say (zero for a CPU without SME or
  MTE), because these registers fault on some hosts and on others are the
  host's own state. `CNTVCT_EL0`, `CNTFRQ_EL0`, `DCZID_EL0` and cache maintenance stay
  as they are.
- **The interpreter** implements Armv8.0 with FP, AdvSIMD, exclusives and
  the hint space as NOPs (PAuth hints, BTI) for code without a gate, CRC32
  for compiled boot-image code, and every extension the advertised set
  names. It treats PAuth instructions as the host does: identity while the
  keys are off. It reads `CNTFRQ_EL0`, `CNTVCT_EL0` and, with ECV,
  `CNTVCTSS_EL0` from the host's counter, so interpreted and native
  timestamps agree.

## Measured on

`experiments/sysreg-probe` results that the tables above rely on:

| Host | System | Differs from the tables |
| --- | --- | --- |
| Apple M1, virtual (CI runners) | macOS 15, 26, 27 | `TCO` faults; no BTI, BF16, I8MM |
| Apple M5 Pro | macOS 27.2 | `TCO` works; SME2p1 (512-bit streaming vectors), MTE, CSSC, HBC, WFxT present; no SSBS (`hw.optional.arm.FEAT_SSBS` is 0, `msr ssbs` and `mrs` of `SSBS` fault) |

On both, the ID registers, `CTR_EL0`, `GCSPR_EL0`, `RNDR`, SVE, MOPS and SM4
fault, `DCZID_EL0` gives 64-byte blocks, `CNTFRQ_EL0` is 24 MHz, and `pacia`
leaves its operand unchanged.
