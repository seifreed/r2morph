<p align="center">
  <img src="https://img.shields.io/badge/r2morph-Binary%20Transformation-blue?style=for-the-badge" alt="r2morph">
</p>

<h1 align="center">r2morph</h1>

<p align="center">
  <strong>Metamorphic mutation engine with structured validation and reporting</strong>
</p>

<p align="center">
  <a href="https://pypi.org/project/r2morph/"><img src="https://img.shields.io/pypi/v/r2morph?style=flat-square&logo=pypi&logoColor=white" alt="PyPI Version"></a>
  <a href="https://pypi.org/project/r2morph/"><img src="https://img.shields.io/pypi/pyversions/r2morph?style=flat-square&logo=python&logoColor=white" alt="Python Versions"></a>
  <a href="https://github.com/seifreed/r2morph/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="License"></a>
  <a href="https://github.com/seifreed/r2morph/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/seifreed/r2morph/ci.yml?style=flat-square&logo=github&label=CI" alt="CI Status"></a>
  <a href="https://codecov.io/gh/seifreed/r2morph"><img src="https://img.shields.io/codecov/c/github/seifreed/r2morph?style=flat-square" alt="Coverage"></a>
</p>

<p align="center">
  <a href="https://github.com/seifreed/r2morph/stargazers"><img src="https://img.shields.io/github/stars/seifreed/r2morph?style=flat-square" alt="GitHub Stars"></a>
  <a href="https://github.com/seifreed/r2morph/issues"><img src="https://img.shields.io/github/issues/seifreed/r2morph?style=flat-square" alt="GitHub Issues"></a>
  <a href="https://buymeacoffee.com/seifreed"><img src="https://img.shields.io/badge/Buy%20Me%20a%20Coffee-support-yellow?style=flat-square&logo=buy-me-a-coffee&logoColor=white" alt="Buy Me a Coffee"></a>
</p>

---

## Overview

**r2morph** is a metamorphic mutation engine that applies tracked binary transformations with validation, rollback, and machine-readable reports. The `0.4.0-alpha.3` support contract is intentionally narrow: Linux ELF x86-64 is the official target. Other formats and architectures remain preview or experimental.

Recent cross-platform test fixes make bounded Mach-O and PE previews tolerate
radare2 reporting file offsets, RVAs, or preferred VAs where the image metadata
proves the mapping. Mach-O ARM32/A32 import obfuscation can recover a direct
verified `BL` when radare2 omits xrefs; the fallback validates `__text` and
`__stubs` against the file and radare2 and fails closed on ambiguous mappings.
Mach-O i386/x86-64 self-modifying-code previews normalize their test addresses,
and the PE ARM64 fixture explicitly registers its known leaf when radare2 does
not discover it. These changes improve bounded preview reliability and do not
expand the published format/architecture support contract or claim native ARM
execution.

Bounded Unicorn parity checks also compare the original and mutated observable
state across all 16 ARM NZCV states for Mach-O ARM32/A32 and PE ARMNT Thumb
previews, and across selected independent x86 EFLAGS states for Mach-O i386
previews. String obfuscation checks cover reversible data transformation and
terminator preservation where fixture strings are unreferenced. This evidence
is specific to the pinned fixtures and modeled functions; it does not close
the cross-platform parity gate or establish native execution or general format
support.

Dedicated differential jobs now require these bounded cases in their JUnit
reports on macOS ARM64, macOS Intel, and Windows PE runners. The workflow
contract is tested locally; each host run still has to pass before its remote
evidence is accepted.
The Windows ARM64 native smoke installs Unicorn because collecting its PE
string test module also loads the ARMNT Thumb emulation helpers.
The Windows ARM64 PE differential job also installs LIEF explicitly: its
relocation, unwind, and import-table checks require the optional PE parser;
without it those transformations fail closed and the evidence tests cannot
exercise their intended mutation paths. The job on exact-main run
[`47969551704`](https://github.com/seifreed/r2morph/actions/runs/47969551704)
passed all 17 selected cases with zero failures, errors, or skips, including
block reordering, code mobility, function outlining, and self-modifying code.
This verifies the bounded Windows ARM64 fixtures. In follow-up exact-main run
[`47971281369`](https://github.com/seifreed/r2morph/actions/runs/47971281369),
the 123 selected Windows PE tests passed, including x86 instruction expansion;
its evidence validator found one required x86-64 substitution test missing from
the workflow selection. The exact-main rerun [`47972303156`](https://github.com/seifreed/r2morph/actions/runs/47972303156)
again passed the 123 selected tests, but showed that pytest's `-k` filter
excluded the case even though its node ID was listed. The filter and its
workflow contract now require the case by both node ID and keyword; a new
exact-main run is required before the platform aggregate can close.
In run [`47973678921`](https://github.com/seifreed/r2morph/actions/runs/47973678921),
the corrected smoke reported 124 cases with zero failures, errors, or skips
and all required names present. Its validator still rejected the report because
it compared that changing total with a stale list of 73 names. The validator
now checks each required case without imposing a fixed total; another exact-main
run [`47974564937`](https://github.com/seifreed/r2morph/actions/runs/47974564937)
passed the Windows PE smoke and its evidence validator. The archived JUnit has
124 cases with zero failures, errors, or skips. All eight platform jobs in
[`47974564937`](https://github.com/seifreed/r2morph/actions/runs/47974564937)
completed; its aggregate job is still queued in GitHub Actions. The official
local aggregator reproduced the eight-report summary archived in
[`docs/platform-evidence-summary-47974564937.json`](docs/platform-evidence-summary-47974564937.json).
The x86 `InstructionExpansion` rule rewrites `shl reg, 1` to `add reg, reg`,
which fits the two-byte x86 encoding and preserves the defined arithmetic flags.
Unsupported `imul` rewrites remain excluded because their CF/OF results differ.
The eight-group platform aggregate now uses `scripts/platform_evidence.py` as the
required-case source for each runner report and rejects missing cases.
Its workflow contract also resolves every explicitly selected pytest node ID
against the test source, so stale selectors fail before they can produce empty
or incomplete platform evidence. ELF ARM64 runs the complete import-obfuscation
and AArch64 virtualization test modules required by that evidence contract.
The Mach-O ARM64 StackStrings fixture accepts both radare2 RVA and preferred-VA
instruction pointers without applying the image base twice.
The 1.0 readiness criterion uses the bounded eight-group smoke scope: all
required per-pass JUnit cases must pass on the exact measured source SHA. This
does not claim parity for every binary or general production support. The
readiness gate is complete for this bounded scope using exact-main run
[`47974564937`](https://github.com/seifreed/r2morph/actions/runs/47974564937),
whose eight reports contain 583 cases with zero failures, errors, or skips.

Exact-main CI run
[`47978667151`](https://github.com/seifreed/r2morph/actions/runs/47978667151)
passed all 24 jobs on commit `51d4f097`, including Python 3.12–3.15 on Linux,
Windows, macOS ARM, and macOS Intel. The run covered unit and integration
tests, product and installed-wheel smokes, lint, mypy, and property/fuzz
validation. Python 3.15 passed in all four CI environments; this confirms the
published readiness changes without widening their bounded support claims.

Additional bounded ELF previews cover `BlockReordering`, `OpaquePredicates`,
`CodeMobility`, `FunctionOutlining`, and `APIHashing` on static ELF32 ARM/A32,
plus `CodeMobility`, `ShortJumpPatching`, `FunctionOutlining`, and `APIHashing`
on static ELF64 AArch64. Their compiled fixtures use Unicorn to compare the
modeled machine state and verify rejection or rollback paths. These previews do
not claim native ARM execution or general ELF parity. ELF API-hashing fixtures
intercept at the PLT entry to check import arguments and the hash marker; they
do not implement a dynamic loader or prove symbol resolution.
The ELF64 AArch64 `CodeMobility` fixture accepts any selected cave within its
reserved zero-filled `.text` range and verifies that the mutation stays inside
the function and cave; it does not depend on a linker-specific cave offset.

ELF32 ARM/A32 `CodeMobility` accepts only little-endian static `ET_EXEC` images
with one unambiguous executable `.text` mapping. It moves one terminal
register-only A32 block into a verified zero-filled `.text` cave and rejects
relocations, unwind metadata, dynamic loading, page aliases, function/symbol/
entry-point ownership, and incoming references. Unicorn checks the modeled
register, flag, stack, and return state. Native ARM execution and broader ELF
parity are not claimed.

ELF32 ARM/A32 `APIHashing` accepts only verified `R_ARM_JUMP_SLOT` imports in
little-endian `ET_EXEC` images. It hashes verified direct calls through those
PLT entries, rejects PIE and unsupported relocation/call forms, and restores
partial writes transactionally. Unicorn intercepts the PLT target and checks
arguments, return values, and the hash marker; dynamic linker resolution is
not simulated. The ELF path derives radare2's relative or preferred-VA domain
from the load mapping; the Mach-O path accepts verified import stubs reported
by file offset, RVA, or preferred VA.
Mach-O ARM32/A32 ignores import xrefs explicitly marked non-executable and
continues to require every executable reference to decode as a verified direct
`BL` to that import stub.

ELF32 ARM/A32 `FunctionOutlining` moves only complete leaf functions made of
register-only A32 instructions ending in `BX LR`. It requires static
little-endian `ET_EXEC`, rejects relocations, unwind records, dynamic loading,
page aliases, incoming references, and caves owned by another function, symbol,
or entry point. Unicorn compares full modeled registers, CPSR, return address,
and stack for 80 input/flag combinations. Native ARM execution is not claimed.

`DataFlowMutation` has a bounded native Mach-O ARM64 preview on Apple Silicon.
It substitutes dead destinations only in branch-free leaf functions, limits
substitutions to Darwin caller-saved registers, and rejects other formats,
branches, calls, and system-service boundaries. The native fixture checks
ad-hoc signing and matching program output; it does not establish ELF/PE ARM64
support or general ARM64 liveness coverage.

`ControlFlowFlattening` has a bounded ELF AArch64 experimental strategy for
aligned NOP sleds: it inserts a branch over unreachable register-writing
instructions. A compiled function fixture preserves results for two inputs
under Unicorn. This does not claim general ARM64 control-flow flattening or
native AArch64 process execution.

`CodeMobility` has a bounded PE32+ AArch64 emulation preview. It moves one
terminal register-only block of 4–256 bytes within file-backed executable
`.text` using an in-range `B` branch. Relocations, unwind metadata, unsupported
instructions, and inbound references into the moved region are rejected. The
fixture compares full emulated state for 112 input/flag combinations; this
does not claim native Windows ARM64 execution or repair PE layout metadata.

ELF64 AArch64 `CodeVirtualization` has an experimental static `ET_EXEC` preview
for a bounded register-only leaf prefix. It rejects dynamic loading,
relocations, unwind metadata, owned or referenced caves, and exact or
page-rounded aliases of `.text`. Unicorn checks the VM result, preserved
fall-through behavior, partial-write rollback, and rejection paths. This does
not claim native AArch64 process execution or general ELF virtualization.

The PE ARMNT Thumb preview moves only a register-only 16-bit return block
ending in `bx lr` to an unreferenced `.text` NOP cave. It requires a relocation-
free PE32 image without unwind metadata or DLL characteristics, plus an in-range
Thumb branch. Unicorn compares GPR, SP, LR, PC, CPSR, and stack over 64
input/flag combinations. Native Windows ARM32 execution is not claimed.
The preview detects whether radare2 exposes `.text` as an RVA or preferred-base
VA and uses that coordinate system consistently for reads, writes, validation,
and rollback; mutation records remain normalized to RVAs.

PE address handling accepts the RVA and absolute-VA conventions used by
radare2 across versions. The ARMNT integration suite passes with radare2 6.2.2
on Linux and 6.2.6 on macOS.

The Mach-O AArch64 preview is limited to relocatable objects. It moves one
terminal register-only block into a zero-filled `__text` cave and rejects
relocations, unwind sections, and inbound references. Unicorn compares all
general and vector registers, FP and condition state, stack, and PC over 20
input/flag combinations. It does not claim executable Mach-O support.

`FunctionOutlining` has a bounded PE32+ AArch64 emulation preview for
register-only functions with a proven zero-filled `.text` cave and in-range
branches. Relocations, unwind metadata, unsupported instructions, and inbound
references to the moved interior are rejected. The fixture compares complete
emulated state over 112 input/flag combinations; no native Windows ARM64
execution or PE metadata repair is claimed.

The PE ARMNT Thumb preview moves only a single `MOVS` immediate from a later
basic block into an unreferenced zero-filled `.text` cave using short Thumb
branches. It rejects relocations, unwind metadata, unsupported instructions,
and cave references; Unicorn compares GPR, SP, LR, PC, CPSR, and stack across
64 input/flag states. This does not claim native Windows ARM32 execution.

The Mach-O AArch64 preview accepts only relocatable objects with no relocations
or unwind sections. It moves a bounded register-only code prefix to a zero
cave in executable `__text` and rejects incoming references. Unicorn compares
integer and vector registers, FP and condition state, stack, and PC for 112
input/flag combinations. LIEF is required to verify relocations; missing LIEF
causes the object to be rejected. This does not claim executable Mach-O support.

`AntiDisassembly` has a bounded PE32+ AArch64 emulation preview for an exact
pair of NOPs in executable `.text`: it replaces them with a branch over an
unreachable `RET`. The fixture compares GPR, SP, LR, PC, NZCV, and stack state
for 64 input/flag combinations. Incompatible bytes or an xref into the decoy
are rejected; no native Windows ARM64 execution is claimed.

`PolymorphicEngine` has an experimental Mach-O AArch64 profile that enables
only `PatternSubstitution`. Its test requires a real mutation within `__text`,
reopens the Mach-O image, and compares general registers, SP, NZCV, PC, and
stack under Unicorn. An unsupported rewrite leaves the image byte-identical;
this evidence does not validate the default multi-stage profile or claim
native ARM64 execution.

The PE AArch64 PolymorphicEngine profile also enables only
`PatternSubstitution`. Its pinned PE32+ fixture makes one four-byte rewrite,
reopens the image, and compares GPR, SP, NZCV, PC, and stack under Unicorn
across four inputs. Unsupported patterns are rejected without writes. The
default multi-stage pipeline and native Windows execution are not covered.

ELF32 ARM/A32 and ELF64 AArch64 `PolymorphicEngine` previews use a pattern-only
profile. The ARM32 fixture is an `ET_REL` object; the AArch64 fixture is an
`ET_EXEC`, but Unicorn runs only the isolated function in both cases. Tests
compare modeled integer registers, stack, PC, and flags. These results do not
cover an ELF loader, the default multi-stage profile, or native ARM execution.
Their two focused tests pass under Python 3.14.10 and 3.15.2.

The bounded ELF64 AArch64 CodeVirtualization preview passes 15 focused tests on
Python 3.14.10 and 3.15.2; its fixture checks modeled function state, text-page
aliases, rejected layouts, and rollback under Unicorn.

Generated AArch64 CodeVirtualization target-contract tests also build PE32+ and
PIE Mach-O fixtures when `clang`, `ld64.lld`, `lld-link`, and radare2 are
available. They check candidate discovery, cave references, rollback, and
modeled execution under Unicorn; they do not claim native PE or Mach-O ARM64
execution. For PE32+, section mappings are checked against the header's
ImageBase and RVA, then retained in radare2's verified address domain. This
keeps entry points, caves, and base-relocation sites consistent whether
radare2 reports RVAs with a zero base or preferred VAs with the PE ImageBase.
Other or inconsistent address biases fail closed. Rejected-image assertions
include radare2 architecture, section, function, xref, and entry-byte
diagnostics to help compare analyzer builds.

`ImportObfuscation × ELF32 ARM/A32` accepts only fixed-address little-endian
`ET_EXEC` images with verified `R_ARM_JUMP_SLOT` calls and guarded `.text` NOP
caves. Its Unicorn fixture intercepts the PLT; it does not demonstrate runtime
loader resolution or native ARM execution. Eight focused cases pass on Python
3.14.10 and 3.15.2, including unsupported-layout rejection and partial-write
rollback.

`SelfModifyingCode × ELF64 AArch64` and `× ELF32 ARM/A32` have bounded static
`ET_EXEC` previews. AArch64 accepts page-local straight-line leaf bodies;
ARM32 accepts EABI v5 A32 leaf bodies with page-owned, readable code and cave
ranges. Zero-sized ARM mapping labels do not claim cave bytes; nonempty symbol
and function ranges still block overlapping caves. Callers must opt in with
`single_threaded_initialization=True` and run
the first invocation before other threads can execute code on the affected
pages. Unicorn models permission changes and checks the cache-maintenance
requests; ARM32 cacheflush effects are not reproduced by Unicorn. Tests compare
decrypted execution state and exercise rejection/rollback paths. These fixtures
do not establish native kernel behavior, Thumb support, PIE/dynamic ELF support,
or general ARM support. The combined 20 focused tests pass on Python 3.14.10 and
3.15.2. Example: `SelfModifyingCodePass({"single_threaded_initialization": True})`.
The differential workflow additionally executes the transformed AArch64 fixture
on a Linux ARM64 runner, comparing its exit status and standard streams with the
original. ARM32 runtime evidence remains Unicorn-based: QEMU user-mode does not
provide the `cacheflush` behavior required by this transformation. Neither path
establishes general ELF/ARM parity.

`SelfModifyingCode` has a bounded PE ARMNT Thumb emulation preview for fixed
PE32 images with verified `KERNEL32!VirtualProtect` IAT, stripped relocations,
and a supported Thumb leaf. The stub decrypts, executes, restores original
bytes and RX protection, and preserves tested register, stack, and CPSR state.
Unicorn hooks `VirtualProtect`; this evidence does not establish native Windows
ARM32 execution.

`SelfModifyingCode × PE32+ × AArch64` has a bounded Unicorn preview for a
page-local, register-only leaf with verified `KERNEL32!VirtualProtect` and
`FlushInstructionCache` imports. The address bias used by radare2 must agree
with the PE section RVAs; this permits a verified analysis rebase while keeping
the emitted stub position-independent. The fixture compares execution at the
preferred and a rebased image base, checks caller state and RX restoration, and
does not establish native Windows ARM64 execution.

Mach-O x86-64 `SelfModifyingCode` has an experimental fixed-image emulation
preview. It accepts only non-PIE 64-bit executables with an imported
`mprotect` stub; the pinned fixture verifies decrypt-and-execute behavior and
rejects PIE images or missing imports unchanged. Unicorn models the imported
call, verifies caller-saved GPR/XMM state, and does not establish native macOS
execution. The stub resolver accepts radare2's `__stubs` address as either an
image-relative offset or preferred VA and verifies that it lands inside the
executable stub section.

Mach-O i386 `SelfModifyingCode` has a bounded synthetic-metadata emulation
preview for fixed non-PIE executables. It requires a verified `_mprotect` stub
and RX `__TEXT`; Unicorn models the cdecl import and checks the RWX-to-RX
transition, restored bytes, and preserved registers/stack/flags. Failed
protection calls trap before control returns to the target. It does not claim
dyld binding or native macOS i386 execution. Its fixture accepts the import
address in either relative or preferred-VA form while checking the same
resolved stub.

Mach-O ARM64 `SelfModifyingCode` has a bounded `MH_EXECUTE` preview for
file-backed, page-local `__TEXT,__text` functions and verified
`mprotect`/`sys_icache_invalidate` stubs. Unicorn models both imports and runs
the PIE image at preferred and slid bases, checking restored code and caller
state. Stub resolution validates Mach-O `__stubs`, indirect symbols, and the
matching pointer entries directly. The evidence does not establish dyld
binding or native macOS execution.

Mach-O ARM32/A32 `SelfModifyingCode` has a bounded synthetic-import preview
for fixed `MH_EXECUTE` images with a file-backed, page-local `__text` leaf and
verified synthetic `mprotect` and cache-invalidation metadata. Unicorn hooks
both imports explicitly and checks the RWX-to-RX transition, restored code,
return value, registers, stack, and CPSR. Rejected loader/import contracts and
an injected write failure preserve the original file. This evidence does not
prove dyld binding or native ARM32 macOS execution.

`APIHashing` has a bounded PE32+ AArch64 emulation preview for direct `BL`
calls with a verified import thunk and guarded NOP cave. The fixture compares
the full ARM64 integer/vector, stack, and FP/flag state for 64 input/flag
combinations and checks rejection without writes. The stub carries the current
hash value convention, but the original import thunk still resolves the API;
this does not claim hidden-name runtime resolution or native Windows execution.

`ImportTableObfuscation` has a bounded native Mach-O AArch64 preview. It
rewrites only a direct `BL` whose target is verified, using a one-instruction
stub in `__text` that an adjacent branch skips. The fixture compares process
output and exit status after ad-hoc signing and rejects an unguarded cave
without changing the binary. This does not claim general import rewriting.

The PE32+ AArch64 preview recognizes only a verified `ADRP`/`LDR`/`BR` import
thunk and redirects one direct `BL` through a stub in a guarded executable
`.text` NOP cave. Unicorn compares full integer/vector, FP, flags, stack, and PC
state over 64 inputs/flag combinations. The stub returns to the original
thunk, which still resolves the API; this does not hide the import name or
claim native Windows ARM64 execution.

ELF64 AArch64 `ImportTableObfuscation` accepts only direct calls to verified
`R_AARCH64_JUMP_SLOT` imports in dynamic `ET_EXEC` images. It redirects the
calls through a guarded NOP run only when the cave is outside the ELF entry
point, defined symbols, analyzed functions, and incoming references. An
anonymous radare2 function is accepted only when it exactly covers the guard,
NOP run, and terminal `RET`. Unicorn intercepts the PLT to compare arguments
and process exit; it does not run an ELF loader or prove dynamic symbol
resolution.

`ShortJumpPatching` has a bounded PE32 ARMNT/Thumb preview for conditional
16-bit `B<cond>` branches. It widens a branch only when its decoded target
matches, no relocation applies, two adjacent NOP halfwords provide slack, and
no xref enters that slack. The fixture compares registers and CPSR under
Unicorn; no native Windows ARM32 execution is claimed.

The Mach-O ARM32 Thumb preview accepts only little-endian `MH_OBJECT` files
with Thumb-marked symbols in executable `__TEXT,__text` and no section
relocations. It widens a conditional branch only when its target is verified
and two adjacent NOP halfwords provide space; ARM-mode functions and malformed
or mixed-mode entries are left untouched. Unicorn compares full CPU/flag/stack
state over 48 input/flag combinations. Native ARM execution is not claimed.

`BlockReordering` has a bounded PE ARMNT Thumb emulation preview for contiguous
CFGs up to 256 bytes with verified internal 16-bit branches and register-only
instructions. Relocations, unwind sections, PC-relative instructions, and
other PE machines are rejected. Unicorn compares full registers, flags, stack,
and memory for four inputs across 16 flag states; native Windows ARM32 support
is not claimed.

`APIHashing` has a bounded PE ARMNT/Thumb emulation preview for direct `BL`
calls resolved through a verified import thunk. It uses an unreferenced
branch-guarded `.text` cave and preserves the imported call's register, stack,
link, and CPSR behavior in the fixture. The pass still loads its existing hash
identifier convention; this does not establish hidden-name runtime resolution
or native Windows ARM32 support.

`PatternSubstitution` reports exact format/architecture support cells: ELF
x86/x86-64, PE x86/x86-64, and Mach-O x86/x86-64/i386. Other combinations are
reported as unsupported instead of being inferred from separate format and
architecture lists. Its Mach-O i386 preview is object-only: a hash-pinned
fixture checks `and eax, 0` → `sub eax, eax` plus NOP padding, layout
preservation, radare2 reopen, and emulated registers/defined flags for five
inputs. It does not claim an executable Mach-O image or native i386 runtime.

`ShortJumpPatching` includes a bounded Mach-O i386 object/emulation preview for
the `jecxz` count-zero branch. Its hash-pinned fixture checks the local guard
and near-jump bytes, layout preservation, radare2 reopen, and emulated branch,
stack, and defined flags for three ECX values. It does not establish support
for other loop mnemonics or native i386 execution.

`DataFlowMutation` has an experimental Mach-O i386 object/emulation cell. A
hash-pinned fixture checks one dead-register substitution, unchanged object
layout, radare2 reopen, and matching EAX, ESP, and defined flags under Unicorn
for three inputs. This does not claim native i386 execution or broader
instruction coverage.

`OpaquePredicates` adds an experimental Mach-O i386 object/emulation cell. Its
hash-pinned fixture checks a deterministic always-false predicate with a
relocated block trampoline, unchanged object layout, radare2 reopen, and
matching emulated results, stack, and defined flags for three inputs. It does
not claim native i386 execution.

`StackStrings` adds an experimental Mach-O i386 object/emulation cell for a
direct cdecl `push`/`call` reference. Its hash-pinned fixture checks that the
public pass removes the literal, preserves EAX, ESP, and defined flags under
Unicorn, and keeps the Mach-O object layout intact. It does not claim native
i386 execution or broader call/reference coverage.

`BlockReordering` adds an experimental Mach-O i386 object/emulation cell. Its
hash-pinned fixture reorders four blocks in one function and checks radare2
reopen, unchanged object layout, and EAX, EDI, ESP, and defined flags under
Unicorn. It does not claim native i386 execution or broad binary coverage.

`FunctionOutlining` adds an experimental Mach-O i386 object/emulation cell.
Its hash-pinned fixture requires one chunk to move within the existing text
section and checks object integrity, radare2 reopen, and EAX, EDI, ESP, and
defined flags under Unicorn. It does not claim native execution or broad
function/ABI coverage.

`ControlFlowFlattening` adds an experimental Mach-O i386 object/emulation
cell. Its fixture transforms flag-dead NOP padding through the public pass and
checks object integrity, radare2 reopen, and EAX, ESP, and defined flags under
Unicorn. It does not claim native i386 execution or general CFF coverage.

`CodeMobility` adds an experimental Mach-O i386 object/emulation cell. Its
fixture moves one block to an executable cave, checks the changed trampoline,
object integrity and radare2 reopen, and preserves EAX, EDI, ESP, and defined
flags under Unicorn. It does not claim native execution or general cave
coverage.

`PolymorphicEngine` adds an experimental Mach-O i386 cell for a narrowly
configured profile that enables only `InstructionSubstitution`. Its test pins
the existing fixture and seed, requires one real substitution, reopens the
object, and compares EAX, ECX, EDX, EBP, ESP, and defined flags under Unicorn.
It does not validate the default multi-stage profile or general Mach-O support.

`AntiDisassembly` now declares eleven evidenced cells, including ELF AArch64 and PE ARMNT
Thumb preview. It replaces an exact NOP pair with a branch over an unreachable
`BX LR`; Unicorn compares registers, stack, flags, and return state for 64
input/flag combinations. The preview rejects non-NOP bytes and changes no PE
layout. Mach-O i386 and ARM32 remain object-only structural mutation previews.
ELF AArch64 replaces a verified pair of NOPs with a branch-over-RET decoy and
checks full emulated state; partial writes, validator rejection, and validator exceptions restore the
original bytes even without a checkpoint. These bounded cells make no native
ARM execution claim. The focused tests pass locally; exact-main CI is pending.

`BlockReordering` adds Mach-O i386 as a sixth evidenced cell, limited to
object-level mutation and emulation as described above.

`ControlFlowFlattening` now reports those same five evidence-backed cells; its
previous metadata default omitted the four non-ELF x86/x86-64 cases.

`OpaquePredicatePass` now reports the same evidence-backed targets instead of
inheriting the base pass's narrower ELF x86-64 default.

`DeadCodeInjection`, `InstructionSubstitution`, `NopInsertion`, and
`ShortJumpPatching` also expose runtime support cells aligned with the published
matrix. These metadata updates do not change the mutations themselves.

The contract test now checks all 22 mutation passes against the published
matrix across all 12 format/architecture combinations. It found and corrected
seven false-positive Mach-O i386 runtime declarations in `APIHashing`,
`CodeMobility`, `DataFlowMutation`, `FunctionOutlining`,
`ImportTableObfuscation`, `PolymorphicEngine`, and `StackStrings`. These passes
now report only runtime cells backed by matrix evidence; mutation behavior is
unchanged.
The bounded AntiDisassembly, PatternSubstitution, ShortJumpPatching,
DataFlowMutation, OpaquePredicates, StackStrings, BlockReordering,
FunctionOutlining, ControlFlowFlattening, and CodeMobility Mach-O i386 cells
and the substitution-only PolymorphicEngine cell, together with the bounded
PE x86-64 SelfModifyingCode preview, Mach-O ARM64 DataFlowMutation, and
DataFlowMutation ELF AArch64 leaf-function preview, native CFF Mach-O AArch64,
the bounded PatternSubstitution ELF AArch64 preview, DataFlowMutation PE
ARM64 emulation, StackStrings ELF AArch64, three bounded PE ARM64 previews,
two bounded Mach-O ARM64 string previews, and a PE ARMNT Thumb
PatternSubstitution preview, a bounded Mach-O ARM64 OpaquePredicates preview,
a Mach-O ARM32 A32 PatternSubstitution preview, a PE ARMNT Thumb
DataFlowMutation preview, PE ARM64 ShortJumpPatching, Mach-O ARM32 A32
OpaquePredicates, PE ARMNT Thumb StackStrings, Mach-O ARM32 A32 DataFlowMutation,
Mach-O AArch64 APIHashing, PE ARM64 BlockReordering, Mach-O ARM32 A32
StackStrings, Mach-O ARM64 ShortJumpPatching, PE ARMNT Thumb OpaquePredicates,
Mach-O ARM64 BlockReordering, PE ARMNT Thumb ControlFlowFlattening, PE ARM64
CodeMobility, Mach-O ARM64 AntiDisassembly, PE ARMNT Thumb ShortJumpPatching,
PE ARMNT Thumb APIHashing, PE ARM64 FunctionOutlining, and Mach-O ARM64
ImportTableObfuscation, PE ARMNT Thumb BlockReordering, PE ARM64 AntiDisassembly,
and the Mach-O ARM64 and PE ARM64 substitution-only PolymorphicEngine profiles,
Mach-O i386 SelfModifyingCode, and Mach-O ARM32 Thumb ShortJumpPatching,
Mach-O x86-64 SelfModifyingCode, Mach-O i386 APIHashing, PE ARMNT Thumb CodeMobility, PE ARMNT Thumb ImportObfuscation, PE ARM64 SelfModifyingCode, Mach-O ARM32 A32 CodeMobility, ImportObfuscation, BlockReordering, PolymorphicEngine, and APIHashing, Mach-O i386 ImportObfuscation, Mach-O ARM32 A32 FunctionOutlining, PE ARMNT Thumb FunctionOutlining, PE ARMNT Thumb SelfModifyingCode, PE ARM64 APIHashing, PE ARMNT Thumb PolymorphicEngine, Mach-O ARM32 A32 AntiDisassembly,
PE ARMNT Thumb AntiDisassembly, Mach-O ARM64 CodeMobility and FunctionOutlining,
PE ARM64 ImportTableObfuscation, Mach-O ARM64 SelfModifyingCode, and synthetic
Mach-O ARM32/A32 SelfModifyingCode and bounded CodeVirtualization previews for
Mach-O ARM32/A32 plus PE/Mach-O AArch64, followed by ELF ARM32/A32
ShortJumpPatching, CodeVirtualization, CodeMobility, APIHashing, and
FunctionOutlining, ELF AArch64 ImportObfuscation, and ELF ARM/A32 plus AArch64
PolymorphicEngine, ELF64 AArch64 CodeVirtualization, and ELF32 ARM/A32
ImportObfuscation, plus ELF AArch64/ARM SelfModifyingCode, bring the matrix to
242/242 (100%) evidenced non-official cells, with no `not-supported` cells.
This remains bounded per pass, format, architecture, fixture, and validation
mode; it does not establish parity across all targets or production support. Exact-main CI is
pending.
The latest ELF ARM32/A32 ShortJumpPatching and CodeVirtualization previews, plus
the Mach-O ARM32/A32 runtime-bias regression, pass 20 focused tests under
Python 3.14.10 and 3.15.2. This is emulated evidence and does not claim native ARM32
execution.

The ELF64 AArch64 ImportObfuscation preview passes seven focused cases under
Python 3.14.10 and 3.15.2, including PLT behavior, rejection of owned caves and
unsupported layouts, and partial-write rollback. The fixture emulates the
import stub and does not model runtime linker resolution.

`PatternSubstitution` adds an ELF ARM32 A32 preview for 32-bit functions: the
fixture rewrites `mov r4, #0` to `eor r4, r4, r4`, then Unicorn compares the
result and NZCV across all 16 flag states. Flag-setting, relocation-bearing,
and non-A32 cases are rejected. The ELF object layout remains unchanged; this does not claim native
ARM32 execution. ELF AArch64 `BlockReordering` now reorders only bounded,
relocation-free static `ET_EXEC` functions and restores partial writes. ELF32
ARM A32 `AntiDisassembly` accepts only verified NOP pairs and rejects Thumb,
loader metadata, relocations, unsafe load mappings, and write/validation failures.
That earlier update, together with the ELF x86-32 `CodeVirtualization`, ELF
AArch64 `AntiDisassembly`, and ELF ARM32 `StackStrings` previews, brought the
matrix to 221/242 evidenced non-official cells and 21 `not-supported` cells;
the current count is listed above.

`CodeVirtualization × ELF × x86-32` supports only fixed-image static ELF32 i386
functions made of `MOV EAX, imm32` operations and `RET`; it rejects dynamic
loaders, relocations, malformed `p_align`, unsupported layouts, and exact or
page-rounded `PT_LOAD` aliases of `.text`. `AntiDisassembly × ELF
× AArch64` replaces a verified pair of NOPs with a branch-over-RET decoy and
checks full emulated state. `StackStrings × ELF × ARM32` supports fixed,
relocation-free little-endian A32 literal-pool `r0`/`BL` references only when
the direct callee is fully decoded and uses the incoming LR only as a direct return target (it may not copy or save LR); EHABI/unwind
sections are rejected. Tests compare call results and register state and cover
rejection and rollback under Unicorn. The ELF test harness resolves the callee
hook against either RVA or preferred-VA addresses returned by radare2, so the
emulator observes the same function on different radare2 hosts.
These are bounded previews, not native execution or general format parity.

ELF32 ARM A32 adds bounded previews: `DataFlowMutation` only rewrites
liveness-proven MOV-only leaves ending in `BX LR`, while
`ControlFlowFlattening` only branches over unreachable instructions inside an
unreferenced `.text` NOP run in a little-endian `ET_EXEC`. Unicorn verifies
architectural-state equivalence; relocatable objects, other instruction modes,
and native ARM execution are outside the evidence. ELF AArch64
`OpaquePredicates` only replaces a verified relocation-free six-NOP sequence
at a block entry with no interior xrefs in little-endian `ET_EXEC`; Unicorn
checks architectural-state equivalence and the pass restores partial writes.
The matrix is now 224/242 (92.56%), with 18
non-official cells still unsupported.

`CodeVirtualization × PE × x86-64` now has a bounded Unicorn preview for a
fixed-base PE32+ image with relocations and unwind metadata absent. It requires
a straight-line non-entry function and a file-backed, executable, unreferenced
`.text` cave; images outside this profile are left unchanged. The bounded PE
and Mach-O x86-64 previews cover this format/architecture pair experimentally.

`CodeVirtualization × Mach-O × x86-64` adds a bounded Unicorn preview for a
fixed `MH_EXECUTE` image without PIE, code signatures, relocations, or unwind
sections. It requires a file-backed executable `__text` NOP cave after `RET`
with no incoming xrefs. Tests compare ABI observables, constrain writes, verify
rollback, and reject malformed images; native Mach-O execution is not claimed.

`CodeVirtualization × PE × x86` and `CodeVirtualization × Mach-O × x86` have
bounded IA-32 emulation previews. They accept only complete one-block functions
made of `MOV EAX, imm32` instructions followed by `RET`, in fixed-base PE32 or
non-PIE Mach-O images. Each image needs a file-backed executable cave with no
incoming references; unsupported forms are rejected before writes. Unicorn
checks the result, flags, stack, rollback, and unchanged bytes on injected
failures. This does not claim native Windows or macOS execution, general x86
virtualization, or support for other instruction forms. Cross-format fixture
tests derive the pinned entry address from the executable section's file offset
and radare2 address, rather than assuming one global PE, Mach-O, or ELF base.

`CodeVirtualization × PE × ARM` has a bounded Thumb emulation preview for a
complete one-block `MOVS r0,#imm8; NOP; BX LR` function in fixed-base ARMNT
PE32 images. The loader must have stripped relocations, an executable
file-backed `.text` NOP cave must have no incoming references, and the function
must have no references into the overwritten bytes. File access and branches
use RVA while runtime literals use the image VA, including the Thumb bit.
Unicorn checks behavior and rollback, including rejected post-install
validation. Other Thumb forms and native Windows ARM32 execution are not
claimed.

`CodeVirtualization × PE × AArch64` and `CodeVirtualization × Mach-O × AArch64`
have a bounded Unicorn preview for complete, entry-starting leaf functions
containing only supported W0 immediate operations and `RET X30`. The PE32+
image must be ARM64, dynamic-base, unsigned, and free of unwind metadata; its
relocations must not overlap the function or emitted code. The Mach-O image
must be PIE, unsigned, and free of unwind metadata; emitted instructions are
PC-relative and verified at preferred and slid bases. Both paths require
file-backed executable text, a verified cave without incoming xrefs, and
transactional installation with rollback on validation or write failure. PE
cave bounds and incoming xrefs are normalized against the parsed section, so
radare2 may report the same section as an RVA or preferred-base VA without
changing the file-backed and no-incoming-xref checks.
Unicorn compares result and ABI/flags state; this is not general AArch64
virtualization and does not claim native PE or Mach-O execution.
The macOS ARM64 smoke also checks the real Mach-O target's support envelope
and confirms the sample remains unchanged when it yields no eligible function.

`CodeVirtualization × Mach-O × ARM32/A32` has a bounded Unicorn preview for a
static, non-PIE ARMv7 `MH_EXECUTE` with a complete `MOV r0,#imm8; BX LR` leaf.
It requires file-backed executable `__text` and an unreferenced NOP cave;
unsupported load commands, relocations, overlapping segment mappings, PIE
images, partial functions, and unsafe caves are rejected before writes. The A32 VM preserves caller registers
and CPSR flags; tests cover semantic equivalence, write rollback, and
`MorphSession` validation rollback. This does not claim dynamic Mach-O loading,
dyld binding, or general ARM32 virtualization.
Its test harness derives entry/cave addresses from `__text`'s VA and file
offset; the companion `SelfModifyingCode` fixture uses radare2's analyzed target
address for reads and rollback injection while Unicorn still maps by file offset.

Two additional ELF32 ARM/A32 previews are available. `CodeVirtualization`
accepts only a complete static leaf with `MOV r0,#imm8; BX LR`, verifies the
ELF loader/text mapping, and rolls back failed installation. `ShortJumpPatching`
expands one verified conditional branch only when its in-range literal-pool
layout is safe; it rejects unsafe loader metadata, relocation/unwind layouts,
and non-NOP slack. Unicorn checks state preservation and rollback. The
Mach-O ARM32/A32 CodeVirtualization smoke now builds its bytecode pointer using
the section runtime bias and starts emulation at the analyzed function entry;
this repairs the fixture's prior fixed-offset assumption. These fixtures do
not establish native ARM32 execution or general format parity.

`DataFlowMutation × ELF × AArch64` is limited to static-linked, branch-free
leaf code with a register-only instruction subset. The integration fixture
requires a real byte change, compares three inputs under Unicorn, and verifies
that branchy and memory-access functions remain unchanged. This bounded
emulation evidence does not establish native AArch64 process support or general
data-flow safety.

`DataFlowMutation × PE32+ × ARM64` is limited to branch-free leaf functions
using register-only instructions. Its hash-pinned PE fixture requires real
mutations confined to the target function and `.text`, then compares ARM64
register, stack, link, and flag state under Unicorn for three inputs. This is
emulated evidence and does not claim native Windows ARM64 execution.
Its focused tests normalize the RVA and preferred-base VA forms reported by
radare2 on different hosts; mutation behavior remains verified against the
same PE fixture and Unicorn state checks. OpaquePredicates tests read the live
radare2 function list after explicitly adding the fixture's ARM64 function
boundaries, avoiding the stale `Binary.get_functions()` cache. The Windows
preview job also checks changed file offsets after RVA/VA conversion and
verifies API hashing's branch guard from bytes instead of radare2's
function-discovery result.

`StackStrings × ELF × AArch64` supports little-endian static ELF64 functions
with one direct `ADR` or `ADRP/ADD` string reference followed by `BL`. It uses
an aligned code cave to build the string on the stack, saves/restores LR and
SP, and only enables XOR_SINGLE or ADD_SHIFT encoding. The compiled fixture
compares the ELF's exit status under Unicorn; plain and rolling encodings are
rejected without writes. This bounded evidence does not establish general
AArch64 string-reference support or native execution.

`ControlFlowFlattening × PE32+ × AArch64` is limited to aligned NOP sleds
replaced by a branch over unreachable instructions. Its hash-pinned PE fixture
checks a real `.text` mutation, unchanged image layout, and equal results for
two inputs under Unicorn. This is emulated preview evidence, not native Windows
ARM64 execution.

`ControlFlowFlattening × PE × ARMNT Thumb` replaces only an exact, unreferenced
NOP run in executable `.text` with a short branch over flag-neutral MOVs. The
pinned PE32 fixture compares R0–R12, SP, LR, CPSR, and PC for four inputs and
all 16 incoming flag states; an incompatible first instruction stays intact.
This is emulated evidence, not native Windows ARM32 support.

`PatternSubstitution × PE32+ × AArch64` rewrites only same-width `mov Wd/Xd,
WZR/XZR` instructions to `eor Wd/Xd, Wd/Xd, Wd/Xd`. Its fixture checks that
only the intended four `.text` bytes change and compares registers, stack,
link, flags, and PC for three inputs under Unicorn. Other formats, widths, and
instruction forms remain unsupported; this is emulated evidence.

`StackStrings × PE32+ × AArch64` accepts a unique direct `ADR` or `ADRP/ADD`
reference into `x0` followed by `BL`, and only XOR_SINGLE or ADD_SHIFT
encoding. Repeated xrefs from one argument setup are deduplicated; distinct or
invalid call sites remain rejected. The hash-pinned fixture uses an executable
cave, hides the literal, and checks result, SP, LR, and flags under Unicorn.
Plain and rolling modes remain rejected; no native Windows ARM64 execution is
claimed.

`StackStrings × PE × ARMNT Thumb` accepts one direct literal reference into
`r0` followed immediately by `BL`, and permits only XOR_SINGLE or ADD_SHIFT.
Its pinned PE fixture checks literal removal, stack alignment, and execution
under Unicorn. Other reference forms and encodings are rejected without writes;
this is emulated evidence, not native Windows ARM32 support.

`StackStrings × Mach-O × ARM32 (A32)` accepts only a fixed ARMv7 `MH_PRELOAD`
image with no relocations or dynamic-link commands, one literal `LDR r0`
followed immediately by direct `BL`, and up to four register arguments. It
supports XOR_SINGLE and ADD_SHIFT only. The pinned fixture compares result,
SP, `r4`, and CPSR under Unicorn; relocatable objects and standard `MH_EXECUTE`
images remain unsupported, and no native ARM execution is claimed.

`PatternSubstitution × Mach-O × AArch64` uses the same-size, flag-neutral
zero-move rewrite: `mov Wd/Xd, WZR/XZR` becomes same-width `eor`. Its pinned
Mach-O fixture proves a four-byte change confined to `__TEXT.__text` and
compares registers, SP, LR, NZCV, and PC for three inputs under Unicorn.

`StackStrings × Mach-O × AArch64` accepts a unique direct `ADR` or `ADRP/ADD`
reference into `x0` followed by `BL`, and permits only XOR_SINGLE and ADD_SHIFT.
Its pinned fixture checks literal removal, cave/text bounds, and result, SP,
LR, and NZCV under Unicorn; plain and rolling modes leave the file unchanged.
The emulation loader maps `__TEXT` at its preferred base and normalizes section
addresses reported as RVAs or preferred VAs. This remains an emulated preview,
not a native Apple Silicon execution claim. If radare2 omits this xref, the pass
rechecks the bounded `ADR`/`ADRP/ADD` instruction and maps its target to the
file-backed `__cstring` section before accepting it.
Linux CI requires all four Mach-O ARM64 smoke tests across these three previews
to pass under Unicorn;
the platform evidence report also includes all three bounded ARM64 cases.

`OpaquePredicates × Mach-O × AArch64` replaces only an aligned NOP at a basic
block entry in executable `__TEXT.__text`. It branches to a bounded 24-byte
cave containing a CBZ/CBNZ-on-XZR trampoline and returns to the next original
instruction; the pinned fixture compares registers, SP, LR, NZCV, and PC for
two functions under Unicorn and checks all writes stay in text. This is
emulated evidence, not native Apple Silicon execution.

`ShortJumpPatching × PE32+ × AArch64` widens only `CBZ/CBNZ/TBZ/TBNZ`
with a matching target, no relocation, an in-range executable `.text`
destination, and exactly four adjacent NOP bytes. Its fixture checks all
four forms, full register/SP/NZCV state and no-slack rejection under
Unicorn. This is emulated evidence, not native Windows ARM64 execution.

`ShortJumpPatching × Mach-O × AArch64` widens only aligned `CBZ/CBNZ/TBZ/TBNZ`
instructions in little-endian `MACH064` `__text` when the decoded target agrees
with the instruction and an adjacent NOP provides eight-byte patch space. It
rejects relocations, mismatched encodings, out-of-range branches, and missing
slack unchanged. The pinned object fixture compares all general registers,
SP, NZCV, PC, and stack under Unicorn across four branch forms and five paths;
this is emulated evidence, not native Apple Silicon execution.

`DataFlowMutation × PE × ARMNT Thumb` is limited to leaf functions made only
of 16-bit low-register `MOV` instructions and a final `bx lr`. Its pinned
fixture compares return value, live registers, SP, LR, flags, and PC under
Unicorn and verifies branch, memory, and non-ARMNT inputs stay unchanged.
This is emulated evidence, not native Windows ARM32 support.

`DataFlowMutation × Mach-O × ARM32 (A32)` accepts only little-endian ARMv7
leaf functions containing register-to-register MOV instructions and one final
`bx lr`. Its object fixture checks a real register substitution and ABI state
under Unicorn, and rejects branches, memory operations, and unsupported
formats unchanged. This is emulated evidence, not native ARM execution.

`APIHashing × Mach-O × AArch64` patches verified `BL` imports to fixed
`__text` NOP sleds that are skipped by a branch and end at `RET`. Native Apple
Silicon tests check `malloc`/`free`, output, exit status, text-only changes,
and ad-hoc signature verification. It loads the identifier into scratch `w16`
and calls the original import; it does not hide import names or claim hash-based
runtime resolution.

`APIHashing × Mach-O × i386` is limited to direct `CALL rel32` references to a
recognized import stub and a reachable executable cave. The synthetic
`MH_EXECUTE` fixture carries import metadata recognized by radare2; Unicorn
models the lazy pointer target and compares registers, flags, stack, and return.
A `JMP` reference is rejected byte-invariantly. This does not demonstrate
dyld binding or native i386 execution.

`APIHashing × Mach-O × ARM32/A32` validates direct `BL` targets against the
resolved import stub across radare2's verified file-offset, image-relative,
and preferred-VA address forms. Unverified targets are rejected without
patching; results retain the same architecture and counters on rejection.
Unicorn evidence is bounded to the checked-in fixed-image A32 fixture and does
not demonstrate dyld binding or native ARM32 execution.

`BlockReordering × PE32+ × AArch64` reorders contiguous leaf functions up to
256 bytes when they use only a bounded register instruction set and direct
in-range `B`/`B.cond` branches. Relocations, unwind metadata, PC-relative data,
calls, and outside references are rejected. The pinned fixture compares all
general and vector registers, flags, FP state, and memory under Unicorn and
checks PE integrity; this is emulated evidence, not native Windows ARM64.

`BlockReordering × Mach-O × AArch64` is limited to little-endian `MH_OBJECT`
files and contiguous leaf functions up to 256 bytes with internal direct
branches, no relocations, unwind sections, or external xrefs. The pinned
fixture reorders four blocks and compares all general/vector registers, SP,
PC, NZCV, FP state, and memory under Unicorn; unsafe inputs remain byte-identical.
Because radare2 does not list this object in `aflj`, the fixture selects its
exported function symbol explicitly; CFG and xref analysis still use radare2.
This is emulated object evidence, not executable Mach-O or native Apple Silicon
support.

`PatternSubstitution × Mach-O × ARM32` only rewrites unconditional, flag-neutral
A32 `mov r0-r12, #0` instructions to same-width `eor`. Its fixture checks all
initial NZCV states, registers, SP, LR, return flow, and four-byte write bounds
under Unicorn. This is object-file evidence, not native ARM execution.

`OpaquePredicates × Mach-O × ARM32 (A32)` accepts exactly three aligned
NOP instructions at a block entry in executable `__text`. Complementary
BEQ/BNE branches converge beyond one unreachable MOV; the pinned fixture
compares all GPRs, CPSR, SP, LR, and returns under Unicorn. No native ARM
execution is claimed.

`OpaquePredicates × PE32+ × AArch64` uses the same fixed-width trampoline but
only patches block-entry NOPs in executable `.text` and places its cave in that
same section. Its pinned PE fixture compares both predicate outcomes and
registers, SP, LR, NZCV, and PC for two functions under Unicorn; invalid target
or cave layouts are rejected. This is emulated evidence, not native Windows
ARM64 execution.

`OpaquePredicates × PE × ARMNT Thumb` replaces exactly three aligned NOP
halfwords at a `.text` block entry with complementary BEQ/BNE branches and one
unreachable, flag-neutral MOV. The pinned PE32 fixture compares R0–R12, SP,
LR, CPSR, and PC across both branch outcomes, four inputs, and all 16 incoming
NZCV values. Relocated, referenced, or unsupported prefixes are rejected
without writes. This is emulated evidence, not native Windows ARM32 support.

`PatternSubstitution × PE × ARMNT/Thumb` rewrites only the four-byte,
non-flag-setting `mov.w r0-r12, 0` form to same-width `eor.w`. Its pinned PE32
fixture proves the edit is confined to the target instruction, preserves
flags, stack, and execution under Unicorn, and rejects flag-setting Thumb
moves without writes. This is emulated preview evidence, not native Windows
ARM32 execution. Linux CI requires both preview cases to pass.

### Current validation — 2026-12-08

The latest exact-main CI run is
[`47978667151`](https://github.com/seifreed/r2morph/actions/runs/47978667151)
on source `51d4f097`; all 24 jobs passed. Python 3.12–3.15 passed across Linux,
Windows, macOS ARM, and macOS Intel, alongside integration, product smoke,
installed-wheel, lint, typecheck, and property/fuzz jobs. The 1.0 readiness
gate is ready for its bounded eight-group smoke scope, whose exact-source
evidence is archived in
[`docs/platform-evidence-summary-47974564937.json`](docs/platform-evidence-summary-47974564937.json).
The aggregate job for that differential workflow remains queued on GitHub, but
the eight platform jobs passed and the report was regenerated locally with the
official aggregator. General binary parity remains unclaimed; published
resistance results and independent human review are outside the active 1.0
objectives.

### Historical validation — 2026-12-06

The full non-slow unit suite on source `d716bd39` passed locally on Python
3.15.2: 6,267 passed and 7 skipped. Exact-main CI run
[`47706639824`](https://github.com/seifreed/r2morph/actions/runs/47706639824)
found a mypy issue in the ELF header probe; commit `4f719f15` fixes it by
rejecting truncated headers. Its 18 focused tests and mypy over 606 source
files pass locally. For the current bounded previews, 179 selected
matrix/platform/CI contract tests and 30 OpaquePredicates-related tests pass;
the OpaquePredicates selection had 7 skipped cases. Direct PE ARMNT Thumb and
Mach-O ARM64 integration/unit tests also pass locally. The
latest fully green exact-main CI run is
[`47689869941`](https://github.com/seifreed/r2morph/actions/runs/47689869941),
which passed on source `063ca7ae`. The matrix covers Python 3.12–3.15 on
Linux, Windows, macOS Intel, and macOS ARM, alongside integration, product
smoke, installed-wheel, lint, typecheck, and property/fuzz jobs. Cross-platform
parity remains the active 1.0 blocker. Published resistance results and a
current-tree human resistance review are outside the active 1.0 objectives;
their reports remain informational and this CI run does not close the parity gap.
The binary writer also normalizes PE section writes when radare2 reports either
RVA or absolute VA addresses (PE32 and PE32+), and refuses ambiguous or
out-of-file mappings. The 10 focused writer/ARMNT tests pass on macOS and in the
Linux CI environment; the current exact-main workflow is still running.
The StackStrings ELF header probe also rejects truncated headers; its 18
focused tests and mypy over 606 source files pass locally.

For the current StackStrings Mach-O i386 change, the full unit suite passed
locally (6,236 passed, 7 skipped), and all four focused Mach-O i386 integration
tests for StackStrings, ShortJumpPatching, DataFlowMutation, and OpaquePredicates
passed. Exact-main CI run
[`47676302644`](https://github.com/seifreed/r2morph/actions/runs/47676302644)
passed all 24 jobs on source `9ab05e90`, including Python 3.12–3.15 across
Linux, Windows, macOS Intel, and macOS ARM. This historical run did not close
the active cross-platform parity blocker.

The exact-main run above also validates the BlockReordering, FunctionOutlining,
ControlFlowFlattening, CodeMobility, and substitution-only PolymorphicEngine
Mach-O i386 additions, including integration and cross-platform jobs. Their
claims remain bounded to the documented fixtures and do not close the active
cross-platform parity blocker.

`SelfModifyingCode × PE × x86-64` now has a fixed-image PE32+ preview requiring
ASLR disabled, stripped relocations, and a verified 8-byte
`KERNEL32!VirtualProtect` IAT entry. Its Win64 stub preserves entry state,
restores page protection, and has distinct failure traps. The MinGW fixture
passed under Wine locally with return code 42 before and after mutation,
preserved `GetLastError`, page protection, layout, and file size, and limited
writes to `.text`. The Windows-native x64 smoke is now required in CI; until
that exact-main run passes, the cell remains bounded experimental evidence.

`SelfModifyingCode × PE × x86` requires fixed-base PE32, ASLR disabled, stripped
relocations, and a verified `KERNEL32!VirtualProtect` IAT entry. The x86-64
preview adds the corresponding PE32+ checks with an 8-byte IAT. Images that
fail these checks are rejected without mutation. The MinGW/Wine native smoke
returns exit code 42 before and after mutation, checks code-page protection,
and confirms `GetLastError` is preserved. The bounded local suite passed on
Python 3.14.10. A follow-up maps the x86 test into both the native Windows smoke
and cross-platform evidence aggregate; the complete unit suite passes locally
(`6223 passed`). Exact-main CI run [`47648224964`](https://github.com/seifreed/r2morph/actions/runs/47648224964)
passed the native smoke step but its JUnit recorded a Windows-only runtime
failure: the original returned 42 and the mutated image hit the stub's
`VirtualProtect` failure trap (`0x80000003`). Run
[`47650179554`](https://github.com/seifreed/r2morph/actions/runs/47650179554)
with stage-specific traps confirms the initial RWX call fails. The fixture now
probes the same page through the C ABI first to separate OS/page denial from a
generated-call setup bug. Windows showed radare2 reporting target and cave as
VAs, while the local build reported RVAs; adding the image base twice produced
the invalid page `0x8042000`. The stub now normalizes addresses using radare2's
image base and PE image bounds, with a unit check that RVA and VA inputs
produce identical bytes. The exact-main Windows JUnit artifact for run
[`47652213508`](https://github.com/seifreed/r2morph/actions/runs/47652213508)
reports the native smoke as 1 passed, 0 failed. The wider CI workflow was
superseded before completion, and this single fixture does not establish
general PE x86 parity. At this validation point, the matrix recorded 131/242
non-official cells with evidence (54.13%); 111 remained
`not-supported`. ConstantUnfolding now has experimental Mach-O i386 object-only
evidence from a hash-pinned fixture; the check validates the bounded byte rewrite
and emulated function observables, without claiming native executable support.

Exact-main CI run [`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
passed all 24 jobs on commit `c719ae03`, including the Mach-O i386
InstructionExpansion cell below, the four preceding PE ARMNT/Mach-O i386
evidence cells, and the object-only Mach-O i386 NOP insertion smoke. The
integration suite recorded 1,636 passed,
158 skipped, and two deselected tests. Python 3.15 passed on Ubuntu, Windows,
macOS ARM, and macOS Intel; the CI unit job recorded 6,219 passed and two
skipped after rerun. The same integration log confirms native Linux ELF x86-32
smokes for API hashing, AntiDisassembly, CodeMobility, FunctionOutlining,
ShortJumpPatching, StackStrings, and the bounded polymorphic engine;
DataFlowMutation remains emulator-only. Locally, all 6,221 unit tests passed on
Python 3.15.2. The exact-source platform aggregate also passed the bounded
Mach-O x86-64 Rosetta import-obfuscation case; exact-main CI passed the PE ARM64
NOP structural case, with native Windows ARM64 evidence limited to its one
hash-pinned fixture.

`InstructionExpansion` has an experimental Mach-O i386 object-only cell for
`shl eax, 1` → `add eax, eax` (`d1e0` → `01c0`). A hash-pinned fixture checks
that only those bytes change, the object reopens with radare2, and Unicorn
preserves EAX, defined flags, and a following `jz` outcome for six inputs. AF is
excluded because SHL leaves it undefined; this is not native Mach-O execution.
The focused test, Ruff, Black, and support-matrix check pass. The matrix records
129/242 non-official cells with evidence (53.31%); 113 remain `not-supported`.

`ConstantUnfolding` now has an experimental PE ARMNT Thumb-1 cell limited to
`movs rN, #0` on low registers. It emits the two-byte `eors rN, rN` encoding;
Unicorn verifies the result and CPSR across four initial C/V states. The test
also checks the exact mutation bytes, PE headers and size, and radare2 reopen.
This is bounded emulated evidence, not native Windows ARM32 support. The matrix
records 128/242 non-official cells with evidence (52.89%); 114 remain
`not-supported`.

`DeadCodeInjection` now has an experimental Mach-O i386 object-only cell. A
dedicated, hash-pinned fixture replaces only two consecutive NOP bytes with
`mov esi, esi`, preserving object size and header; radare2 reopens the result.
This does not demonstrate native Mach-O execution. The matrix now records
127/242 non-official cells with evidence (52.48%); 115 remain `not-supported`.

`InstructionExpansion` now has an experimental PE ARMNT Thumb-2 cell. A
hash-pinned 20-byte function rewrites only `lsl.w r1, r1, #1` to the same-width
non-S `add.w r1, r1, r1`; Unicorn confirms R0–R6 and CPSR remain equal across
four initial C/V states. The test also checks the PE machine, headers, file
size, exact bytes, and radare2 reopen. This is bounded structural/emulated
evidence, not native Windows ARM32 support. The matrix now records 126/242
non-official cells with evidence (52.07%) at that stage; later entries below
update the current total.

`RegisterSubstitution` now has an experimental Mach-O i386 object-only cell.
Its hash-pinned fixture changes only `mov ecx, ecx` to `mov edx, edx`; the
structural test checks the changed instruction byte, preserved object size and
header, and radare2 reopen. The local test passes, but this does not demonstrate
native Mach-O execution. That cell brought the matrix to 125/242 evidenced
non-official cells (51.65%); later entries update the current total.

Adversarial workflow [`47607326376`](https://github.com/seifreed/r2morph/actions/runs/47607326376)
completed all 33 jobs for source `8f6d1e89872f697a4a44b9067c759ee2839edd9b`.
It measured 362 fixtures across 22 passes (7,964 pass pairs and 71,676
analyzer rows), with zero analyzer errors or missing rows. The merged report
explicitly records IDA Pro as unavailable because `idat` was absent from the
runner; Binary Ninja remains optional and unavailable. Three VM reports record
automated semantic parity for 15 fixtures over 10 seeds, seed/handler diversity,
and no exact normalized handler matches. Human adversarial review remains
pending. The [manifest](docs/protection-adversarial-run-2026-12-06-47607326376.json),
[reports](docs/protection-adversarial-campaign-2026-12-06-47607326376.json.gz),
[VM evidence](docs/protection-vm-resistance-adversarial-2026-12-06-47607326376.json),
and [integrity test](tests/unit/test_published_adversarial_run_47607326376.py)
pin these bounded results. Neither cross-platform parity nor generalized
resistance is established.

New VM resistance measurements classify progressive nesting per fixture as
`observed`, `not-exercised`, or `failed`, and report each count separately. A
fixture with no nested regions no longer counts as evidence that progressive
growth succeeded; the aggregate requires at least one exercised fixture and no
failed fixtures. This validation improvement does not change the published
campaign above or close the human review gate.

Main commit `8f6d1e89` passed exact-main CI run
[`47603096668`](https://github.com/seifreed/r2morph/actions/runs/47603096668)
with all 24 jobs successful. The integration suite completed 1,627 passed,
158 skipped, and two deselected tests with no failures. Its PE ARM32/ARM64
fixtures now derive virtual addresses from the parsed `.text` section, so the
byte-level contracts pass with the CI-pinned radare2 6.2.2 as well as local
radare2 6.2.6. Python 3.15 passed on Ubuntu, Windows, macOS ARM, and macOS
Intel. These checks do not close cross-platform parity or published resistance.
This run also passed the APIHashing missing-pointer typecheck regression and
the native Linux TLS `not`/conditional-branch integration. The later exact-source
platform aggregate records native Windows APIHashing x86 and x86-64.

The exact-source differential workflow [`47548016561`](https://github.com/seifreed/r2morph/actions/runs/47548016561)
passed all 86 jobs on source `9aadde615bc1a5bf71c6365b576ee10055c371d8`. Its
Linux ELF x86-64 core and extended matrices classified 10,860 and 13,032
pass/seed runs with complete evidence and zero errors or semantic failures;
3,510 and 3,409 runs applied a transformation, while the rest were explicitly
omitted because no eligible function was available. The public compatibility
corpus passed 370 samples and 2,220 radare2 static-recovery measurements. The
[manifest](docs/differential-run-2026-12-05-47548016561.json),
[archived reports](docs/differential-corpus-merged-47548016561.json.gz), and
[integrity test](tests/unit/test_published_differential_run_47548016561.py)
pin the results and source. These matrices cover Linux ELF x86-64; the
22-pass maturity report still has 22 decompiler-comparability blockers, and
cross-platform parity and published resistance remain open.

The same campaign ran 138 platform-specific smoke cases across six targets:
ELF ARM32, ARM64 and x86-32; macOS ARM64 and x86-64; and Windows PE. All six
aggregates are complete with zero failures, errors or skips. The
[platform manifest](docs/platform-differential-run-2026-12-05-47548016561.json),
[aggregate summary](docs/platform-evidence-summary-47548016561.json.gz), and
[integrity test](tests/unit/test_published_platform_run_47548016561.py) pin the
case counts and results. These are bounded platform previews: at the time, the
support matrix had 104/242 non-official cells with evidence, and the cross-platform
parity gate remains open.

The subsequent exact-source differential run [`47604409770`](https://github.com/seifreed/r2morph/actions/runs/47604409770)
completed 146 platform cases across the same six targets with zero failures,
errors, or skips. The ELF x86-32 and Windows PE required sets include the
bounded FunctionOutlining, PolymorphicEngine, StackStrings, and APIHashing
cases described in [the platform manifest](docs/platform-differential-run-2026-12-06-47604409770.json).
The macOS x86-64 aggregate also passed the Rosetta import-obfuscation case.
Its [aggregate summary](docs/platform-evidence-summary-47604409770.json.gz)
and [integrity test](tests/unit/test_published_platform_run_47604409770.py)
pin the results. This updates evidence for those cases; it does not close
cross-platform parity or published resistance.

The engine VM's shared `vpush` and `vpop` handlers now use a seeded virtual
stack-pointer update form (`lea` or `add`/`sub`). The alternate changes pointer
update dataflow and preserves the dispatch contract. This is structural
diversity evidence only; it does not establish generalized resistance.

Main commit `6beecab2` passed exact-main CI run
[`47461588512`](https://github.com/seifreed/r2morph/actions/runs/47461588512)
with all 19 jobs successful. The integration suite completed 1,602 passed,
147 skipped, and two deselected tests. Windows Python 3.12 passed the native
PE ImportObfuscation preview on x86 and x86-64, and the gate requiring all PE
preview outcomes passed. These focused fixtures do not establish general PE
parity. The support matrix records 98/242 non-official cells with evidence;
144 remain without evidence.

Adversarial workflow [`47486594794`](https://github.com/seifreed/r2morph/actions/runs/47486594794)
completed 33/33 jobs for source `30f7925f`. It covered 362 fixtures and 7,964
pass pairs. IDA Pro 9.5 replayed every pair after analyzing 2,376 unique
SHA-256-verified binaries: 2,367 yielded pseudocode and nine had no pseudocode,
with zero analysis or decompiler errors. Thirty-nine first attempts hit the
60-second timeout and completed on a 180-second retry. The [hash-bound replay](docs/protection-adversarial-idat-replay-2026-12-05-47486594794-all-shards.json),
[input reports and manifests](docs/protection-adversarial-idat-replay-2026-12-05-47486594794-all-shards-inputs.tar.gz),
[merged analyzer report](docs/protection-adversarial-idat-replay-2026-12-05-47486594794-all-shards-merged.json.gz),
and [integrity test](tests/unit/test_published_ida_replay_47486594794_all_shards.py)
pin the results. Correlating the adversarial reports with the exact-source
differential maturity evidence makes all 22 passes comparable across radare2,
angr, and Ghidra; the decompiler-comparability blocker count falls from 22 to
zero. IDA analysis completed all 7,964 pairs, with comparable applied-pair
results for 21/22 passes. For `BlockReordering`, nine of 14 applied pairs had
pseudocode on both sides; five did not. The [reproducible maturity merge](docs/maturity-evidence-adversarial-2026-12-05-47486594794.json),
[baseline maturity input](docs/maturity-evidence-differential-2026-12-05-47483552811.json),
and integrity test pin that result. Binary Ninja remains optional. These
bounded measurements do not close generalized resistance or cross-platform
parity.

Exact-main CI run [`47181418466`](https://github.com/seifreed/r2morph/actions/runs/47181418466)
passed all 19 jobs on source `61bcc71fb7386cb48f26319bde1223f8c26f4744`,
including Linux, Windows, macOS, Python 3.12–3.14, installed-wheel smoke,
type checks, lint, release-contract and support-matrix validation, and
property/fuzz validation. The documentation commits `273bd147` and `5d8a2e4a`
also passed 19/19 jobs in exact-main CI runs
[`47194132213`](https://github.com/seifreed/r2morph/actions/runs/47194132213)
and
[`47198490752`](https://github.com/seifreed/r2morph/actions/runs/47198490752).
The code baseline `e037813d` passed all 19 jobs in exact-main CI run
[`47203350515`](https://github.com/seifreed/r2morph/actions/runs/47203350515).
The documentation head `1dff57ae` also passed 19/19 in run
[`47208470309`](https://github.com/seifreed/r2morph/actions/runs/47208470309).
Main commit `88e6488c` passed 19/19 jobs in exact-main run
[`47215934675`](https://github.com/seifreed/r2morph/actions/runs/47215934675).
The subsequent documentation and replay-evidence commit `d8eae289` also passed
19/19 jobs in exact-main run
[`47247996011`](https://github.com/seifreed/r2morph/actions/runs/47247996011).
The earlier source commit `04319bdb` passed all 19 jobs in exact-main
CI run [`47334588223`](https://github.com/seifreed/r2morph/actions/runs/47334588223).
The current source `f15edc7e` passed all 19 jobs in exact-main run
[`47346426795`](https://github.com/seifreed/r2morph/actions/runs/47346426795).
Its Linux integration log records the native ELF x86-32
`SelfModifyingCode` smoke as passed; the integration suite finished with 1,600
passed, 140 skipped, and two deselected tests. This is bounded evidence for one
fixture and does not establish general x86-32 parity. The 32-shard adversarial
campaign on this source completed all 33 jobs in
[`47372144101`](https://github.com/seifreed/r2morph/actions/runs/47372144101).
Across 362 fixtures and 7,964 pass pairs, seven of eight required analyzers
completed every row without errors; IDA Pro was unavailable in CI, and its
local SHA-256-verified replay completed all 7,964 pairs across 2,376 unique
binaries. IDA analyzed all binaries without errors; 2,367 produced pseudocode
and nine did not. Three binaries each timed out in three 60-second attempts,
then completed under a 180-second retry limit. The [hash-bound report](docs/protection-adversarial-idat-replay-2026-12-04-47372144101-all-shards.json),
[reports and manifests bundle](docs/protection-adversarial-idat-replay-2026-12-04-47372144101-all-shards-inputs.tar.gz),
and [integrity test](tests/unit/test_published_ida_replay_47372144101_all_shards.py)
preserve and verify the evidence. Binary Ninja remains optional. This bounded
campaign does not establish generalized resistance or close either 1.0 gate.
The subsequent exact-main CI run on `50a8c8bb` passed all 19 jobs in
[`47383899365`](https://github.com/seifreed/r2morph/actions/runs/47383899365),
including the native Linux x86-64 self-modifying-code integration test.
The continuous fuzz workflow also passed on that source commit across macOS 15,
Windows, and Ubuntu: 5,000 deterministic cases per platform, 150,471 target
executions total, and zero recorded failures. Its
[hash-bound reports](docs/continuous-fuzz-2026-12-04-47337783207-summary.json)
cover parsers, VM decoding/dispatch, relocations, assembly, and rewriting; this
bounded campaign does not establish arbitrary-input equivalence or generalized
resistance.
The current automated second-pass report validates those three reports and all
150,471 target executions. Its 27 automated checks pass, while its release
decision remains blocked because no human review is bound to the current source
tree; see [the current review snapshot](docs/independent-review-current.json).
In exact-main differential run
[`47181438712`](https://github.com/seifreed/r2morph/actions/runs/47181438712),
the platform aggregate passed for all six configured targets: 128 test cases,
93 pass/platform evidence entries, and zero failures, errors, skipped tests, or
missing required cases. The native Windows PE report includes all 38 required
cases, including CodeMobility x86 and x86-64. The VM semantic aggregate passed
1,005/1,005 fixtures over three seeds, with zero QEMU divergences or missing
pairs. The public compatibility aggregate passed 370 samples across six passes
and four shards, with zero differential or static recovery failures. The full
differential workflow completed 86/86 jobs successfully. Its merged maturity
reports cover 22 passes across 23,892 classified pass/seed runs, with complete
evidence and zero semantic failures, runtime failures, or errors. Of those
runs, 6,919 applied a transformation; 16,973 were omitted because no eligible
function was available. These results are bounded corpus measurements, not
proof that every run mutates or that the engine resists general analysis. They
do not establish full pass-by-platform parity; the 1.0 parity and published
resistance gates remain open.
IDA Pro 9.5 also completed a hash-bound replay of all 264 pass pairs in
adversarial shard 7, analyzing 87 unique binaries with pseudocode for each.
It has since replayed shards 1, 2, 3, 5, and 6: 1,320 pass pairs and 422
unique binaries. IDA produced pseudocode for 421; one protected
`elf_vm_flagsynth_x86_64` output after `BlockReordering` had no detected
functions or pseudocode, with no decompiler error. The [hash-bound replay
report](docs/protection-adversarial-idat-replay-2026-12-03-47097582326-shards-01-02-03-05-06.json)
and its five input manifests preserve that limitation. Binary Ninja remains
optional; it is not requested or required.
The same local replay completed shards 0 and 9: 528/528 pass pairs, 170 unique
binaries, pseudocode for all inputs, and zero decompiler errors. The
[hash-bound report](docs/protection-adversarial-idat-replay-2026-12-03-47097582326-shards-00-09.json)
and two manifests preserve those results. Across the eight locally replayed
shards (0, 1, 2, 3, 5, 6, 7, and 9), IDA analyzed 638 unique binaries and
produced pseudocode for 637; the single no-pseudocode case remains documented.
IDA Pro also replayed shards 8, 17, and 18: 748 pass pairs over 259 unique
binaries, all analyzed and decompiled without errors. Across the eleven locally
replayed shards (0, 1, 2, 3, 5, 6, 7, 8, 9, 17, and 18), the replay covers
2,860 pairs and 840 unique binaries; one protected output in shard 1 yielded no
pseudocode. The [hash-bound report](docs/protection-adversarial-idat-replay-2026-12-03-47097582326-shards-08-17-18.json)
and three input manifests preserve the results. IDA Pro also replayed shards
21 and 22: 484 pairs over 159 unique
binaries, all analyzed and decompiled without errors. The [hash-bound report](docs/protection-adversarial-idat-replay-2026-12-03-47097582326-shards-21-22.json)
and two manifests preserve those results. The replay of shards 4 and 23 adds
506 pairs and 180 unique binaries: 179 produced pseudocode, while one protected
`elf_vm_carry_rotate_x86_64` output after `BlockReordering` had no functions or
pseudocode, with no decompiler error. The [hash-bound report](docs/protection-adversarial-idat-replay-2026-12-03-47097582326-shards-04-23.json)
and two manifests preserve that outcome. Across fifteen local shards there are
3,850 pass pairs and 1,136 unique binaries; two protected outputs yielded no
pseudocode, one each in shards 1 and 23. IDA Pro also replayed shards 25 and 26:
484 pairs and 156 unique binaries, all with pseudocode and no errors. The
[hash-bound report](docs/protection-adversarial-idat-replay-2026-12-03-47097582326-shards-25-26.json)
and two manifests preserve those results. Across seventeen local shards, 4,334
pairs and 1,292 unique binaries are covered, with two no-pseudocode outputs.
The full adversarial campaign completed all 32 shards and its aggregate without
failures in run [`47097582326`](https://github.com/seifreed/r2morph/actions/runs/47097582326).
It ran on older source `906279d1`, so it does not establish resistance for the
current `main`. Binary Ninja is optional and its availability does not block the
analyzer or release criteria.
The 1.0 readiness ledger still has open cross-platform parity and published
resistance results; this CI result does not close either gate.
The adversarial campaign
[`47196628030`](https://github.com/seifreed/r2morph/actions/runs/47196628030)
completed all 32 shards and its aggregate (33/33 jobs). IDA Pro 9.5 replayed
all 7,964 pass pairs from the hash-verified replay artifacts: 2,376 unique
binaries were analyzed, 2,367 produced pseudocode, and nine produced no
pseudocode without analysis or decompiler errors. Both binaries produced
pseudocode for 7,937 pass pairs. The [aggregate replay report](docs/protection-adversarial-idat-replay-2026-12-03-47196628030-all-shards.json),
[reports and manifests bundle](docs/protection-adversarial-idat-replay-2026-12-03-47196628030-all-shards-inputs.tar.gz),
and [integrity test](tests/unit/test_published_ida_replay_47196628030_all_shards.py)
preserve and verify the evidence. The bundle contains CI reports and manifests;
the binary inputs remain in the linked workflow artifacts and were checked by
SHA-256 during replay. This bounded result does not close the open cross-platform
parity or published resistance gates. Binary Ninja remains optional and does
not block either gate. The earlier campaign
[`47152302153`](https://github.com/seifreed/r2morph/actions/runs/47152302153)
targets `0fe31f7b`, which predates current `main`, and cannot close the current
resistance gate. The support matrix records 22/22 official and
96/242 non-official cells with evidence; 146 non-official cells remain without
evidence. ControlFlowFlattening now has a bounded Mach-O x86-64 preview: its
NOP-sled predicate avoids stack pushes that can overwrite locals in the red
zone. The native regression requires a real mutation, ad-hoc signing, and the
same six outputs; exact-main Intel differential now passes this case.

Current-source adversarial run
[`47275215587`](https://github.com/seifreed/r2morph/actions/runs/47275215587)
completed 33/33 jobs on source `50296708`. Its 7,964 pass pairs include 2,371
applied transformations (29.77%). IDA Pro 9.5 replayed all 7,964 rows after
analyzing 2,376 hash-verified binaries; 2,367 produced pseudocode and nine did
not, with zero analysis or decompiler errors. All eight required analyzers
completed all rows; Binary Ninja remains optional and unavailable. The
[hash-bound report](docs/protection-adversarial-idat-replay-2026-12-04-47275215587.json.gz),
[input manifests](docs/protection-adversarial-idat-replay-2026-12-04-47275215587-input-manifests.tar.gz),
[summary](docs/protection-adversarial-idat-replay-2026-12-04-47275215587-summary.json),
and [integrity test](tests/unit/test_published_adversarial_ida_replay_47275215587.py)
preserve and verify the evidence. These bounded Linux ELF x86-64 results do not
establish generalized resistance or close the open platform-parity and
published-resistance gates.
IDA Pro 9.5 also replayed current-source shard 14: all 83 unique binaries were
analyzed across 242 pass pairs; 82 produced pseudocode. One protected
`elf_vm_incdecsynth_x86_64` binary after `BlockReordering` had no detected
functions or pseudocode, with no IDA error. In the archived benchmark, Unicorn
returned exit code 42 for both original and protected inputs, while radare2,
angr, and Ghidra each produced pseudocode. The
[hash-bound replay report](docs/protection-adversarial-idat-replay-2026-12-03-47196628030-shard14.json),
[raw benchmark report](docs/protection-adversarial-benchmark-shard14-2026-12-03-47196628030.json.gz),
and [replay input manifest](docs/protection-adversarial-idat-replay-2026-12-03-47196628030-shard14-manifest.json)
preserve the scope and limitation. This partial replay does not close the
published resistance gate. Binary Ninja remains optional.
The Windows PE smoke gate checks all 11 declared native cases and uses the
matching x86 or x86-64 result for each DataFlowMutation and CodeMobility case.
Its ControlFlowFlattening fixtures include a flag-dead NOP sled inside the
transformed function and require an inserted opaque predicate. Exact-main run
`47167673261` showed that native Windows can rank CRT functions ahead of the
fixture; the CFF test now examines up to 128 candidates so it reaches
`transform`. The exact-main Windows differential on `61bcc71f` passed all 38
cases, including the required PE CodeMobility x86/x86-64 previews.

### Key Features

| Feature | Description |
|---------|-------------|
| **Tier 1 Passes** | NOP, instruction substitution, register substitution, instruction expansion, and block reordering on the official target |
| **Declared Support** | Linux ELF x86-64; preview and experimental targets are tracked separately |
| **4 Validation Modes** | Structural, runtime, symbolic (angr), CFG integrity |
| **Analysis Cache** | Bounded filesystem cache with a background cleaner and explicit shutdown |
| **Session Management** | Checkpoint/rollback system preserving binary state across mutation passes |
| **SARIF 2.1.0 Reports** | OASIS SARIF with MITRE ATT&CK taxonomy, fingerprints, code flows |
| **JSON Reports** | Documented schema, metadata, timing, gate evaluation |
| **Detection Suite** | Packer signatures, entropy analysis, pattern matching, similarity hashing |
| **Devirtualization** | VM handler analysis, MBA simplification (Z3-based) |

---

## Installation

### Prerequisites

- Python 3.12, 3.13, 3.14, or 3.15
- radare2 6.2.6
- On macOS, the Keystone shared library must be discoverable for virtualization,
  extended assembly, and rewrite operations:

  ```bash
  brew install keystone
  export DYLD_LIBRARY_PATH="$(brew --prefix keystone)/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
  ```

The Python `keystone-engine` package alone does not provide the macOS shared
library lookup path. Without it, editable installation can succeed while
Keystone-dependent operations fail to import the native library. CI configures
the same Homebrew library path.

#### Install radare2

```bash
git clone https://github.com/radareorg/radare2
cd radare2
sys/install.sh
```

### Install r2morph

```bash
pip install r2morph                  # Basic
pip install "r2morph[enhanced]"      # + angr, lief, z3
pip install "r2morph[all]"           # + frida, hypothesis
```

The optional Triton analyzer dependency is installed on Linux x86-64 with
Python 3.12–3.14. The current `triton-library` release has no CPython 3.15
wheel, so Python 3.15 installs and tests the project without that analyzer.

Symbolic analysis uses the Claripy implementation paired with the installed
angr release, keeping symbolic expressions compatible with angr states. The
`syntia` extra installs angr on supported platforms instead of an independently
versioned Claripy package. The supported angr extras require angr 10.0.7 or
newer and pycparser 3.11, matching angr's current parser API and Z3 dependency.
The analysis cache cleaner exits when its cache is discarded; applications can
call `cache.stop_cleanup_thread()` for deterministic shutdown.

### Development Install

```bash
git clone https://github.com/seifreed/r2morph.git
cd r2morph
python -m pip install --editable ".[dev]"
```

The CI dependency manifest remains available for reproducing the extended
analysis environment: `python -m pip install -r requirements.txt` followed by
`python -m pip install --editable .`.
CI's dependency audit uses a 60-second PyPI socket timeout to tolerate slow
responses; the audit still fails on vulnerabilities or service errors.
CI and continuous fuzzing cancel superseded main-push runs, so runners validate
the newest source revision instead of spending time on obsolete commits.
Version tags also trigger the three-platform fuzz campaign, and release
publication requires that campaign to pass on the exact tagged commit.
Pull requests and differential campaigns keep distinct concurrency keys where
their evidence should be retained. Adversarial campaigns serialize by ref,
allowing one active campaign and one replaceable pending run.
Release workflows remain serialized per ref. Linux x86-64 CI
installs the pinned radare2 6.2.6 Debian package after verifying its SHA-256;
other hosts retain the source-build path.
Differential shard validation drops empty platform-gap dimensions to match the
report generator. The Windows PE smoke validates all parametrized IA-32
virtualization cases and selects the required PE composition test.
The Mach-O ARM32 self-modification preview determines the `__text` address
domain from section mapping, applies the runtime base only to relative
addresses, and rejects ambiguous mappings. The ARM64 stub normalizes both the
function and cave to RVAs before calculating PC-relative import and return
targets, and rejects mixed address domains. Its emulator smoke normalizes
radare2's relative or preferred-VA addresses before applying the load slide;
the Mach-O x86-64 smoke deterministically exercises both section address forms.
The 32-shard adversarial analyzer campaign runs at most eight shards at once
and serializes campaigns by ref, leaving runner capacity for commit validation.
Its Ghidra release download uses bounded timeouts and retries and still verifies
the pinned archive checksum before installation.
Its Linux benchmark installs the dynamic binary-analysis library
`triton-library==1.0.0rc4` with a SHA-256 pin and exercises an x86-64 instruction
before measurement. This analyzer-only prerequisite is not part of the r2morph
runtime dependencies; each completed Triton row records the analyzer version.
For reproducible analyzer replay across hosts, the adversarial benchmark can
export content-addressed original/protected files and a SHA-256-bound manifest
with `--artifact-dir`. A second run can select a specific analyzer using
`--tools ida-pro` (or another configured tool) and pass the exported original
and protected files with `--protected`; reports retain both binary hashes and
the pass name. See [compatibility corpus replay guidance](docs/compatibility-corpus.md#cross-host-analyzer-replay).
Scheduled adversarial shards upload these replay bundles with a seven-day
retention period. [The replay merger](docs/compatibility-corpus.md#cross-host-analyzer-replay)
validates both hashes, the fixture, and the pass before it fills incomplete
analyzer rows in the aggregate. If multiple fixtures have identical original
bytes, one exact-hash replay is applied to every matching original/pass/output
row; distinct protected hashes remain separate measurements.
The full differential corpus runs weekly or by manual dispatch; each push still
runs the general CI checks without queuing the long corpus campaign.
The aggregate handles both a single report extracted directly into its target
directory and multiple reports extracted into per-artifact subdirectories.
Cross-platform CI runs the complete unit suite on macOS and Windows for Python
3.12 through 3.15, and on Ubuntu 24.04/Python 3.12 through 3.15. The broader
Ubuntu 24.04/Python 3.12 job also covers integration, property, and real-binary
tests. The Linux runner is pinned so package installation and ABI test
dependencies do not drift with the `ubuntu-latest` image migration.
The Python 3.15 matrix jobs on Ubuntu, Windows, macOS ARM, and macOS Intel
passed in [exact-main run 47528985104](https://github.com/seifreed/r2morph/actions/runs/47528985104);
the broader CI integration suite runs on Ubuntu/Python 3.12. A local macOS ARM
Python 3.15.2 run of `tests/integration -m 'not slow'` passed 1,512 tests,
skipped 237, and deselected 2.
The newer [exact-main run 47542246742](https://github.com/seifreed/r2morph/actions/runs/47542246742)
passed all 24 jobs on `9bdaa53a`, including 1,607 integration tests, the
Python 3.15 matrix, and the native Windows ARM64 NOP smoke. This bounded run
does not close the remaining pass-by-platform parity gap.
The first pinned-runner CI reached tests in every matrix job but found two
workflow assertions that still expected the old Ubuntu label and a uniform
15-minute apt-install bound. Those checks now match Ubuntu 24.04 and the
configured 15/30-minute bounds. Exact-main CI run `46822001885` passed all
19 jobs on commit `499a563d`.
Passing these jobs expands platform evidence but does not by itself establish
full mutation parity, which remains an open release gate.
The exact-main Windows PE preview job in run `47077676577` passed 31 native
cases with no failures, errors, or skips; its JUnit and artifact hashes are
pinned in [the evidence manifest](docs/protection-platform-windows-pe-2026-12-03-47077676577.json).
The enclosing differential campaign was still running when captured, and this
bounded slice does not establish full pass-by-platform parity.
The dedicated Windows ARM64/Python 3.15 PE NOP job in run
[`47538242193`](https://github.com/seifreed/r2morph/actions/runs/47538242193/job/145730523501)
passed its native exit-code smoke on source `21249cae`. Its one-test JUnit
report and artifact digest are pinned in the
[evidence manifest](docs/protection-platform-windows-arm64-nop-2026-12-05-47538242193.json).
This one fixture does not close the remaining cross-platform parity gap.
On macOS, subprocess tests pin `PYTHONHOME` to the base interpreter and
`DYLD_LIBRARY_PATH` to its runtime library directory so copied-interpreter tests
can still find the standard library.
The macOS ARM64 differential lane omits native x86-64 Mach-O execution cases;
the `macos-15-intel` CI lane runs both native x86-64 Mach-O mutation checks and
the platform evidence aggregate requires their JUnit report. The ARM64 lane's
validator rejects skips in its selected platform smoke suite.
The Ubuntu cross-platform matrix and dedicated integration job use Ubuntu
24.04 and retry package requests three times with 60-second connection
timeouts. Integration installs its larger cross-compilation toolchain within a
30-minute bound; package-index updates have a 10-minute limit and package
installations use 15- or 30-minute limits depending on the toolchain.
Persistent repository failures still fail the job instead of omitting system
dependencies.
The timeout integration case uses identical temporary shell scripts so it
exercises real process timeouts without depending on copied system binaries or
their platform-specific execution rules.
The shared subprocess adapter captures standard input and output through
temporary files, avoiding pipe-closure hangs when a child leaves descendants
running while preserving complete byte output. Process-tree cleanup bounds its
final wait, so an unresponsive platform process cannot prevent the configured
process timeout from returning.
Native ABI regression failures report each program's return code and captured
output alongside the virtualization diagnostics.
If `test_virtualized_elf_preserves_floating_point_varargs_register_and_stack_abi`
fails on Ubuntu/Python 3.12, CI retains its generated C source and mutated ELF as
the `floating-point-varargs-linux-repro` artifact so the exact crash can be inspected.
When a newer commit reaches `main`, its push-triggered CI run replaces an older
in-flight push run. Manual, scheduled, and pull-request validation use separate
concurrency keys and are not replaced by main pushes.
Cross-platform unit suites emit Python stack traces after 60 seconds and the
step fails after 30 minutes, bounding a runner-specific hang. The installed-wheel
smoke also emits thread traces after 60 seconds and stops its test process after
five minutes, so hangs produce diagnostics without dropping test targets.
If the generated Clang switch-table integration case fails, CI uploads that
case's temporary C source and ELF binary for five days to make the compiler and
resolver behavior reproducible. The glob accounts for pytest shortening the
temporary directory name derived from the test function.
ELF switch-table resolution maps preferred-base addresses back to radare2's
section address space when the address is confirmed inside both a parsed
section and its `PT_LOAD` segment. The generated Clang integration case covers
this ET_EXEC behavior.
macOS unit and differential jobs install Keystone's native shared library and
expose it to Python before collecting tests that depend on the assembler
binding; the PyPI Python binding alone does not provide the native library on
the hosted Apple Silicon runner. The x86-64
Mach-O native smoke runs on GitHub's Intel `macos-15-intel` runner; Apple
Silicon runs the cross-platform package checks without executing x86-64 Mach-O.
Rosetta execution on Apple Silicon is not currently validated by CI.
The optional `angr` backend is not installed on Intel macOS because PyPI does
not currently publish an Intel macOS wheel; its CI coverage runs on Linux and
Apple Silicon instead.
Git checks out text with LF endings so hashes pinned to source and JSON evidence
remain stable across operating systems. Evidence paths use `/` separators on
every platform.
Windows CI verifies the documented optional-analysis fallback when angr is not
installed, and exercises validation using native Python executables rather than
POSIX shebang scripts.
CLI success notices use ASCII text so legacy Windows console encodings can
render them without a Unicode encoding failure.

---

## Support Matrix

### Formats

| Format | Status | Notes |
|--------|--------|-------|
| **ELF** | Official: Linux x86-64 | Other ELF architectures are experimental |
| **PE** | Preview/alpha | No zero-defect guarantee |
| **Mach-O** | Experimental | No zero-defect guarantee |

### Architectures

| Architecture | NOP | Substitute | Register | Expand | Block | Dead Code |
|--------------|-----|-----------|----------|--------|-------|-----------|
| **x86_64 Linux ELF** | Tier 1 | Tier 1 | Tier 1 | Tier 1 | Tier 1 | Experimental |
| **x86** | Experimental | Experimental | Experimental | Experimental | Experimental | Experimental |
| **AArch64/ARM** | Experimental | Experimental | Experimental | Experimental | Experimental | Experimental |

PE, Mach-O, ARM, and AArch64 evidence does not imply parity with Linux ELF
x86-64 or equivalent CodeVirtualization support.
Function virtualization mutation records preserve original native instruction
mnemonics even when lowering replaces them with internal VM opcodes (for example,
`xlatb` remains `xlatb` in the record rather than the VM handler key `xlat`).
CodeVirtualization also handles explicitly sized `not` through FS/GS for direct
segment offsets and base-plus-displacement operands, at byte, word, dword, and
qword widths. Indexed FS/GS `not` operands remain outside this bounded support.

The machine-readable contract is [`docs/support-matrix.json`](docs/support-matrix.json):
the generated matrix currently records 22/22 evidenced cells for the official
ELF x86-64 target (100.0% evidence) and 242/242 evidenced cells for non-official
targets (100.0% evidence); no non-official cells remain `not-supported`. The
CodeVirtualization decoder rejects indexed-memory displacements outside the
signed 32-bit `disp32` range before encoding; both signed boundary values remain
accepted. This keeps operand classification aligned with the VM encoder's
actual displacement width. Register substitution, instruction substitution,
constant unfolding, instruction expansion, and dead-code injection now have
structural PE ARM64 previews and are required in the Windows ARM64 native smoke.
The first three passed in exact-main run
[`47594986425`](https://github.com/seifreed/r2morph/actions/runs/47594986425):
its JUnit recorded five cases (NOP, StringObfuscation, RegisterSubstitution,
InstructionSubstitution, ConstantUnfolding) with zero failures, errors, or
skips. JUnit SHA-256:
`eda604debb1ba00946f4d9e078acf7d0bbe71a21e04714e79c619960600dffe6`.
InstructionExpansion also passed in exact-main run
[`47595574131`](https://github.com/seifreed/r2morph/actions/runs/47595574131)
on source `3446ddc9be79b8767dc3b50095ff23dfbf950cea`: its Windows ARM64 JUnit
recorded six cases with zero failures, errors, or skips. JUnit SHA-256:
`a3f8a7d3a600da020bbe5bb077f2fda8bf2761b9833cb32cf5cc139de2a17a2a`. The
DeadCodeInjection preview replaces one pinned four-byte NOP with an equivalent
ARM64 self-MOV while preserving the PE structure. It passed in exact-main run
[`47596431832`](https://github.com/seifreed/r2morph/actions/runs/47596431832)
on source `39466dd69e5e921eb0dbbb0e53b0053f2ff0e718`: the Windows ARM64 JUnit
recorded seven cases with zero failures, errors, or skips; SHA-256
`481be59f3a2b84b80455208e61cd4f48089692f5049a850b35dafedf674bf1b2`. The
PE ARMNT Thumb also has one structural DeadCodeInjection experiment: a two-byte
NOP becomes `mov r6, r6`, with image size and headers preserved; no native
Windows ARM32 runtime claim is made. RegisterSubstitution has an ARMNT Thumb
experiment that renames a local register in two instructions while preserving
the return-value instruction and PE structure. It limits candidates to
file-backed executable sections, ignoring analysis functions inferred from
zero-filled virtual tails; it makes no native runtime claim. The
InstructionSubstitution has one structural PE ARMNT Thumb experiment that
replaces the pinned two-byte NOP with `mov r8, r8`, preserving the other bytes,
image size, and headers; it makes no native Windows ARM32 runtime claim. The
Mach-O ARM and i386 NOP cells each have one object-only experimental fixture;
they do not claim executable images or runtime behavior. Mach-O i386
InstructionSubstitution has an object-only experiment replacing `mov eax, eax`
with `90 90`; it does not claim an executable image or runtime behavior. The
PE ARMNT Thumb NOP cell has one
structural preview with a pinned real PE fixture; it does not claim native
Windows ARM32 execution. Structural NOP tests
check the pass mutation record and reread the mutated instruction bytes, so
their assertions do not depend on host-specific PE load addresses or disassembly
formatting. The
PE x86/x86-64 OpaquePredicates and ControlFlowFlattening previews use generated
MinGW fixtures with six runtime inputs; bounded Mach-O x86-64 OpaquePredicates
and ControlFlowFlattening fixtures also preserve six outputs locally under
Rosetta. These previews do not establish general PE or Mach-O parity. The bounded ELF
x86-32 polymorphic-engine fixture runs only the instruction-substitution stage
through the engine and does not validate its default multi-stage profile. PE
x86 and x86-64 have bounded previews of the same single-stage configuration.
Windows exact-main CI requires native execution and repaired-image integrity
checks for both; the x86-64 case passed in run
[`47447307651`](https://github.com/seifreed/r2morph/actions/runs/47447307651)
with 19/19 jobs on `cad83f7b`; the x86 case passed in exact-main run
[`47451029982`](https://github.com/seifreed/r2morph/actions/runs/47451029982)
with 19/19 jobs on `921ac648`. The Mach-O
x86-64 preview uses a bounded multi-stage profile. These fixtures do not
establish general PolymorphicEngine or PE parity. The matrix currently classifies
5 passes as Tier 1 and 17 passes as experimental.
`SelfModifyingCode` is experimental on fixed-address Linux ELF x86-64 and x86
(32-bit) inputs. Its x86-32 decryptor uses the Linux i386 `int 0x80` `mprotect`
ABI; both variants skip other formats, architectures, and position-independent
images. The ELF x86-32 claim is limited to the native smoke fixture recorded in
the support matrix and required by the platform evidence aggregator; it does
not establish general x86-32 parity. A focused x86-64 native runtime fixture
checks the other decryptor directly; it passed in the integration job of
exact-main CI run
[`47374737270`](https://github.com/seifreed/r2morph/actions/runs/47374737270)
(1,600 passed, 141 skipped, 2 deselected). This one fixture does not establish
general x86-64 or cross-platform parity.
ELF ARM32 and
AArch64 add QEMU differential cases
for string obfuscation of unreferenced `.rodata` values; they do not establish
general ARM parity. PE x86 now has a preview execution fixture for string
obfuscation in the Windows PE differential smoke; its reference checks
normalize section RVAs with the PE ImageBase and preserve already absolute VAs.
PE ARM64 and ARMNT Thumb have one structural fixture each for obfuscating an
unreferenced `.rdata` string; both confirm the PE header and code section remain
unchanged. The native Windows ARM64 StringObfuscation smoke passed alongside
NOP insertion in run
[`47574651833`](https://github.com/seifreed/r2morph/actions/runs/47574651833/job/145845199838).
The [hash-bound evidence](docs/protection-platform-windows-arm64-pe-mutations-2026-12-05-47574651833.json)
records two passing cases with no failures, errors, or skips. ARMNT still has
structural evidence only and does not claim native Windows ARM execution.
The PE ARM64 fixture also validates a bounded NOP substitution: code changes,
the image size and header remain intact, and radare2 reopens the image. This is
one structural case, not general parity. The dedicated Windows ARM64 CI job
passed the original/mutated NOP smoke with exit code 42 in run
[`47538242193`](https://github.com/seifreed/r2morph/actions/runs/47538242193/job/145730523501).
Mach-O i386 and armv7 have object-file-only structural fixtures for the same
unreferenced-data mutation. The available linker cannot produce 32-bit Mach-O
executables, so these cases do not claim executable-image or runtime support.
NOP insertion also has an experimental i386 Mach-O object-only fixture: it
replaces one redundant `mov eax, eax` with two NOP bytes, preserves the file
size and header, and reopens the object. Exact-source platform run
[`47604409770`](https://github.com/seifreed/r2morph/actions/runs/47604409770)
passed its macOS ARM64 job with this structural test included. It makes no
executable-image or runtime claim.
PE x86 PatternSubstitution now has a preview fixture that rewrites an `and`
zeroing idiom while preserving status flags; its native result and PE checksum
passed locally under Wine. Windows CI is configured to run and require this
case. The single fixture does not establish general PE x86 parity.
ELF x86-32 PatternSubstitution also has a bounded fixture for the `and reg, 0`
idiom. Linux x86-64 CI executes the ELF32 binary natively; other hosts use
Unicorn. The case requires an applied substitution and preserves exit code 42,
but it does not establish general ELF x86-32 parity.
ELF x86-32 APIHashing now has a fixture with a real `puts@PLT` import and
`R_386_JMP_SLOT` relocation. The pass discovers the import through radare2 and
patches its call; an original/mutated Unicorn comparison records the imported
call and preserves exit code 42. The exact-main Linux x86-32 evidence workflow
requires this case. This single fixture does not establish general ELF x86-32
parity.
Mach-O x86-64 APIHashing has one bounded fixture that discovers dyld imports
for `malloc` and `free`, hashes both, and preserves the executable's exit code.
The fixture is required by both the exact-main Intel macOS gate and the platform
evidence aggregate; its local run passed under Rosetta on Apple Silicon. Mach-O
x86-32 and broader API coverage remain unsupported, and this one fixture does
not establish general Mach-O parity.
PE x86-64 and x86 APIHashing fixtures use MinGW imports for `malloc` and `free`
and preserve exit code 42 under Wine. Exact-main Windows run
[`47587473803`](https://github.com/seifreed/r2morph/actions/runs/47587473803)
revealed that radare2 exposes import thunks as indirect jumps (`FF 25`), not
call sites; neither smoke patched an import. The pass now verifies a thunk's
indirect-jump operand against its IAT entry, then patches callers to the thunk.
The PE32 path validates its RVA-derived pointer against the image base; PE32+
also accepts radare2's `irjmp` classification. Run
[`47590859406`](https://github.com/seifreed/r2morph/actions/runs/47590859406)
then showed that the Windows fixture called the thunk directly and did not
exercise a direct `FF 15` IAT call; its JUnit failed at that fixture assertion
after both imports had been hashed. The x64 fixture now forces `FF 15` calls,
and the pass collects references to both the verified thunk and IAT. The x86
fixture continues to test calls to its verified thunk. Sixteen focused tests,
including both MinGW/Wine executions, pass locally on Python 3.14. Exact-source
platform run [`47604409770`](https://github.com/seifreed/r2morph/actions/runs/47604409770)
passed the native Windows PE x86 and x86-64 APIHashing cases as part of 46
passed tests (11 deselected). This verifies those bounded fixtures only; it
does not establish general PE parity. Failed attempts
warn when no code cave or patchable call site is available, include xref/opcode
summaries, distinguish a missing xref backend from a failed lookup, and restore
unused trampoline bytes. Missing or malformed indirect-jump operands are
rejected without resolving that thunk. Direct `E8` calls and six-byte `FF 15`
calls are patched; the latter become `CS E8 rel32`, preserving instruction
size and the return address. Other opcodes remain unsupported. These previews do
not establish general PE parity.
ELF x86-32 CodeMobility has one experimental fixture that moves a basic block
into executable NOP space and preserves exit code 42. The test uses Unicorn on
non-Linux hosts; it does not establish general ELF x86-32 parity.
PE x86 and x86-64 CodeMobility have bounded preview fixtures with MinGW-built
binaries and file-backed executable NOP caves. They require a block move and
compare exit status and stdout under Wine; native Windows CI also compares
stderr, which Wine's host startup diagnostics make unsuitable for comparison.
Virtual section slack without file-backed bytes is excluded from cave scanning.
These fixtures do not establish general PE parity.
ELF x86-32 FunctionOutlining has one experimental fixture that relocates
non-entry chunks to executable NOP space and preserves exit code 42. The case
uses Unicorn on non-Linux hosts and does not establish general parity.
The Linux x86-64 differential job now requires bounded native cases for NOP
insertion, instruction/register substitution, instruction expansion, constant
unfolding, dead-code injection, control-flow flattening, AntiDisassembly,
PatternSubstitution, CodeVirtualization, ImportObfuscation,
SelfModifyingCode, StringObfuscation, and CodeMobility. Each selected case
requires an applied mutation and checks the fixture's defined native result;
the expansion failure cases instead require no mutation and exact byte
restoration. This evidence remains specific to those fixtures and does not
claim that every ELF x86-64 binary or pass profile is equivalent.
InstructionExpansion supports
replacement sequences only when their assembled bytes fit inside the original
instruction range; it does not relocate code or grow the function. x86 IMUL
rewrites are excluded because their CF/OF behavior differs from shift/add.
If a write or leftover-byte fill fails, the pass restores the original
instruction before continuing and raises if that restoration itself fails.
PE x86 and x86-64 FunctionOutlining have bounded preview fixtures. They relocate
branching functions' non-entry chunks into executable NOP space and preserve
return code and stdout under Wine; Windows CI runs both fixtures natively. This
evidence does not establish general PE support. The Windows differential
workflow also requires both JUnit cases before recording the preview evidence.
Mach-O x86-64 FunctionOutlining has a bounded preview fixture: it relocates one
non-entry chunk to executable NOP space, ad-hoc signs the modified binary, and
compares native exit status, stdout, and stderr. It does not establish general
Mach-O support; the Intel macOS differential workflow requires the case.
Windows differential run [`47258246671`](https://github.com/seifreed/r2morph/actions/runs/47258246671)
passed all 40 required PE cases with zero failures, errors, or skips, including
both FunctionOutlining targets; this remains bounded preview evidence.
PE x86 BlockReordering now has a preview fixture that reorders a branching
function and preserves its outputs across nine inputs under Wine. The test
validates PE integrity and requires an actual mutation. Exact-main Windows PE
run [`47095563354`](https://github.com/seifreed/r2morph/actions/runs/47095563354)
passed its native x86 and x86-64 cases as part of 32 required tests. This
bounded fixture does not establish general PE x86 parity. Functions containing
PE base relocations are skipped because moving their relocation targets
without rewriting the relocation directory can break ASLR; PE reordering also
fails closed if LIEF cannot inspect the image.
The Windows differential smoke requires every case named by its PE evidence
contract and checks the JUnit count against that list. Its pytest filter selects
the x86 and x86-64 ShortJumpPatching cases separately so the platform evidence
validator requires both JUnit rows. The ELF x86-32 aggregate also requires
named rows for APIHashing, CodeMobility, FunctionOutlining, and the bounded
PolymorphicEngine preview; that engine fixture enables only instruction
substitution.
ELF x86-32 ImportTableObfuscation has a bounded `puts@PLT` preview that discovers
the import from a dynamic ELF32 fixture, redirects the call through an
executable-cave stub, and preserves exit code 42 under Unicorn. It remains a
single bounded case and does not establish general ELF32 parity.
Mach-O x86-64 ImportTableObfuscation has a bounded `puts` preview: it discovers
the dyld stub, redirects one call through an executable cave, and preserves
stdout, stderr, and exit status under Rosetta. It does not establish support for
other Mach-O architectures or general cross-platform parity.
Dead-code injection also has bounded native cells for Mach-O ARM64 and ELF
AArch64, plus ELF ARM32/QEMU and ELF x86-32 native cells: it replaces executable
NOP padding with same-register moves, preserving exit behavior and, for Mach-O,
ad-hoc code signing. These do not claim general cross-platform parity.
PE x86 and x86-64 dead-code injection fixtures passed the Windows evidence job
in exact-main run [`46878837425`](https://github.com/seifreed/r2morph/actions/runs/46878837425).
The cells remain preview evidence for bounded NOP-padding replacement and do
not establish general PE parity.
The Windows PE evidence job also validates native x86-64 PatternSubstitution;
its bounded preview case passed in exact-main run
[`46882549069`](https://github.com/seifreed/r2morph/actions/runs/46882549069).
This does not establish general PE parity.
The Intel macOS job passed a native x86-64 PatternSubstitution fixture from the
installed wheel in exact-main run
[`46888381924`](https://github.com/seifreed/r2morph/actions/runs/46888381924/job/143485732215).
The matrix cell remains preview, and this one fixture does not establish general
Mach-O parity.
StackStrings now has one bounded Mach-O x86-64 preview: it rewrites a unique
RIP-relative call argument when an executable cave is available, hides the
string with XOR encoding, and preserves output and exit status in the fixture.
The fixture passed locally under Rosetta on Apple Silicon and in the installed-
wheel Intel macOS smoke in exact-main run
[`46900827109`](https://github.com/seifreed/r2morph/actions/runs/46900827109/job/143529778247).
This does not establish general Mach-O parity.
AntiDisassembly also has a bounded Mach-O x86-64 preview. A native fixture
provides an executable NOP cave and twelve candidate functions, requires an
injected mutation, verifies ad-hoc code signing, and preserves exit code, stdout,
and stderr. It passed locally under Rosetta and in exact-main Intel CI on
Python 3.12, 3.13, and 3.14 (`47024898215`). Its
[hash-pinned manifest](docs/protection-platform-macho-x86-64-anti-disassembly-2026-12-03-47024898215.json)
records the source, workflow, and job outcomes. This case does not establish
general Mach-O parity.
DataFlowMutation also declares experimental Mach-O x86-64 support. Its native
fixture requires one liveness-guided dead-register substitution and checks that
the protected program preserves exit code and output. The exact-main Intel
macOS installed-wheel smoke passed on Python 3.12, 3.13, and 3.14 in run
[`47033979860`](https://github.com/seifreed/r2morph/actions/runs/47033979860).
Its [hash-pinned manifest](docs/protection-platform-macho-x86-64-data-flow-2026-12-03-47033979860.json)
records the source, workflow, and job outcomes. This fixture does not establish
general Mach-O or cross-platform parity.
DataFlowMutation has a separate PE x86-64 preview. A MinGW-built fixture
requires a liveness-guided mutation, validates the repaired PE checksum, and
preserves native output under Wine. Exact-main CI run
[`47044781329`](https://github.com/seifreed/r2morph/actions/runs/47044781329)
passed all 19 jobs, including the native Windows smoke. Its
[hash-pinned manifest](docs/protection-platform-windows-pe-2026-12-03-47044781329.json)
records the source, artifact, job, and JUnit hashes. This single fixture does
not establish general PE parity.
DataFlowMutation also has a separate bounded PE x86 preview. Its MinGW fixture
requires a liveness-guided mutation, repairs the PE checksum, and preserves
native output under Wine. The same exact-main CI run passed the native Windows
x86 smoke. Its [JUnit report](docs/protection-platform-windows-pe-2026-12-03-47044781329/windows-pe-data-flow-mutation-x86.xml)
is pinned in the manifest; this case does not establish general PE x86 parity.
DataFlowMutation adds one experimental ELF x86-32 cell. Its assembly fixture
requires a liveness-guided mutation, and Unicorn emulation preserves exit code
42. Its native Linux smoke passed in the integration job of exact-main run
`47055367166`. This bounded fixture does not establish general ELF x86-32 parity.
AntiDisassembly adds one experimental ELF x86-32 cell. Its fixture requires an
injection into unreachable executable NOP padding and preserves exit code 42
under Unicorn locally. Its native Linux smoke passed in exact-main run
`47055367166`. This bounded fixture does not establish general ELF x86-32
parity.
ShortJumpPatching adds one experimental ELF x86-32 cell. Its fixture requires
an actual `jecxz` expansion, then checks preserved flags and exit code 1 under
Unicorn locally. Its native Linux smoke passed in exact-main run
`47055367166`. This bounded case does not establish general ELF x86-32 parity.
The extended maturity campaign later exposed an inverted `jrcxz` expansion on
an optimized GCC fixture. The pass now routes the taken branch through a local
trampoline and preserves the fallthrough path; regression tests cover both
counter values on ELF x86-64 and preserve behavior in PE x86/x86-64 fixtures
under Wine. This fixes the observed case but does not establish generalized
short-jump equivalence.
StackStrings adds one experimental ELF x86-32 cell for direct cdecl
`push`/`call` references. The pass rewrites the string into an executable code
cave and preserves exit code 42 under Unicorn locally. Exact-main run
`47055367166` found no matching reference in its native Linux smoke. The code
previously always added the ELF load bias; the likely cause is radare2 returning
an already-relocated address. The pass now handles section-relative and
already-relocated addresses, covered by a unit regression test and local
integration run. Exact-main CI run
[`47058630623`](https://github.com/seifreed/r2morph/actions/runs/47058630623)
passed its native Linux integration test with radare2 6.2.2. Malformed ELF
headers fail closed, and this bounded case does not establish general ELF
x86-32 parity.
OpaquePredicates now has one experimental ELF x86-32 fixture. The pass selects
a scratch register only when liveness marks it dead (including `ecx` when `edx`
is live as a possible 32-bit return register), then relocates a safe block
prefix into an executable cave. The integration case requires a real mutation
and preserves exit code 42 under Unicorn locally. The native Linux integration
test passed in exact-main run [`47065478767`](https://github.com/seifreed/r2morph/actions/runs/47065478767),
job 144111462422. The full CI run exposed three stale evidence-summary
assertions, now updated. Exact-source platform run
[`47604409770`](https://github.com/seifreed/r2morph/actions/runs/47604409770)
passed the native ELF x86-32 differential job with this case included. This
bounded case does not establish general ELF x86-32 parity.
OpaquePredicates also has one bounded PE x86 preview. Its MinGW fixture
requires actual predicate insertion, repairs the PE checksum, and compares
exit status and output for six inputs under Wine; native Windows CI also
compares stderr. Its bounded Mach-O x86-64 fixture applies a real mutation,
ad-hoc signs the binary, and preserves six output values under Rosetta; the
exact-main Intel macOS differential job is required for native-runner evidence.
These cases do not establish general PE or Mach-O parity.
StackStrings also has one bounded PE x86-64 preview: it builds a unique string
on the stack with XOR encoding, then a local fixture function verifies the
decoded argument. The result-preservation and literal-absence checks passed
locally under Wine. The exact-main Windows format-differential job also passed
all 23 required cases, including this test, in
[run 46915318697](https://github.com/seifreed/r2morph/actions/runs/46915318697/job/143581608636).
Its hash-pinned [JUnit report](docs/protection-platform-windows-pe-2026-12-02-46915318697.xml)
and [manifest](docs/protection-platform-windows-pe-2026-12-02-46915318697.json)
record zero failures, errors, or skips. This bounded fixture does not establish
general PE parity.
PE x86 now has a separate bounded preview for a direct cdecl `push`/`call` with
caller cleanup. The Wine fixture checks that the mutation occurred, the literal
is hidden, PE integrity is restored, and native execution preserves its result.
The rewrite patches only the relative `call`, leaves the relocation-bearing
`push imm32` intact, and returns to the caller's existing stack cleanup. This
avoids corrupting the call bridge when Windows rebases an ASLR-enabled image.
The native Windows run exposed this relocation issue; the fix passed all three
PE mutation smokes and the full 19-job CI run `47010994570`. Its [hash-bound
manifest and JUnit reports](docs/protection-platform-windows-pe-2026-12-03-47010994570.json)
record the native x86 StackStrings case with no failures or skips. The follow-up
exact-main run [`47015377046`](https://github.com/seifreed/r2morph/actions/runs/47015377046)
also passed all 19 jobs after the fixture began requiring the PE Dynamic Base
flag, keeping the ASLR scenario covered. This bounded preview does not establish
general PE x86 parity.
AntiDisassembly has bounded PE x86 and x86-64 previews for replacing executable
NOP padding with an overlapping decoy while preserving the native result under
Wine. The Windows CI workflow is configured to run these two cases and the PE
x86 StackStrings fixture natively. Its first exact-main run failed while
exposing the MinGW paths, before those cases ran. A follow-up fixed that step
and passed Windows unit tests, but the native fixture step then timed out after
10 minutes. A verbose retry also timed out after 10 minutes, so CI now runs
each native fixture in its own bounded step and requires all three outcomes;
exact-source platform run
[`47604409770`](https://github.com/seifreed/r2morph/actions/runs/47604409770)
passed both native Windows PE AntiDisassembly cases. These remain bounded
fixture results, not general PE parity.
The platform-evidence aggregator maps every currently declared non-official
support cell to a required pass-specific JUnit case; a unit contract compares
those mappings with this matrix so new claims cannot silently lack evidence.
The installed-wheel smoke executes x86-64 Mach-O natively on Intel
`macos-15-intel` and checks instruction and register substitution against
native output. The main-push CI smoke now also requires native block reordering
to preserve exit code, stdout, and stderr across nine command-line inputs.
The Intel installed-wheel smoke also runs all thirteen declared experimental
Mach-O x86-64 pass cases on each Python version in its matrix.
The scheduled/manual platform differential artifact and pass-level evidence
aggregator now require runtime evidence for all thirteen declared Mach-O x86-64
experimental passes before marking those cells complete.
Current-source CI also passed native constant-unfolding and dead-code-injection
smokes in [run 45732733952](https://github.com/seifreed/r2morph/actions/runs/45732733952).
The support matrix records those two pass/target cells as experimental. These
are bounded experimental pass results; they do not
establish full Mach-O or cross-platform parity. It runs in a fresh pytest
process. Apple Silicon CI checks the installed package without claiming
Rosetta x86-64 execution coverage.
`parity_gap_scope` names only formats and architectures whose target evidence
is incomplete, and becomes empty when every non-official target is fully
evidenced. This is a readiness calculation; it does not itself add compatibility
evidence.
The workflow selection is covered by
[`test_macos_native_macho_smoke_runs_in_a_fresh_bounded_pytest_process`](tests/unit/test_macos_macho_smoke_workflow_contract.py).
On source `848d0f5b`, the complete native ARM64 Mach-O integration module passed
12/12 cases on macOS ARM64 with Python 3.13.11 and Clang 23.1.5, including
native-output preservation, compiled control-flow/memory fixtures, and rejection
of an unrepresentable immediate. The hash-bound
[`local report`](docs/protection-platform-macos-arm64-local-2026-11-16-848d0f5b.json)
records the source, fixture, and test hashes. This is bounded evidence from one
host and does not establish full Mach-O pass parity or cross-platform parity.
The native ARM64 Mach-O string-obfuscation smoke now passes on Apple Silicon:
it mutates an unreferenced string, preserves the referenced output string, and
verifies ad-hoc signing and runtime output. Since radare2 misses some ARM64
data xrefs, this path also scans analyzed instruction operands and fails closed
if the scan or section metadata is incomplete; file-offset operands are mapped
through section `paddr`/`vaddr` so Mach-O references are still recognized when
the image virtual address differs from its file offset. The matching Intel
x86-64 native smoke passed 3/3 cases for instruction substitution, register
substitution, and string obfuscation in
[differential workflow 45480009561](https://github.com/seifreed/r2morph/actions/runs/45480009561).
These are experimental checks, not full Mach-O or cross-platform parity; the
string-obfuscation pass does not generate runtime decode stubs. The ARM64
current-main CI result is retained in the [hash-bound smoke report](docs/protection-macho-arm64-string-2026-11-24-a4f4dcba.json)
and its [JUnit case](docs/protection-macho-arm64-string-2026-11-24-a4f4dcba.xml);
the Intel result is in its [hash-bound report](docs/protection-macho-x86-64-native-2026-11-24-a4f4dcba.json)
and [JUnit report](docs/protection-macho-x86-64-native-2026-11-24-a4f4dcba.xml).
The same workflow's six bounded platform slices passed 78/78 cases across
Mach-O ARM64/x86-64, Windows PE, and ELF ARM32/ARM64/x86-32. The
[hash-bound preview manifest](docs/protection-platform-preview-2026-11-24-45480009561.json)
links each JUnit report; this is preview evidence, not full pass-by-platform
parity.
An earlier captured preview, [`45531042241`](https://github.com/seifreed/r2morph/actions/runs/45531042241),
also contains six sanitized JUnit reports with 78/78 cases passing. The
[summary](docs/protection-platform-preview-2026-11-25-45531042241/summary.json)
pins its source and report hashes; the workflow was still in progress when
captured, so this is historical bounded evidence and does not supersede the
later completed campaign or close cross-platform parity.
The preview ELF differential matrix now includes instruction expansion both
alone and after NOP insertion on ARM32, AArch64, and x86-32, alongside the
existing substitution, register, and constant-unfolding cases. These tests
extend regression coverage for declared experimental targets; they do not
promote those targets or establish full cross-platform parity until the
updated workflow completes and its artifacts are reviewed. Expansion cases on
ARM32, AArch64, and x86-32 use dedicated basic and branching fixtures containing
eligible shift instructions, and require the expansion pass to apply before
comparing the original and mutated execution results.
The later current-source partial run
[`45528080704`](https://github.com/seifreed/r2morph/actions/runs/45528080704)
captured 78/78 passing cases across six platform smoke slices, 963/963 passing
VM fixture-seed cases across 23/24 shards, and 19/48 Linux ELF x86-64
core/extended shard-seed cells (4,320 core and 5,184 extended classified runs).
Those captured differential rows had complete evidence and zero errors or
semantic failures. The workflow was later canceled before completion; this
does not establish full pass-by-platform parity or promote experimental
targets to official support. Its [hash-bound partial report](docs/protection-differential-partial-2026-11-25-45528080704/summary.json)
preserves the scope and open gates.
Differential workflow run `43949336892` on source `6c60d58d` completed five
preview jobs with 76/76 cases passed: macOS ARM64 (37), Windows PE (18), ELF
ARM32 (6), ELF ARM64 (7), and ELF x86-32 (8). Their JUnit hashes are pinned in
the [`partial platform report`](docs/protection-platform-partial-run-2026-11-16-43949336892.json).
The full workflow has since completed successfully (85/85 jobs); its aggregate
confirms all five platform reports are complete, with no failures, errors, or
skips. The [`completed run report`](docs/protection-platform-completed-run-2026-11-16-43949336892.json)
pins the aggregate hash. These bounded preview cases do not establish complete
pass parity or promote preview targets to official support.
The local release validation for source commit `2c50cff3` built and installed
the `0.4.0-alpha.3` wheel on Python 3.12/macOS ARM64, passed the complete test
suite (7,006 passed, 226 skipped), validated the wheel and sdist with Twine,
and generated a vulnerability-free CycloneDX SBOM. This does not replace the
Linux release workflow, GitHub provenance attestation, current human signoff,
or the still-open 1.0 readiness gates; details and artifact hashes are in
[`docs/release-validation-local-2026-11-16-2c50cff3.json`](docs/release-validation-local-2026-11-16-2c50cff3.json).
The `9abd69e` source also built both package artifacts and passed an installed-wheel
smoke on Python 3.13.11/macOS arm64: import, CLI version, and 318 public API and
import-safety tests passed. This bounded run did not execute the full suite or
release audit; its artifact hashes and scope are recorded in
[`docs/wheel-smoke-local-2026-11-17-9abd69e9.json`](docs/wheel-smoke-local-2026-11-17-9abd69e9.json).
The `b20a56c2` release check rebuilt the current wheel and sdist, passed Twine,
repeated the installed-wheel smoke and recorded the full local suite result.
The direct `pip-audit -r requirements.txt` path could not bootstrap its
temporary environment (`ensurepip` exited with SIGABRT). Resolving the declared
requirements with `uv` into a hash-pinned macOS arm64/Python 3.13 manifest and
auditing that manifest with `pip-audit --disable-pip` passed with no known
vulnerabilities across 118 components. The pinned manifest and CycloneDX output
are recorded with their hashes; this covers that one platform resolution, not
the release workflow SBOM or other platform matrices. Provenance and Linux
release checks remain pending. See the [hash-bound local release report](docs/release-validation-local-2026-11-17-b20a56c2.json).
The latest local release check on source `5f414ed0` rebuilt the `0.4.0-alpha.3`
wheel and sdist, passed Twine, and generated a 114-component CycloneDX SBOM;
`pip-audit -r requirements.txt` found no known vulnerabilities. The full
checkout unit suite passed 5,845 tests (12 skipped), and the installed wheel
passed the 318-test package smoke. The pinned
[`local release report`](docs/release-validation-local-2026-11-20-5f414ed.json)
records artifact hashes and open limits. GitHub CI was still pending for that
source when measured; no provenance was generated and nothing was published.
On source `aa20dde5`, a clean Python 3.14.10/macOS arm64 environment built the
wheel and sdist, passed `twine check` for both, and installed the wheel with
successful package import and CLI version checks. This bounded packaging smoke
was followed by the full suite against the installed wheel: 7,294 passed,
241 skipped, and zero failed in 774.96 seconds with warnings treated as errors.
The test tree was reconstructed from the same source commit and included its
`.gitattributes` contract. This does not generate an SBOM, attest provenance,
or refresh human signoff; hashes and commands are in the
[`local packaging report`](docs/release-validation-local-2026-11-25-aa20dde5.json).
The subsequent CI run for current `main` (`4949a003`, GitHub run
[`45556357218`](https://github.com/seifreed/r2morph/actions/runs/45556357218))
completed all 19 jobs successfully, including Linux, macOS, Windows, Python
3.12–3.14, lint, typecheck, installed-wheel smoke, and property/fuzz checks.
This validates that commit's CI matrix; it does not establish full mutation
parity or close the stable-release gates.
The dependency resolution audit now also covers Linux x86-64 on Python 3.12 and
3.13 plus Windows x86-64 on Python 3.13, alongside the macOS arm64/Python 3.13
target. All four hash-pinned manifests passed with zero known vulnerabilities
across 442 platform-specific component entries. Linux uses the `manylinux_2_34`
resolution because the development requirements include `triton-library`; this
does not set the package's runtime glibc floor. Manifests, SBOMs, hashes, and
scope limits are in the [dependency audit matrix](docs/dependency-audit-matrix-2026-11-17-51ab5ffb.json).
The hash-pinned requirement outputs are archived as `.requirements.snapshot`
files so GitHub does not treat historical audit evidence as active install
manifests; their original bytes and recorded hashes are preserved.
On source `49279456`, the standalone release-contract check passed and all 158
release-contract/readiness tests passed under Python 3.13.17/macOS arm64 with
the local Keystone and angr dependencies available. This verifies the current
alpha contract and confirms the three stable-major blockers remain enforced; it
does not build a release or complete the stable-release gates. See the
[hash-bound check record](docs/release-contract-check-local-2026-11-24-49279456.json).
The scheduled extended maturity smoke now records output-size,
transform-duration, runtime-duration, and static metric summaries for every
selected pass. The same summary now records 0 with no independent
false-positive measurement,
0 with no independent decompiler-effectiveness measurement,
0 without contractual composition support, and no remaining affected-instruction catalogue gap.
The reproducible GCC/Clang corpus and its build manifest live in the public
[`r2morph-corpus`](https://github.com/seifreed/r2morph-corpus) repository.
The successful 85-job differential workflow for source commit `b20a56c2`
measured 360 compatibility samples, 10/10 corpus passes, 12/12 extended
maturity passes, and 48 VM semantic-contract shards. It found no differential
failures in its Linux x86-64 ELF scope; transformations omitted for ineligible
samples are counted in the reports. Licensed decompiler checks were omitted,
and PE, Mach-O, x86, ARM, and AArch64 remain outside this run's scope, so these
results do not close the analyzer or cross-platform gates. The hash-checked
compressed reports and precise counts are recorded in
[`docs/differential-run-2026-11-17-44081385675-summary.json`](docs/differential-run-2026-11-17-44081385675-summary.json).
VM semantic campaign rows that cannot virtualize any function retain the
rejected function and instruction diagnostics, including capability and
reason, so unsupported fixtures can be traced to a concrete blocker. Computed
jump diagnostics distinguish a disabled feature from an enabled dispatch that
the current analysis could not prove. If radare2 omits switch edges, dispatch
lifting also gathers resolved case blocks in the same executable section,
bounded by the next known function start; unresolved and out-of-range targets
remain rejected. A masked switch index bounds table reading only when the mask
and indirect jump share a basic block and no intervening instruction changes
that index.
Direct calls whose ABI contract is unproven are rejected before writes when
partial virtualization is disabled (the default). The diagnostic identifies
the call address and `calls` capability; a regression test confirms zero
output bytes and no partially virtualized function. This validates safe
rejection and does not add direct-call virtualization support.

Linux integration coverage compiles a dense 16-case Clang `-O2`
switch with in-function arithmetic destinations, asserts that the analyzer
resolves exactly 16 table entries, and requires full VM virtualization with
native output parity.
The same differential workflow passed again on current source commit `1cf52005`
in run [44213229027](https://github.com/seifreed/r2morph/actions/runs/44213229027).
Its 85 jobs completed successfully; artifacts report zero failures or errors
across 5,540 core differential classifications, 7,572 extended-maturity
classifications, 2,450 VM-semantic tests, 1,288 composition tests, and 1,728
differential-fuzz cases. Supplemental cross-format smoke reported 2,146 cases,
including 290 skipped cases. These bounded results do not close cross-platform,
required-analyzer, or resistance gates; Binary Ninja remains unavailable without a
valid license and is optional for release signoff. Other required-analyzer gaps
continue to block the analyzer-coverage gate. See the [current-run evidence summary](docs/differential-run-2026-11-18-44213229027-summary.json).

A local current-source analyzer sample applied `CodeVirtualization` to one ELF
fixture. IDA Pro 9.5 completed analysis and decompilation for both original and
protected binaries (1→2 functions, 4→30 pseudocode lines, zero decompiler
errors). Six of nine analyzer slots completed; Binary Ninja, Triton, and Ghidra
were unavailable. This single-fixture result does not establish generalized
resistance or close any 1.0 gate. See the [hash-bound summary](docs/protection-adversarial-current-source-ida-one-fixture-2026-11-25-summary.json)
and [report](docs/protection-adversarial-current-source-ida-one-fixture-2026-11-25.json).

A follow-up on source `9c917795` virtualized one function in the same fixture.
Unicorn returned exit code 45 for both binaries, and IDA/Hex-Rays through the
local MCP completed analysis and decompilation for both. The hash-bound
[supplement](docs/protection-adversarial-current-source-ida-one-fixture-2026-11-25-9c917.json)
records that Ghidra 12.2 headless also completed analysis and decompilation;
the CLI benchmark still lacked an IDA executable. angr, Triton, and Binary
Ninja were unavailable. This one-fixture check does not close analyzer-coverage
or resistance gates.

On current `main` (`d15c33bd`), the CLI benchmark measured all 22 passes on
that one ELF fixture: IDA Pro 9.5 and Ghidra 12.2 each completed 22/22 rows
without tool errors, and IDA reported zero decompiler errors. Across all nine
analyzer slots, 154/198 rows completed, 44 were unavailable, and none errored.
Only CodeVirtualization and InstructionSubstitution applied to this fixture;
the other 20 passes were no-ops. Binary Ninja remained optional and unavailable
without a license; Triton was unavailable and remains a required analyzer gap.
This hash-bound, one-fixture evidence does not establish corpus coverage,
semantic equivalence, or generalized resistance. See the [summary](docs/protection-adversarial-local-current-main-allpasses-one-fixture-2026-11-26-d15c33-summary.json),
[compressed report](docs/protection-adversarial-local-current-main-allpasses-one-fixture-2026-11-26-d15c33.json.gz),
and [regression test](tests/unit/test_published_current_main_allpasses_one_fixture_d15c33.py).

Two repository-only shards (0 and 1 of 32) on source commits `14e8e052` and
`45a58d95` covered 12 ELF fixtures across all 22 passes. The product source and
benchmark scripts were identical across those commits. IDA Pro and Ghidra each
completed 264/264 rows without errors. Across nine analyzer slots, 2,376 rows
were classified: 1,848 completed, 528 unavailable, zero errors, and no missing
rows. The unavailable rows were Triton (required) and Binary Ninja (optional).
These two shards exclude the remaining repository fixtures and the generated
ELF/C++ corpus, which requires a Linux x86-64 toolchain; the analyzer and release
gates remain open. See the [combined summary](docs/protection-adversarial-local-current-main-repository-shards-00-01-2026-11-26-summary.json),
[shard 0 report](docs/protection-adversarial-local-current-main-repository-shard-00-2026-11-26-14e8e0.json.gz),
[shard 1 report](docs/protection-adversarial-local-current-main-repository-shard-01-2026-11-26-45a58d.json.gz),
and [regression test](tests/unit/test_published_current_main_repository_shards_00_01_45a58d.py).

A current-main rerun of repository shard 1/32 on `7096f07c` used the updated
benchmark scripts. It covered six ELF x86-64 fixtures and 22 passes: 132 pass
rows, 13 applied transformations, zero pass errors, and no missing rows. Of
1,188 analyzer rows, 924 completed without errors. IDA Pro 9.5 and Ghidra 12.2
each completed all 132 rows. Triton was unavailable on this macOS ARM64 host
(required for the full analyzer gate); Binary Ninja was unavailable and remains
optional. The benchmark script tree differs from the November shards, so this
result is not aggregated with them. It does not establish semantic equivalence,
cross-platform parity, or generalized resistance. See the [hash-bound
summary](docs/protection-adversarial-local-current-main-repository-shard-01-2026-12-02-7096f07-summary.json),
[compressed report](docs/protection-adversarial-local-current-main-repository-shard-01-2026-12-02-7096f07.json.gz),
[replay bundle](docs/protection-adversarial-local-current-main-repository-shard-01-2026-12-02-7096f07-artifacts.tar.gz),
and [regression test](tests/unit/test_published_current_main_adversarial_repository_shard_01_7096f07.py).

Shard 2/32 on `c4b35817` covers five additional fixtures across the same 22
passes. It classified 110 pass rows with 11 applied transformations and zero
errors; 770/990 analyzer rows completed without errors. IDA and Ghidra each
completed 110 rows. Triton (required) and Binary Ninja (optional) were
unavailable. The [hash-bound summary](docs/protection-adversarial-local-current-main-repository-shard-02-2026-12-02-c4b3581-summary.json),
[compressed report](docs/protection-adversarial-local-current-main-repository-shard-02-2026-12-02-c4b3581.json.gz),
[replay bundle](docs/protection-adversarial-local-current-main-repository-shard-02-2026-12-02-c4b3581-artifacts.tar.gz),
and [regression test](tests/unit/test_published_current_main_adversarial_repository_shard_02_c4b3581.py)
pin the fixture hashes and analyzer results. The analyzer, parity, and
resistance gates remain open.

Those preserved shard 1 and 2 binary pairs were subsequently replayed with
Triton `1.0.0rc4` in an x86-64 Linux container using the same analyzer metric
as the benchmark. All 242 original/protected pairs completed (132 from shard 1,
110 from shard 2), with no analyzer errors; pair hashes match the published
replay manifests. This closes Triton availability only for these two bounded
shards. The full analyzer corpus, cross-platform parity, and resistance gates
remain open. See the [hash-bound replay report](docs/protection-adversarial-triton-current-main-shards-01-02-2026-12-02.json),
[release blocker entry](docs/release-blockers.md#current-main-triton-replay-for-repository-shards-1-and-2--2026-12-02),
and [integrity test](tests/unit/test_published_current_main_triton_shards_01_02.py).

Corrected adversarial workflow `46804665651` has also produced a validated
shard 3/32. The 12 fixtures × 22 passes yielded 264 rows; IDA Pro 9.5 replayed
all 264 original/protected pairs with zero errors and zero decompiler error
delta. Eight passes had no applied transformation in this shard, so it does not
demonstrate resistance for them. The 32-shard campaign and analyzer, parity, and
resistance gates remain open. See the [hash-bound summary](docs/protection-adversarial-current-main-shard-03-2026-12-02-8c8cd25-summary.json),
[merged report](docs/protection-adversarial-current-main-shard-03-2026-12-02-8c8cd25.json.gz),
[replay inputs](docs/protection-adversarial-current-main-shard-03-2026-12-02-8c8cd25-replay-inputs.tar.gz),
and [integrity test](tests/unit/test_published_current_main_adversarial_ida_shard_03.py).

IDA Pro replay is now complete for shards 1, 2, 5, 6, and 7 of the same run:
1,320/1,320 rows across 60 repository fixtures and 22 passes, with zero IDA
errors and zero decompiler error-count delta. Six to eight passes per shard had
no applied transformation, so the evidence remains bounded and does not close
the general resistance gate. See the [hash-bound summary](docs/protection-adversarial-current-main-ida-shards-01-02-05-06-07-2026-12-02-8c8cd25-summary.json),
[replay report](docs/protection-adversarial-current-main-ida-shards-01-02-05-06-07-2026-12-02-8c8cd25.json.gz),
[source inputs](docs/protection-adversarial-current-main-ida-shards-01-02-05-06-07-2026-12-02-8c8cd25-inputs.tar.gz),
and [integrity test](tests/unit/test_published_current_main_adversarial_ida_shards_01_02_05_06_07.py).

A further five shards (0, 9, 10, 11, and 13) add 1,254/1,254 IDA rows across
56 fixtures and 22 passes. IDA reported no errors or decompiler error-count
delta. Shards 10, 11, and 13 contain 11 fixtures each (242 rows); shards 0 and
9 contain 12 fixtures each (264 rows). Five to eight passes per shard had no
applied transformation, so this evidence does not close the resistance gate.
See the [hash-bound summary](docs/protection-adversarial-current-main-ida-shards-00-09-10-11-13-2026-12-02-8c8cd25-summary.json),
[replay report](docs/protection-adversarial-current-main-ida-shards-00-09-10-11-13-2026-12-02-8c8cd25.json.gz),
[source inputs](docs/protection-adversarial-current-main-ida-shards-00-09-10-11-13-2026-12-02-8c8cd25-inputs.tar.gz),
and [integrity test](tests/unit/test_published_current_main_adversarial_ida_shards_00_09_10_11_13.py).

A third repository-only shard (2 of 32) on source `68dd840a` covers five more
fixtures across the same 22 passes. IDA Pro 9.5 and Ghidra 12.2 each completed
110/110 rows without errors. In total, 770/990 analyzer rows completed; all
110 Triton rows remain unavailable (required), while 110 Binary Ninja rows are
optional and unavailable. All pass and analyzer rows are present, with no
errors; 11/110 fixture-pass rows applied a transformation. This bounded result
does not close the analyzer gate or establish generalized resistance. See the
[hash-bound summary](docs/protection-adversarial-local-current-main-repository-shard-02-2026-11-26-68dd840-summary.json),
[compressed report](docs/protection-adversarial-local-current-main-repository-shard-02-2026-11-26-68dd840.json.gz),
and [regression test](tests/unit/test_published_current_main_repository_shard_02_68dd840.py).

A fourth repository-only shard (3 of 32) on source `9ff28e1e` covers five
additional fixtures across the 22 passes. IDA Pro 9.5 and Ghidra 12.2 again
completed 110/110 rows each without errors. Overall, 770/990 analyzer rows
completed, with zero errors or missing rows; Triton (required) and Binary Ninja
(optional) were unavailable for 110 rows each. Nine fixture-pass rows applied
a transformation. This bounded shard does not close the analyzer or resistance
gates. See the [hash-bound summary](docs/protection-adversarial-local-current-main-repository-shard-03-2026-11-26-9ff28e1-summary.json),
[compressed report](docs/protection-adversarial-local-current-main-repository-shard-03-2026-11-26-9ff28e1.json.gz),
and [regression test](tests/unit/test_published_current_main_repository_shard_03_9ff28e1.py).

Across shards 0–9, 52 unique fixtures have 10,296 analyzer rows: 8,008
completed, 2,288 unavailable, zero errors, and no missing rows. IDA Pro and
Ghidra completed all 1,144 rows each. Triton accounts for 1,144 required
unavailable rows; Binary Ninja accounts for 1,144 optional rows. The [aggregate
summary](docs/protection-adversarial-local-current-main-repository-shards-00-09-2026-11-26-summary.json)
records the benchmark-script revision boundary and source-tree hashes. Ten of
32 fixture shards are covered, so this does not close the analyzer gate.

Adversarial corpus reports now bind each shard to its Python version,
platform/architecture, `PYTHONHASHSEED`, and radare2 version. The aggregate
rejects shards whose recorded environments differ. A matched Linux ELF sample
produced different virtualized bytes under radare2 6.2.2 and 6.2.6, so analyzer
measurements are comparable only when they refer to the same protected-binary
hash.

Binary Ninja is an optional, informational analyzer slot. Its missing license
does not block benchmarks or release signoff; no Binary Ninja license is
required or requested. Earlier campaigns left the analyzer gate open for
required Triton rows and incomplete corpus coverage.
Benchmark reports retain optional analyzer outcomes in availability diagnostics
but exclude them from `adversarial_evidence_blockers`.

The updated blocker behavior was measured on repository shard 5/32: IDA Pro 9.5
and Ghidra 12.2 completed all 110 rows each; 110 Triton rows remain required
and unavailable. Binary Ninja's 110 unavailable rows remain visible in tool
diagnostics and are absent from blocker totals. Nine of 110 pass-fixture rows
applied a transformation. See the [shard summary](docs/protection-adversarial-local-current-main-repository-shard-05-2026-11-26-2cf345c8-summary.json),
[compressed report](docs/protection-adversarial-local-current-main-repository-shard-05-2026-11-26-2cf345c8.json.gz),
and [regression test](tests/unit/test_published_current_main_repository_shards_00_05_20261126.py).

Shard 6/32 measured five more fixtures across all 22 passes. IDA Pro and
Ghidra completed 110/110 rows each; 110 Triton rows were unavailable and
remain required. Binary Ninja's 110 unavailable rows remain diagnostic only
and do not appear in blocker totals. Five of 110 pass-fixture rows applied a
transformation. See the [shard summary](docs/protection-adversarial-local-current-main-repository-shard-06-2026-11-26-06e2a344-summary.json),
[compressed report](docs/protection-adversarial-local-current-main-repository-shard-06-2026-11-26-06e2a344.json.gz),
and [regression test](tests/unit/test_published_current_main_repository_shards_00_06_20261126.py).

Shard 7/32 measured five additional fixtures across all 22 passes. IDA Pro and
Ghidra each completed 110/110 rows; Triton remained unavailable for 110
required rows. Binary Ninja's 110 unavailable rows are preserved as diagnostics
and excluded from blocker totals. Nine of 110 pass-fixture rows applied a
transformation. See the [shard summary](docs/protection-adversarial-local-current-main-repository-shard-07-2026-11-26-ba677ef7-summary.json),
[compressed report](docs/protection-adversarial-local-current-main-repository-shard-07-2026-11-26-ba677ef7.json.gz),
and [regression test](tests/unit/test_published_current_main_repository_shards_00_07_20261126.py).

Shard 8/32 measured five more fixtures across all 22 passes. IDA Pro and Ghidra
each completed 110/110 rows; 110 Triton rows remain unavailable and required.
Binary Ninja's 110 unavailable rows remain diagnostic only and are excluded
from blocker totals. Twelve of 110 pass-fixture rows applied a transformation.
See the [shard summary](docs/protection-adversarial-local-current-main-repository-shard-08-2026-11-26-3eead60d-summary.json),
[compressed report](docs/protection-adversarial-local-current-main-repository-shard-08-2026-11-26-3eead60d.json.gz),
and [regression test](tests/unit/test_published_current_main_repository_shards_00_08_20261126.py).

Shard 9/32 measured five additional fixtures. IDA Pro and Ghidra each completed
110/110 rows; 110 Triton rows remain unavailable and required. Binary Ninja's
110 unavailable rows remain visible in diagnostics and are excluded from
blocker totals. Twelve of 110 pass-fixture rows applied a transformation. See
the [shard summary](docs/protection-adversarial-local-current-main-repository-shard-09-2026-11-26-390787dc-summary.json),
[compressed report](docs/protection-adversarial-local-current-main-repository-shard-09-2026-11-26-390787dc.json.gz),
and [regression test](tests/unit/test_published_current_main_repository_shards_00_09_20261126.py).

The completed [differential campaign 46784779797](https://github.com/seifreed/r2morph/actions/runs/46784779797)
passed 86/86 jobs. It classified 10,860 core and 13,032 extended Linux ELF
x86-64 pass-seed runs with complete evidence, zero transformation errors, and
zero semantic mismatches; omitted transformations remain counted as omissions.
The campaign also passed 370 public compatibility samples across six passes,
2,220 radare2 static-recovery measurements, 1,005 VM/QEMU fixture-seed pairs,
46 composition cases, and 81 bounded cases across six platform previews. The
[hash-bound manifest](docs/differential-run-2026-12-02-46784779797.json) and
[regression test](tests/unit/test_published_differential_run_46784779797.py)
pin reports, archive digests, and limits. The campaign's `r2morph` and `scripts`
trees match current main; the exact-current-main CI run
[46788924548](https://github.com/seifreed/r2morph/actions/runs/46788924548)
also passed 19/19 jobs. These results do not establish full pass-by-platform
parity or generalized resistance; the maturity report retains 22 decompiler
blockers. The required-analyzer, parity, and published-resistance gates remain
open. Binary Ninja remains optional.

The exact current-main commit `baf550a9c8b869c08dfe602f47a1285a236221d0`
also passed all 19 CI jobs in [run 46799399050](https://github.com/seifreed/r2morph/actions/runs/46799399050).
This verifies the published differential-evidence commit, without closing the
analyzer, cross-platform parity, or resistance gates.

The first 32-shard adversarial attempt on source `f79ad63a` exposed a workflow
validator inconsistency: its duplicated blocker calculation treated unavailable
optional Binary Ninja as a failure. The validator now uses the benchmark's
shared blocker calculation, which excludes optional analyzer availability.
That earlier run is not completion evidence; a run on the fix is still needed.

### Instruction Equivalence Rules

- **x86/x86_64**: 100+ rules in `x86_rules.yaml` - bidirectional groups covering zero registers, self-moves, flag-preserving patterns, XOR/SUB equivalence
- **ARM32**: 10+ groups in `arm_rules.yaml` - zero, increment, decrement, self-move, shift, negate, double, compare for r0-r11
- **ARM64**: Register classes defined in `arm64_rules.yaml`

---

## Mutation Passes

### Tier 1 (official target)

| Pass | CLI Flag | Description |
|------|----------|-------------|
| **NOP Insertion** | `-m nop` | Replaces redundant instructions with benign equivalents; in x86-64 it excludes 32-bit self-moves because those zero-extend the destination register |
| **Instruction Substitution** | `-m substitute` | Replaces instructions with semantically equivalent alternatives |
| **Register Substitution** | `-m register` | Substitutes registers via liveness analysis |
| **Instruction Expansion** | `-m expand` | Expands supported instructions into validated equivalent sequences |
| **Block Reordering** | `-m block`; ELF AArch64 and Mach-O ARM32 A32 bounded emulation previews | Reorders eligible basic blocks with validated jump repair; ELF AArch64 accepts only relocation-free static `ET_EXEC` leaf functions and verifies full machine state and rollback under Unicorn. Mach-O ARM32 accepts only closed A32 CFGs in little-endian `MH_OBJECT` fixtures without relocation, unwind metadata, or external xrefs, then checks architectural state under Unicorn; no native ARM execution is claimed |

The x86-64 ELF and native macOS Mach-O NOP smoke fixtures use `mov rax, rax`
for a redundant self-move candidate; `mov eax, eax` is intentionally
ineligible because it zero-extends into RAX.

### Experimental (working, limited testing)

| Pass | Surface | Description |
|------|----------|-------------|
| **Dead Code Injection** | engine-only | Replaces executable NOP padding with register self-moves that preserve state; trap instructions and arbitrary unreachable-block insertion are not supported |
| **Control Flow Flattening** | engine-only; ELF x86-32, PE x86/x86-64, and Mach-O x86-64 bounded previews plus Mach-O ARM32 A32 emulation preview | Inserts flag-safe predicates and jump obfuscation; Mach-O ARM32 replaces only verified A32 NOP runs with a branch over dead instructions in `MH_OBJECT` fixtures; Unicorn checks registers, CPSR, stack, and PC across 64 inputs. No native ARM32 execution claim |
| **Opaque Predicates** | engine-only; ELF x86-32 experimental, PE x86/x86-64, and Mach-O x86-64 bounded previews | Writes liveness-safe opaque predicates into basic blocks; PE fixtures preserve six runtime inputs under Wine and the Mach-O fixture preserves six outputs under Rosetta |
| **Code Virtualization** | engine-only; bounded ELF x86-32, PE/Mach-O x86, PE ARMNT Thumb, and PE/Mach-O AArch64 previews | Translates supported instructions to VM bytecode; ELF x86-32 is limited to fixed-image static ELF32 i386 functions made of `MOV EAX, imm32` operations and `RET`, and rejects malformed `p_align` and exact or page-rounded `PT_LOAD` aliases of `.text` |
| **Anti-Disassembly** | engine-only; ELF AArch64 and ARM32 A32 emulation, and PE/Mach-O x86 previews | Replaces verified executable NOP padding with a bounded branch-over-decoy sequence; ELF AArch64 and ELF ARM32 A32 validate emulated state and reject unsafe loader mappings, relocations, or partial writes; no native ARM execution is claimed |
| **Data Flow Mutation** | engine-only; bounded Mach-O ARM32 A32 preview | Data flow analysis-driven safe substitutions; ARM32 accepts only MOV-register leaves ending in `bx lr` |
| **Short Jump Patching** | engine-only | Expands short-only branches with flag-preserving local guards; experimental on ELF x86-64 and preview on PE x86/x86-64 and Mach-O x86-64 |
| **Constant Unfolding** | engine-only | Unfolds constant expressions into multi-instruction equivalents |
| **Code Mobility** | engine-only; ELF x86/x86-64 experimental; PE x86/x86-64 and Mach-O x86-64 preview; Mach-O ARM32 A32 bounded emulation preview | Relocates supported x86 blocks to code caves; the Mach-O ARM32 preview moves terminal register-only A32 blocks within `__text` in `MH_OBJECT` fixtures and compares architectural state under Unicorn |
| **Function Outlining** | engine-only; ELF x86/x86-64 experimental; PE x86/x86-64 and Mach-O x86-64 preview; ELF32 ARM/A32 static `ET_EXEC` bounded emulation; Mach-O ARM32 A32 bounded emulation preview | Distributes supported x86 chunks; ELF ARM32 outlines supported A32 leaves and ignores a radare2 auto-function only when it is unowned, all-zero, and unreferenced. Its fixture injects that auto-function record because R2 builds differ in discovering zero padding. Mach-O ARM32 moves only terminal register-only A32 blocks in little-endian `MH_OBJECT` fixtures to unreferenced `__text` caves and compares state under Unicorn |
| **API Hashing** | engine-only; ELF x86/x86-64 experimental; Mach-O x86-64 and PE x86/x86-64 bounded previews; Mach-O AArch64 and ARM32 A32 bounded previews | Verified import hashes route to known imports; Mach-O ARM32 requires at least two imports and a guarded `__text` cave, then Unicorn checks distinct dispatch targets, arguments, LR, preserved registers, and returns. This does not resolve exports dynamically or demonstrate dyld/native execution |
| **Import Obfuscation** | engine-only; ELF x86-32/x86-64 and Mach-O x86-64 native-import previews; ELF ARM32 A32 and ELF64 AArch64 bounded synthetic-PLT emulation previews; PE x86/x86-64 bounded previews; PE ARMNT Thumb, Mach-O i386, and Mach-O ARM32 A32 synthetic-metadata emulation previews | ELF x86-32/x86-64 and Mach-O x86-64 discover `puts` from real import tables; ELF ARM32/A32 and AArch64 fixtures model verified `R_ARM_JUMP_SLOT`/`R_AARCH64_JUMP_SLOT` calls with Unicorn PLT hooks and do not demonstrate runtime loader resolution or native ARM execution. PE fixtures discover `puts` thunks on both architectures. PE ARMNT checks a redirected Thumb call under Unicorn; Mach-O import stubs normalize file offsets into the selected section-VA domain before matching references, while the i386 and ARM32 fixtures load bytes from their file mappings and model a lazy pointer target. These fixtures do not demonstrate dyld binding or native execution, and the bounded results do not establish general format parity |
| **Self-Modifying Code** | engine-only; bounded ELF ARM32/A32 and AArch64 plus PE ARM64 emulation previews | XOR-encrypts eligible straight-line bodies on ELF x86/x86-64 and fixed-base PE x86/x86-64 with verified `VirtualProtect`; ELF AArch64 and ARM32 accept bounded static `ET_EXEC` leaf bodies and require the `single_threaded_initialization` opt-in; Unicorn models permission changes and checks cache-maintenance requests. PE ARM64 requires verified `VirtualProtect`/`FlushInstructionCache` imports. These previews do not establish native ARM kernel behavior |
| **Stack Strings** | engine-only; bounded ELF ARM32, PE ARMNT Thumb, and Mach-O ARM32 A32 previews | Rebuilds supported literals on the stack at runtime; ELF ARM32 accepts fixed, relocation-free A32 literal-pool `r0`/`BL` references; ARMNT accepts a direct `r0` literal reference followed by `BL`; Mach-O A32 accepts only fixed `MH_PRELOAD` files; the bounded ARM32 profiles support XOR_SINGLE or ADD_SHIFT |
| **String Obfuscation** | engine-only | Encodes only unreferenced strings; PE reference checks normalize RVAs with ImageBase; experimental and no runtime decoder |
| **Pattern Substitution** | engine-only | Applies size-preserving byte-pattern substitutions |
| **Polymorphic Engine** | engine-only; Mach-O x86-64 and PE ARMNT Thumb emulation previews; Mach-O ARM32 A32 substitution-only preview | Orchestrates experimental passes; PE ARMNT, PE ARM64, and Mach-O ARM32 fixtures exercise only `PatternSubstitution` and compare emulated architectural state; the default multi-stage profile and native Windows ARM execution are not established |

Seeded engine handlers can use equivalent structural forms for byte-field loads
(`movzx` or zero-then-byte-load) and XMM memory moves (`movups` or `movdqu`).
Both forms preserve guest-visible flags. This expands generated handler shapes;
it is not a resistance guarantee, and cross-seed similarity measurements remain
bounded evidence.

The experimental region VM lowers register-form BMI2 `shlx` and immediate
form `rorx` while preserving guest flags. It also supports VEX.128 memory-form
`vmovd` loads, register-form `vpinsrd`, XMM `vpbroadcastd`/`vpbroadcastq`, and
VEX.128 immediate byte shifts (`vpsrldq`).
Linux x86-64 integration fixtures check native results; the BMI2 fixture also
checks condition flags and requires a BMI2-capable CPU. These instruction-level
results do not establish general SIMD coverage or close the broader VM
compatibility and resistance gates.

The ELF x86-64 direct-call target decoder uses scratch registers that preserve
the System V `AL` vector-argument count. The native Linux floating-point varargs
integration fixture exposed an offset undercount for VEX scalar arithmetic
bytecode; the shared size table and an encoder-size regression test cover that
case. The exact native regression passed in the Linux/Python 3.12 integration
suite in [CI run 45586185240](https://github.com/seifreed/r2morph/actions/runs/45586185240)
on commit `c51e6426`. This verifies the recorded fixture only; it does not
establish general varargs or ABI parity.

---

## Validation

Current-main fuzz workflow `47517834043` ran 5,000 deterministic cases on
Ubuntu, macOS, and Windows: 150,471 parser, VM, relocation, assembly, and
rewriter target runs completed with zero failures. This bounded robustness
result does not establish arbitrary-input semantic equivalence or generalized
resistance to reverse engineering; the hash-pinned reports are in
[`docs/continuous-fuzz-2026-12-05-47517834043-summary.json`](docs/continuous-fuzz-2026-12-05-47517834043-summary.json).
The independent validation workflow `47519049794` passed all 27 automated
checks on that source revision. It records no matching human signoff for the
subsequently changed tree, so the VM release decision remains blocked; the
[review report](docs/independent-review-2026-12-05-47519049794.json) preserves
that distinction.

Importing the release-contract checks does not load Keystone; the native
assembler dependency is loaded only when the independent review runs its fuzz
campaign. This keeps gate-only checks usable where Keystone's native library is
not installed.

The cross-platform Python unit-test job writes a JUnit report for each Windows
runtime and uploads it as a five-day artifact, including when tests fail. This
keeps runner-specific failures inspectable without relying on the Actions log
stream.
The macOS ARM64 differential smoke installs LLVM and LLD explicitly, adds both
tool directories to `PATH`, and checks `clang`, `ld64.lld`, `lld-link`, and
`radare2` before pytest; missing fixture prerequisites now fail setup instead
of turning the generated-target suite into skipped evidence. The macOS Intel
smoke also selects the two required Mach-O i386 CodeVirtualization proof and
rollback cases directly, and its JUnit validator requires their exact node IDs.
Native Windows PE mutation smokes also run separately with a five-minute limit;
their current diagnostic configuration emits Python stack dumps every 60 seconds.
On Windows, these bounded smokes and their JUnit upload run before the long
cross-platform unit suite, so transport failures are available sooner; the unit
suite still runs after compiler setup or smoke failures, while an explicit
workflow cancellation skips it so superseded runs release their runner.
The December 2, 2026 run timed out in all three PE cases without JUnit reports.
Standalone radare2 returned the expected PE JSON, while stack dumps placed the
hang in `r2pipe.cmdj("ij")` during `Binary.open()`. Windows r2pipe output is read
only when bytes are available, using `PeekNamedPipe`; neither that change nor
the earlier `BufferedReader.read1()` change resolved the native PE timeout. Run
`46992040343` passed Windows unit tests and its bounded stack dump confirmed
that `r2pipe.open()` completes, then `_cmd_process` waits for bytes after `ij`.
Run `46993726372` showed the first post-start `?V` command also waits without a
response. A raw subprocess probe in `46996082645` returned only terminal-control
bytes, not PE metadata; because that probe fed commands in one batch, it is
inconclusive about the interactive transport. In `46998773916`, fixed
`scr.cols`/`scr.rows` also failed to restore r2pipe responses. `open_r2pipe` now
sets `TERM=dumb` only in the Windows radare2 child environment, under a lock
around r2pipe startup; this avoids the parent's environment changing and keeps
concurrent opens serialized. Run `47000580007` received an `ij` JSON response in
under one second. Run `47001854731` exposed a fixture issue; `47003709405` showed
five skipped strings, and `47004673413` confirmed the target literal is present
at raw file offset 6216 but absent from extracted strings. The cause was the
string finder merging NUL-separated strings before its caller truncated them at
the first NUL. The finder now returns each terminated string separately, with a
unit regression for offsets and contents. Windows CI then found 37 strings, so
the PE x86 fixture now scans up to 64 to include its target after MinGW runtime
strings. Run `47008240371` found the target at `0x404048` but no reference because
radare2 6.2.2 reports section VAs and the pass added the PE image base twice.
The reference lookup now accepts both RVA and VA forms, covered by a unit test.
Run `47008912011` reached the mutation but the Windows process failed with
`0xC0000005`: the old trampoline overwrote the relocation-bearing absolute
`push` operand, so ASLR adjusted the new relative-jump displacement. The pass
now patches only the five-byte relative `call`, uses a relative call into its
stub, and returns to the original caller cleanup. Unit and Wine integration
tests pass; a new exact-main Windows run is still required for native evidence.
Adversarial benchmark report files are written as the exact UTF-8 bytes used by
their manifest hash, so newline conversion on Windows cannot invalidate the
artifact binding.

Published review evidence is kept immutable when its workflow manifest records
the report hash. The earlier `docs/independent-review.json` remains that
hash-bound snapshot; `docs/independent-review-current.json` is regenerated from
the current source and is the report checked by the release contract. Its
automated result does not substitute for a matching human signoff.

| Mode | Flag | Status | Description |
|------|------|--------|-------------|
| **Structural** | `--validation-mode structural` | Stable | Binary format integrity checks (always runs) |
| **Runtime** | `--validation-mode runtime` | Stable | Compares original vs mutated execution (exit code, stdout, stderr, files) |
| **Symbolic** | `--validation-mode symbolic` | Experimental | Bounded symbolic step via angr (ELF x86_64, advisory) |
| **CFG Integrity** | Automatic | Experimental | Reachability and edge preservation checks |

Adversarial benchmark JSON records the SHA-256 of each original fixture and of
each pass's protected output. Explicit original/protected pair reports include
both hashes at the report level. The digest is computed in bounded chunks so
large inputs do not need to be loaded into memory; these hashes let campaigns
verify that analyzer results used the same bytes across runs.

Runtime validation fails if either process times out. A test case's
`expected_exitcode` defaults to `0`; set it to `null` when no absolute exit code
is known, and the validator will still require the original and mutated
processes to return the same code. `MutationPassFuzzer` uses this mode because
valid programs may intentionally return a nonzero status.

Real-binary CI smoke tests retain each utility's original basename when saving its
mutated copy, so multicall system binaries continue dispatching the tested applet.

Native x86-64 Mach-O integration checks run on Intel macOS. Apple Silicon
execution through Rosetta remains experimental and is not covered by CI.

On 2026-11-25, CI run
[`45599431923`](https://github.com/seifreed/r2morph/actions/runs/45599431923)
passed all 19 jobs on source `9c917795`, including the installed wheel,
unit/integration/product tests, quality checks, and the Ubuntu, macOS ARM64,
macOS Intel, and Windows Python 3.12–3.14 matrix. The matching
[three-platform continuous-fuzz run](https://github.com/seifreed/r2morph/actions/runs/45599431832)
also passed. These runs validate this commit's bounded checks; they do not
establish full pass-by-platform parity or generalized resistance. The 1.0
readiness ledger remains blocked on the published analyzer, parity, and
resistance criteria.

The experimental `BinaryRewriter` applies size-preserving instruction
replacements only when the virtual address maps to file-backed bytes in an
executable section and the original bytes still match. Short replacements are
padded with assembled NOP instructions to complete instruction boundaries.
The x86-64 ELF integration fixture checks a size-neutral equivalent instruction
replacement and compares native process results on Linux x86-64.
Insertions, deletions, relocations, and section growth are rejected; these
operations need format-aware relocation and metadata handling before they can
be reported as supported. A no-patch rewrite copies the input bytes exactly.
The continuous-fuzz `binary_rewriter` target also applies bounded byte-level
replacements and checks stale-byte rejection and that surrounding bytes remain
unchanged. A second `binary_rewriter_output` target runs the high-level rewrite
and atomic output path every 32 inputs against a real ELF fixture, verifies that
only the selected byte changed, and reparses the output. It checks file-output
integration, not execution equivalence of the mutated ELF.
The 64-case differential-corpus fuzz smoke validates both rewriter targets;
`binary_rewriter_output` runs twice at that size. The Nov 26, 2026 run exposed
stale target inventories in both campaign validators. The fuzz report itself had
zero failures; the workflow rejected it because those inventories omitted the
high-level output target.
The `assembling` target exercises `AssemblyService` normalization and result
handling against a bounded Keystone-backed `rasm2` test double, including
invalid instructions. It does not replace integration tests using native
radare2.

The scheduled and manually dispatched differential corpus runs `--passes all`, `--require-applied`, and
`--require-complete-evidence`; complete evidence covers runtime, output size,
transform duration, runtime duration, and static analyzer evidence while
comparing exit code, stdout, stderr, created files, and declared observable
effects across nine seed-derived inputs.
The 48 shard/seed jobs retain those distinct corpus measurements and the
extended-pass maturity runs. The fixed cross-format, composition, VM semantic,
and fuzz regression smokes run once per campaign because they use the same
inputs in every shard; their aggregate requires and validates each resulting
artifact before publishing the campaign.
Each Linux shard validates the declared platform gap scope from the campaign
generator: its format gap is empty while ARM and AArch64 remain outside that
ELF x86-64 corpus. Separate platform jobs carry the bounded Mach-O and PE smoke
evidence.

The current-source local stress run on commit `4fbe86fb` exercised all ten
parser, assembler, VM, relocation, and binary-rewriter fuzz targets 10,000
times each with generated payloads capped at 32 KiB and zero failures. Its
source and raw-report hashes, seed, diagnostics, and limits are recorded in the
[`bounded fuzz evidence manifest`](docs/continuous-fuzz-local-2026-11-17-4fbe86fb.json).
This single-host deterministic run does not prove arbitrary-input semantic
equivalence, cross-platform parity, or adversarial resistance.

A second local run on commit `0491ba06` exercised the same ten targets 5,000
times each with payloads capped at 4 KiB and zero failures. The current-source
manifest and raw report are pinned in
[`docs/continuous-fuzz-local-2026-11-18-0491ba06.json`](docs/continuous-fuzz-local-2026-11-18-0491ba06.json).
This bounded macOS ARM64 run adds current-source fuzz evidence; it does not
establish cross-platform parity or adversarial resistance.

The main-push continuous-fuzz workflow on source `5519152b` passed on Ubuntu,
macOS 15, and Windows after building and installing the wheel. Each platform
ran 5,000 cases for each of ten parser, assembler, VM, relocation, and rewriting
targets (150,000 target runs total), using a fixed seed and payloads capped at
4 KiB. All three reports record zero failures and 103
`macho_load_commands.warning` diagnostics. The summary includes hashes for the
canonical JSON reports and the original workflow artifacts at
[`docs/continuous-fuzz-2026-11-19-44425946598-summary.json`](docs/continuous-fuzz-2026-11-19-44425946598-summary.json).
This bounded campaign does not test transformed-program equivalence and does
not establish exhaustive fuzz coverage, full platform parity, or adversarial
resistance.

The continuous-fuzz workflow on source `749131c6` passed on Ubuntu, macOS 15,
and Windows after building and installing the wheel: 5,000 cases for each of
the same ten targets per platform (150,000 target runs total), with zero
failures and 4 KiB payload limits. The three raw reports and their
source-bound hashes are recorded in
[`docs/continuous-fuzz-2026-11-19-44562397087-summary.json`](docs/continuous-fuzz-2026-11-19-44562397087-summary.json).
This deterministic bounded campaign does not establish exhaustive fuzz
coverage, transformed-program equivalence, complete platform parity, or
adversarial resistance.

A further main-branch run on source `b5612378` used seed `20261119` and passed
the same ten targets on Ubuntu, macOS 15, and Windows: 5,000 cases per target
and platform (150,000 target runs total), with zero failures. Each platform
retained 101 recoverable `macho_load_commands.warning` diagnostics. Its raw
reports, artifact hashes, and limits are pinned in
[`docs/continuous-fuzz-2026-11-19-44613330309-summary.json`](docs/continuous-fuzz-2026-11-19-44613330309-summary.json).
This deterministic bounded campaign does not establish exhaustive fuzz
coverage, transformed-program equivalence, full platform parity, or adversarial
resistance.

The next main-push fuzz run on source `d363ed86` also passed on Ubuntu,
macOS 15, and Windows: 5,000 cases for each of the same ten targets per
platform (150,000 target runs total), with zero failures and 103 recoverable
`macho_load_commands.warning` diagnostics. Its reports and artifact hashes are
pinned in
[`docs/continuous-fuzz-2026-11-19-44631018926-summary.json`](docs/continuous-fuzz-2026-11-19-44631018926-summary.json).
This bounded campaign does not prove arbitrary-input semantic equivalence,
exhaustive fuzz coverage, complete platform parity, or adversarial resistance.

On source `3b23bd50`, Continuous Fuzzing passed on Ubuntu, macOS 15, and
Windows with 5,000 cases per target, zero failures, and 150,471 target runs
across the three runners. This campaign adds 157 sampled calls per runner to
the high-level `rewrite_binary` file-output path, checking the selected patch
bytes and reparsing the result. The [hash-bound summary](docs/continuous-fuzz-2026-11-26-45737909955-summary.json),
[Ubuntu report](docs/continuous-fuzz-2026-11-26-45737909955-ubuntu-latest.json),
[macOS report](docs/continuous-fuzz-2026-11-26-45737909955-macos-15.json),
[Windows report](docs/continuous-fuzz-2026-11-26-45737909955-windows-latest.json),
and [manifest regression test](tests/unit/test_published_continuous_fuzz_45737909955.py)
pin the source, artifacts, counts, and limits. The output-path sample uses one
ELF fixture and does not establish execution equivalence, exhaustive fuzzing,
complete platform parity, or generalized VM resistance.

The current-source fuzz run on `a61f599e` completed on Ubuntu, macOS 15, and
Windows using the installed wheel: 5,000 deterministic cases for each of ten
parser, assembler, VM, relocation, and rewrite targets per platform (150,000
target runs total), with zero failures and 103 recoverable
`macho_load_commands.warning` diagnostics per platform. The source commit,
artifact digests, raw reports, and limits are pinned in
[`docs/continuous-fuzz-2026-11-24-45416536037-summary.json`](docs/continuous-fuzz-2026-11-24-45416536037-summary.json).
This bounded campaign does not prove arbitrary transformed-program
equivalence, exhaustive fuzz coverage, complete platform parity, or
adversarial resistance.

On source commit `92ff809c`, a local macOS ARM64 run passed 5,000 cases for
each of the same ten fuzz targets (50,000 target runs total), with zero
failures and 107 recoverable `macho_load_commands.warning` diagnostics. The
Python 3.13.17 environment, source and report hashes, and limits are pinned in
[`docs/continuous-fuzz-local-2026-11-24-92ff809c.json`](docs/continuous-fuzz-local-2026-11-24-92ff809c.json)
and its [raw report](docs/continuous-fuzz-local-2026-11-24-92ff809c-report.json).
This one-host bounded campaign does not prove transformed-program equivalence,
full platform parity, exhaustive fuzz coverage, or adversarial resistance.

The Continuous Fuzzing workflow then passed on source commit `92ff809c` across
Ubuntu, Windows, and macOS 15: 5,000 cases for each of ten targets per platform
(150,000 target runs total), with zero failures and 103 recoverable
`macho_load_commands.warning` diagnostics per platform. The three reports,
workflow artifact IDs and digests, source hash, and scope limits are pinned in
[`docs/continuous-fuzz-2026-11-24-45460386121-summary.json`](docs/continuous-fuzz-2026-11-24-45460386121-summary.json).
The campaign does not establish transformed-program equivalence, exhaustive
fuzz coverage, full product parity, or adversarial resistance.

The next main-push fuzz run on source `5f5078f7` also passed on Ubuntu,
macOS 15, and Windows: 5,000 cases for each of the same ten targets per
platform (150,000 target runs total), with zero failures and 103 recoverable
`macho_load_commands.warning` diagnostics per platform. Its three compressed
reports, workflow artifact IDs and hashes, source hash, and limits are pinned
in [`docs/continuous-fuzz-2026-11-20-44646998764-summary.json`](docs/continuous-fuzz-2026-11-20-44646998764-summary.json).
This bounded deterministic campaign does not establish exhaustive fuzz
coverage, transformed-program equivalence, complete platform parity, or
adversarial resistance.

On current source `2ab350c7`, the main-push Continuous Fuzzing workflow passed
on Ubuntu, macOS 15, and Windows: 5,000 cases for each of ten parser,
assembler, VM, relocation, and rewrite targets per platform (150,000 target
runs total). Each platform reported zero failures and 103 recoverable
`macho_load_commands.warning` diagnostics. The source hash, artifact IDs and
digests, reports, and limits are pinned in
[`docs/continuous-fuzz-2026-11-25-45538554794-summary.json`](docs/continuous-fuzz-2026-11-25-45538554794-summary.json).
This bounded campaign does not establish arbitrary transformed-program
equivalence, exhaustive fuzz coverage, full platform parity, or adversarial
resistance.

The current-source commit `83f5bdf0` passed two three-platform campaigns on
Ubuntu, macOS 15, and Windows, each with 5,000 cases for ten parser, assembler,
VM, relocation, and rewrite targets. That is 300,000 target runs across two
seeds with zero failures; the reports retain 103 or 104 recoverable Mach-O
parser warnings per platform. The source hash, run IDs, artifact digests,
report hashes, and scope limits are pinned in
[`docs/continuous-fuzz-2026-11-25-83f5bdf0-summary.json`](docs/continuous-fuzz-2026-11-25-83f5bdf0-summary.json)
and verified by
[`tests/unit/test_published_continuous_fuzz_83f5bdf0.py`](tests/unit/test_published_continuous_fuzz_83f5bdf0.py).
These bounded inputs do not establish exhaustive fuzz coverage, arbitrary
transformed-program equivalence, complete platform parity, or general
resistance.

The next main commit's differential workflow (`44308008537`) failed its
aggregate check because independently built corpus shards repeated fixture and
seed rows. The previous size-weighted shard assignment could change when
generated binary sizes differed between workers. Shards now use stable,
count-balanced ordering by unique fixture name in
[`scripts/maturity_fixture_sharding.py`](scripts/maturity_fixture_sharding.py).
This removes the cross-worker assignment drift; the workflow still needs to
verify the fix, and count-balanced shards can have runtime skew.

On the same source commit, the differential workflow completed 85 jobs:
10,860 core and 13,032 extended classifications had complete evidence and
zero failures. The cross-platform fuzz workflow completed 150,000 target runs
across Ubuntu, Windows, and macOS with zero failures. The 362-fixture
adversarial benchmark completed 55,220 of 71,676 analyzer rows; Binary Ninja
and IDA Pro were unavailable, and 528 Unicorn rows lacked instruction support.
These results are bounded to the documented corpora and do not close platform
parity or resistance. The aggregate and raw-artifact hashes are recorded in
[`current-main-validation-2026-11-18-0491ba06.json`](docs/current-main-validation-2026-11-18-0491ba06.json).
The main CI run passed 11 jobs but was cancelled during four macOS package
smoke jobs, so those jobs remain unverified. Its automated review passed 28
checks but still records human signoff as `not-attested`.

The 2026-11-20 main-push fuzz run
[`44656133058`](https://github.com/seifreed/r2morph/actions/runs/44656133058)
passed on source `6dec0392` on Linux, macOS, and Windows: 5,000 deterministic
cases for each of ten parser, assembler, VM, relocation, and rewriting targets
per platform (150,000 target runs total), with zero failures. The three platform
reports and source/run hash manifest are recorded in
[`continuous-fuzz-2026-11-20-44656133058-summary.json`](docs/continuous-fuzz-2026-11-20-44656133058-summary.json).
Each platform retained 103 recoverable Mach-O parser diagnostics. This bounded
campaign does not prove arbitrary-input equivalence, full platform parity, or
adversarial resistance. Each generated VM bytecode case also verifies that the
checksum and position mask preserve the terminal exit opcode.

The next main-push run on source `09db9ea2` also passed all three platforms and
ten targets: 5,000 cases per target and platform (150,000 target runs total),
with zero failures. Its `binary_rewriter` target exercises byte replacement,
stale-byte rejection, and preservation outside the patch range. The reports,
artifact IDs, and hashes are pinned in
[`continuous-fuzz-2026-11-20-44667500653-summary.json`](docs/continuous-fuzz-2026-11-20-44667500653-summary.json).
This bounded campaign does not validate complete executable semantics or close
the compatibility, differential, or adversarial-resistance gates.

The following main-push run on source `a3359d66` also passed on all three
platforms and ten targets: 5,000 cases per target and platform (150,000 target
runs total), with zero failures. The `binary_rewriter` target now traverses the
rewriter's virtual-address-to-file-offset mapping and checks rejection of
stale bytes, out-of-file addresses, and non-executable sections. Reports,
artifact IDs, and hashes are pinned in
[`continuous-fuzz-2026-11-20-44668686404-summary.json`](docs/continuous-fuzz-2026-11-20-44668686404-summary.json).
It uses bounded synthetic section data and does not fuzz complete executable
semantics or output-file integration.

The 2026-11-20 dispatched run on source `2f54c47e` passed on Ubuntu, macOS 15,
and Windows: 5,000 cases for each of the same ten targets per platform
(150,000 target runs total), with zero failures and 96 recoverable
`macho_load_commands.warning` diagnostics per platform. The raw reports,
workflow artifact IDs and hashes, source hash, and limits are pinned in
[`continuous-fuzz-2026-11-20-44676210319-summary.json`](docs/continuous-fuzz-2026-11-20-44676210319-summary.json).
This bounded campaign uses synthetic rewriter section data and does not prove
complete executable equivalence, exhaustive fuzz coverage, or complete
platform parity.

The latest main-push run
[`44683267033`](https://github.com/seifreed/r2morph/actions/runs/44683267033)
passed on source `24d68c8c` across macOS 15, Ubuntu, and Windows after building
and installing the wheel. It completed 5,000 cases for each of ten parser,
assembler, VM, relocation, and rewriting targets per platform (150,000 target
runs total) with zero failures. Each report retained 103 recoverable Mach-O
parser diagnostics. The source-bound manifest and reports are in
[`continuous-fuzz-2026-11-20-44683267033-summary.json`](docs/continuous-fuzz-2026-11-20-44683267033-summary.json).
This bounded campaign does not establish arbitrary-input equivalence,
exhaustive fuzz coverage, complete platform parity, or adversarial resistance.
Windows report files retain their original line endings so the manifest hashes
continue to match the downloaded artifact bytes.

The previous differential workflow
[`44661095783`](https://github.com/seifreed/r2morph/actions/runs/44661095783)
captured a partial snapshot on `f319f1e4`: four platform targets passed 39/39
selected cases; one of 16 core shards recorded 230 classified runs with 76
applied transformations and 100% complete evidence; its extended shard
recorded 276/276 complete-evidence runs across all 12 extended passes. Eleven
VM semantic shards passed 461/461 fixture-seed cases. The overall workflow
later failed in its macOS ARM64 differential smoke and aggregate gate, so the
snapshot is partial evidence only. The hash-bound
[snapshot and reports](docs/protection-differential-partial-2026-11-20-44661095783/summary.json)
preserve the captured artifact IDs, hashes, and limits. The later run
[`44669121610`](https://github.com/seifreed/r2morph/actions/runs/44669121610)
failed because NOP insertion had no safe candidate in any corpus fixture and
the aggregate platform contract omitted the separate Intel macOS run. The
fixture and aggregate contract have since been corrected. The completed
workflow [`44676092171`](https://github.com/seifreed/r2morph/actions/runs/44676092171)
passed all 86 jobs on its pinned source commit `2f54c47e`: 10,860 core and
13,032 extended classifications had complete evidence with zero failures or
errors. Its generated public compatibility corpus passed 360 samples across
six passes, and the 46-case composition smoke ran in all 48 jobs (2,208
executions) with zero failures or errors. This is
bounded evidence for that source revision; platform parity, named-analyzer
coverage, and published resistance criteria remain open. Counters, artifact
hash, and scope limits are pinned in the
[`run summary`](docs/differential-run-2026-11-20-44676092171-summary.json).

The 2026-11-24 differential run `45418027212` exposed a compile defect in the
pinned public corpus's `avx_packed_compare.c`: its memory helper accepted a
`const float *` but received a `__m256`. The workflow now applies the tracked
correction in
[`r2morph-corpus-avx-packed-memory.patch`](.github/patches/r2morph-corpus-avx-packed-memory.patch)
and fails if any expected compiler/build variant or source family is omitted.
The corrected public corpus passed its four-shard aggregate in run
[`45428767299`](https://github.com/seifreed/r2morph/actions/runs/45428767299)
on source `acafac289598b2ca22ec66498873ccfba4775bd3`: 370 samples across six
selected passes, zero differential failures, and 2,220 complete static
recovery measurements with zero failures. The hash-bound result is recorded in
[`public-compatibility-corpus-2026-11-24-45428767299.json`](docs/public-compatibility-corpus-2026-11-24-45428767299.json).
The latest completed full differential campaign, [`45544822953`](https://github.com/seifreed/r2morph/actions/runs/45544822953),
passed all 86 jobs on pinned source `1dabf440`. Its Linux ELF x86-64 core
matrix classified 10,860 runs across ten passes (3,480 applied, 7,380 omitted),
and its extended matrix classified 13,032 runs across twelve passes (3,406
applied, 9,626 omitted). Every row had complete evidence, with zero errors or
semantic failures. The campaign also passed 2,208 composition cases, 370
public compatibility samples, 1,005/1,005 VM fixture-seed cases with matching
QEMU oracle pairs, and 78/78 bounded cases across six platform slices. The
public compatibility report was byte-identical to the prior campaign. The
[hash-bound manifest](docs/differential-run-2026-11-25-45544822953.json) and
[platform JUnit reports](docs/protection-platform-preview-2026-11-25-45544822953/)
pin the run artifacts and results. Twenty-two decompiler maturity blockers
remain; omitted transformations are not successful transformations. This
bounded evidence does not establish full platform/pass parity, all-named-
analyzer coverage, or generalized adversarial resistance.

The previous source-bound differential campaign,
[`45602419475`](https://github.com/seifreed/r2morph/actions/runs/45602419475),
passed all 86 jobs on source `9c917795`. It classified 10,860 core runs and
13,032 extended runs with complete evidence and no semantic failures; 3,480
core and 3,406 extended transformations applied, while the other rows were
explicitly omitted. The run also passed 2,208 composition cases, 370 public
compatibility samples across six passes, 2,220 radare2 static-recovery
measurements, 1,005 VM/QEMU comparisons, and 78 bounded cases across six
platform slices. The hash-bound
[manifest](docs/differential-run-2026-11-25-45602419475.json) and compressed
reports preserve the raw evidence. Twenty-two decompiler blockers remain; the
platform cases are previews and do not establish equivalence across every
supported platform. Named analyzer
coverage and generalized resistance remain open.

The latest source-bound differential campaign,
[`45718368428`](https://github.com/seifreed/r2morph/actions/runs/45718368428),
passed all 86 jobs on source `a1e00995`. Its Linux ELF x86-64 core and extended
matrices classified 10,860 and 13,032 runs respectively, with complete evidence
for every row and no errors or semantic failures; 3,480 core and 3,406 extended
transformations applied. The run also passed 46 composition cases, 370 public
compatibility samples and 2,220 radare2 static-recovery measurements, and
1,005 VM/QEMU comparisons across three seeds. Six bounded platform previews
passed 81/81 cases across Windows PE, macOS ARM64/x86-64, and ELF ARM32, ARM64,
and x86-32. The [hash-bound manifest](docs/differential-run-2026-11-25-45718368428.json)
and its compressed reports retain report hashes and GitHub artifact digests.
The maturity report still records 22 decompiler blockers; the public corpus
omitted optional analyzer runners. The core matrices cover Linux ELF x86-64,
and the platform rows are bounded previews, so full cross-platform/pass parity
and generalized resistance remained open after that evidence.
In run [`47258246671`](https://github.com/seifreed/r2morph/actions/runs/47258246671),
one public-corpus shard hit a 10-second timeout while probing `clang --version`
during corpus setup; the other observed build shards completed this step. The
workflow now applies a tracked, source-pinned patch extending only that version
probe to 60 seconds. The rerun [`47260193614`](https://github.com/seifreed/r2morph/actions/runs/47260193614)
completed all 86 jobs. Its four public-corpus shards passed: 370 samples across
six passes with zero differential failures, plus 2,220 static-recovery
measurements with zero failures. The Linux ELF x86-64 core and extended matrices
classified 10,860 and 13,032 runs with 100% complete evidence and zero errors or
semantic failures. Six bounded platform previews passed 130 cases with zero
failures, errors, or skips. The [hash-bound campaign manifest](docs/differential-run-2026-12-04-47260193614.json)
pins the aggregate artifacts and their limits. This evidence does not establish
full cross-platform/pass parity or generalized adversarial resistance. The
exact-main CI run [`47267580653`](https://github.com/seifreed/r2morph/actions/runs/47267580653)
passed 19/19 jobs on `50296708` after a retry of the Ubuntu package-install job.
The matching [CI run](https://github.com/seifreed/r2morph/actions/runs/45718344391)
also passed all 19 jobs on that source commit.

The exact-source differential campaign
[`47483552811`](https://github.com/seifreed/r2morph/actions/runs/47483552811)
completed 86/86 jobs on `30f7925f`. Its Linux ELF x86-64 core and extended
matrices covered 10,860 and 13,032 classified runs with complete evidence and
no errors or semantic failures (6,919 applied transformations; omissions are
not successful transformations). Six bounded platform previews passed 138
cases, and the public compatibility corpus passed 370 samples plus 2,220 static
recovery measurements. Exact-main CI run
[`47467099240`](https://github.com/seifreed/r2morph/actions/runs/47467099240)
passed 19/19 jobs on the same commit. The [hash-bound manifest](docs/differential-run-2026-12-05-47483552811.json)
and [integrity test](tests/unit/test_published_differential_run_47483552811.py)
pin the reports and workflow artifacts. The core matrices cover Linux ELF
x86-64 only; the other targets remain bounded previews, 22 decompiler maturity
blockers remain, and these results do not establish full platform parity or
generalized resistance.

The same source passed two three-platform continuous-fuzz runs with seeds
`20260827` and `20261125`: 5,000 inputs for each of ten targets on Ubuntu,
macOS, and Windows, totaling 300,000 target runs with zero failures. The
fuzzer recorded 103 and 104 recoverable Mach-O parser diagnostics for those
seeds. Its [hash-bound report set](docs/continuous-fuzz-2026-11-25-a1e00995-summary.json)
pins each raw report and workflow artifact. Git preserves the original bytes
of Windows reports so their published SHA-256 values remain verifiable. This
is bounded fuzz evidence for the named targets and does not cover every parser
or binary format.

The corrected 32-shard campaign `46804665651` passed all 33 jobs. Local IDA
Pro 9.5 replays now cover all 32 shards: 7,964/7,964 rows completed on macOS
ARM64, with no IDA errors or decompiler error-count deltas. Several passes
produced no transformation in individual shards; this evidence does not
establish resistance. Four campaign rows initially lacked Unicorn results for
VEX-encoded AVX loads. The test emulator now handles unaligned 256-bit
`VMOVUPS` memory forms encoded with VEX2 and VEX3. A hash-pinned replay of the
four exact campaign pairs completed all eight original/protected measurements
with Unicorn 2.1.4; every pair returned exit code 42 on both inputs. An
aggregate integrity test verifies required-analyzer coverage across the 32 CI
shards, all 7,964 IDA replays, and these four Unicorn pairs. The
all-analyzer criterion is complete; cross-platform parity and generalized
resistance remain open. Binary Ninja remains optional and unavailable.
Hash-pinned reports, source manifests, replay binaries, and integrity tests are
listed in `docs/release-blockers.md` and the readiness ledger.
The integrity tests stream each replay bundle once while checking its source
reports, manifests, and binary hashes.
One complex `ControlFlowFlattening` row exceeded the original 60-second IDA
timeout; it completed on retry with a 300-second limit, and both attempts are
recorded in the hash-pinned replay report.

The latest completed adversarial analyzer and VM campaign,
[`45548803519`](https://github.com/seifreed/r2morph/actions/runs/45548803519),
passed all 33 jobs on pinned source `1dabf440`. It measured 362 Linux ELF
x86-64 fixtures (200 generated) across 22 passes: 7,964 pass runs and 71,676
analyzer slots. The report accounts for every slot, with 55,220 completed,
16,456 unavailable, and zero errors or missing rows. `angr`, Ghidra, objdump,
radare2, Triton, and the custom analyzer completed all rows; Unicorn completed
7,436 and could not emulate 528 unsupported-instruction rows. Binary Ninja and
IDA were unavailable for all rows. Code virtualization applied to all 362
fixtures, while 14 functions retained unsupported exception/unwinding or
SSA-liveness capabilities. The VM smoke preserved semantic parity across 15
fixtures and ten seeds, and all tamper probes diverged; progressive growth was
supported for six fixtures. Human adversarial review remains pending, so this
campaign does not establish generalized resistance or close the analyzer and
resistance gates. Its [hash-bound manifest](docs/protection-adversarial-run-2026-11-25-45548803519-summary.json),
[merged analyzer report](docs/protection-adversarial-run-2026-11-25-45548803519.json.gz),
and [VM report](docs/protection-vm-resistance-run-2026-11-25-45548803519.json.gz)
pin the results and their limits.

The follow-up adversarial campaign
[`45608329375`](https://github.com/seifreed/r2morph/actions/runs/45608329375)
passed all 33 jobs against the same product source as `9c917795` (the source
commit differs only in documentation). It measured 362 Linux ELF x86-64
fixtures across 22 passes and 7,964 pass runs. Six analyzers completed all
7,964 rows; IDA Pro and Binary Ninja were unavailable, and Unicorn could not
emulate 528 rows. Its maturity report records zero decompiler blockers for
this measured scope, reducing the earlier 22-blocker result. Ten-seed VM
measurements found ten opcode assignments, two dispatch variants, and no exact
normalized cross-seed matches; these structural metrics do not establish
general resistance. The all-analyzer, platform-parity, and human-review gates
remain open. The [hash-bound summary](docs/protection-adversarial-run-2026-11-25-45608329375-summary.json)
links the raw reports and their limits.

The current-source continuous-fuzz run
[`45581219724`](https://github.com/seifreed/r2morph/actions/runs/45581219724)
passed on source `c1d7f729` across Ubuntu, macOS 15, and Windows after building
and installing the wheel. Each platform completed 5,000 cases for each of ten
parser, assembler, VM, relocation, and rewrite targets (150,000 target runs
total), with zero failures and 103 recoverable
`macho_load_commands.warning` diagnostics. Its matching CI property job ran on
Ubuntu. The hash-bound [manifest](docs/continuous-fuzz-2026-11-25-45581219724-summary.json),
three platform reports, and [regression test](tests/unit/test_published_continuous_fuzz_45581219724.py)
pin the source, artifacts, counts, and limits. This bounded campaign does not
establish arbitrary transformed-program equivalence, exhaustive fuzz
coverage, full product parity, or adversarial resistance.
The continuous-fuzz workflow now also runs the relocation mapping Hypothesis
property test on all three runners before the deterministic campaign. The
follow-up run [`45583595035`](https://github.com/seifreed/r2morph/actions/runs/45583595035)
on source `300194fa` passed both property test items on Ubuntu, macOS 15, and
Windows (six runner-test passes total). Its [summary](docs/continuous-fuzz-relocation-property-2026-11-25-45583595035-summary.json)
and [regression test](tests/unit/test_published_relocation_property_cross_platform_45583595035.py)
pin the result. This validates relocation mapping on three runner operating
systems; it does not close the broader product-parity gate.

A local current-main rerun on 2026-11-19 used Python 3.14.10 on macOS ARM64 and
recorded 50,000 target runs (5,000 for each of the same ten fuzz targets), zero
failures, and 103 recoverable Mach-O parser diagnostics. Its report and
source-bound manifest are
[`continuous-fuzz-local-2026-11-19-670a07d6.json`](docs/continuous-fuzz-local-2026-11-19-670a07d6.json).
This single-host bounded run supplements the platform workflow; it does not
establish cross-platform parity or adversarial resistance.

The 2026-09-20 local adversarial campaign measures all 162 repository fixtures:
`angr` completed 162/162 runs, while radare2, objdump, and the custom analyzer
also completed all runs. Unicorn completed 155/162 runs; its seven unavailable
rows are retained with their instruction-support reasons. In that campaign,
IDA and Triton were unavailable; these rows remain explicit and are not counted
as completed analysis. Ghidra is provisioned by the scheduled campaign. The bounded
report is
[`docs/protection-adversarial-angr-local-2026-09-20.json`](docs/protection-adversarial-angr-local-2026-09-20.json).
The earlier focused `angr` fixture remains available in
[`docs/protection-adversarial-angr-local-2026-09-18-59898697.json`](docs/protection-adversarial-angr-local-2026-09-18-59898697.json).
That focused fixture records 5 completed analyzer slots and 4 unavailable analyzer slots.
Binary Ninja is an explicit analyzer slot; the focused local
fixture records `binary-ninja` as unavailable because `module 'binaryninja' is unavailable`.
The current installed API is importable, but the headless benchmark reports
`analyzer license is unavailable`. Binary Ninja remains an explicit analyzer
slot and is optional for release signoff; its unavailable result is informational.
Other required-analyzer gaps and the incomplete campaign-scope gate remain release
blockers. The 2026-11-14 adversarial campaign summary records 362
samples across 22 passes, with `7964 completed Ghidra tool runs` and
`7964 completed Triton tool runs`; Binary Ninja, IDA Pro, and some Unicorn rows
remain unavailable. The separate 159-sample IDA MCP campaign records
`159 samples, 318 completed analyses` and `159 samples, 0 IDA errors`. These
are campaign-specific results: availability in one campaign does not fill unavailable rows in another,
and did not close the all-named-analyzers 1.0 criterion at that time. See
[`docs/protection-adversarial-run-2026-11-14-43615553431.json`](docs/protection-adversarial-run-2026-11-14-43615553431.json).

A subsequent workflow run on source commit `6c60d58d` completed all 33 jobs and
recorded the same 362-sample, 22-pass corpus: 7,964/7,964 pass rows and
71,676/71,676 analyzer rows were present, with zero missing rows or execution
errors. Only 55,220 analyzer rows completed (77.04%); Binary Ninja and IDA Pro
were unavailable in the workers, and Unicorn did not support 528 fixture rows.
The hash-bound [run manifest](docs/protection-adversarial-run-2026-11-16-43952405619.json)
and [compressed raw report](docs/protection-adversarial-run-2026-11-16-43952405619.json.gz)
retain the evidence. That campaign left the analyzer gate open.

A bounded local rerun on source commit `dedfef14` covered two repository-fixture
shards (8 distinct ELF x86-64 fixtures) across all 22 passes. IDA Pro 9.5
completed all 176 analyzer rows for those fixtures; across 1,584 analyzer slots,
1,056 completed and 528 were unavailable (Binary Ninja, Ghidra, and Triton).
There were no pass/tool errors or missing rows. The macOS run excludes generated
Linux fixtures, and that bounded run did not close the all-analyzer gate. Hash-bound reports and
fixture hashes are listed in
[`docs/compatibility-corpus.md`](docs/compatibility-corpus.md#current-source-local-ida-shards).

A focused rerun on source commit `12eb478e` measured `CodeVirtualization` on
`elf_vm_shift_x86_64`: one function was virtualized with no partial or unsupported
functions. The automated pair report completed `angr`, `custom`, `objdump`,
radare2, and Unicorn without tool errors; Unicorn returned 42 for both original
and protected files. Binary Ninja, Ghidra headless, IDA headless, and Triton were
unavailable in that runner, so those slots remain open. A separate IDA MCP
analysis of the same fixture and recorded seed completed on both files: IDA
counted two functions in the original and four in the protected file, whose entry
decompilation showed a checksum loop. This single-sample observation is not a
semantic-equivalence or generalized-resistance result. The [automated report](docs/protection-adversarial-current-main-2026-11-19-12eb478e.json)
and [IDA pair record](docs/protection-ida-current-main-2026-11-19-12eb478e.json)
retain the measurements and unavailable slots.

The follow-up Ghidra 11.4.2 slice on source commit `8a612589` measured
`CodeVirtualization` on four repository fixtures: Ghidra completed 4/4 rows,
while six of nine analyzers completed overall (24/36 rows). IDA Pro timed out
on four rows; Binary Ninja was unavailable due to license status, and Triton
was not installed. The source and fixture hashes, decompiler deltas, and raw
report are recorded in
[`docs/compatibility-corpus.md`](docs/compatibility-corpus.md).
This bounded output comparison does not demonstrate generalized resistance;
this evidence did not close the all-analyzer, cross-platform parity, or resistance gates.

A current-source local rerun on 2026-11-20 used Ghidra 12.2 on the 162
repository fixtures at source commit `716dcfac`. All 324 original/protected
analyses completed without errors or timeouts; the function count changed in
151 pairs and stayed the same in 11. CodeVirtualization applied to all 162
fixtures and virtualized 170 functions, with no unsupported or partial
virtualization. Function-count changes are only a coarse analyzer observation,
not proof of semantic preservation or resistance. The hash-bound
[raw report](docs/protection-ghidra-corpus-2026-11-20-716dcfac.json) and
[summary](docs/protection-ghidra-corpus-2026-11-20-716dcfac-summary.json)
preserve scope and provenance; analyzer, parity, and resistance gates remain
open.

The completed differential workflow on that source revision also retained a
360-build public ELF x86-64 corpus: 19,440 differential inputs passed across six
passes, with 713 transformations applied and 1,447 omitted. Five platform
slices completed 76 selected smoke cases without failures. Optional decompiler
runners were not configured, so these results do not close analyzer coverage,
broader pass-by-platform compatibility, or resistance. The hash-bound workflow
evidence is summarized in
[`docs/compatibility-corpus.md`](docs/compatibility-corpus.md#published-differential-workflow-evidence-2026-11-17).
Another adversarial campaign, run `44050933385` on source commit `8a612589`,
returned success for all 32 shard jobs across 362 ELF x86-64 fixtures and 22
passes. It recorded 7,964 pass rows and 71,676 analyzer slots: 55,220 completed,
16,456 unavailable, and zero error or missing rows. Ghidra and Triton completed
all rows; Binary Ninja and IDA were unavailable on the workers, and Unicorn
could not handle 528 rows. The VM smoke reports cover 10 seeds and 15 fixtures;
they record semantic parity and divergent tamper probes, while progressive
bytecode growth was supported on only 6 fixtures. Similarity remained high for
some handlers (388/2,295 comparisons exceeded 0.8; maximum 0.927). The reports
mark human adversarial review as pending; the aggregate job later completed
successfully (job `133987828440`). This bounded evidence does
not establish generalized resistance. See the hash-bound
[`campaign summary`](docs/protection-adversarial-2026-11-17-44050933385-summary.json)
and [shard reports](docs/protection-adversarial-2026-11-17-44050933385.tar.gz);
analyzer and resistance gates remain open.
The current-source campaign,
[`44142495055`](https://github.com/seifreed/r2morph/actions/runs/44142495055),
completed all 32 shards on `b656b0dc`, covering 362 ELF x86-64 samples and 22
passes. It observed all 7,964 pass rows and 71,676 analyzer rows; 55,220
(77.04%) completed, with zero errors or missing rows. Six analyzer slots had
full coverage; Unicorn completed 7,436 rows and could not execute 528; Binary
Ninja and IDA Pro were unavailable for all rows. The automated VM smoke covered
15 fixtures over ten seeds; semantic parity, diversity, and tamper-probe checks
passed, while progressive bytecode growth was supported on six fixtures and
388/2,295 cross-seed comparisons exceeded 0.8 similarity. This bounded evidence
does not establish generalized resistance. The independent automated review
passed 28 checks, but Marc Rivero Lopez's human approval remains bound to
`a111f923` and does not cover later production changes. See the
[hash-bound summary](docs/protection-adversarial-2026-11-18-44142495055-summary.json),
[complete reports](docs/protection-adversarial-2026-11-18-44142495055.tar.gz),
[review record](docs/protection-independent-review-run-2026-11-18-44166019050.json),
and [regression test](tests/unit/test_published_adversarial_campaign_44142495055.py).
The all-analyzer and published-resistance gates remain open.
On source `6d8d450a`, a local one-fixture `CodeVirtualization` measurement
completed IDA Pro decompilation for both the original and protected ELF, and
Unicorn returned the same exit code (45). Six of nine analyzer slots completed;
Binary Ninja was unavailable for lack of a license, while Ghidra and Triton were
unavailable in this local environment. This is one sample, not analyzer-matrix
coverage. See the [hash-bound report](docs/protection-adversarial-current-main-local-2026-11-18-6d8d450a.json),
[summary](docs/protection-adversarial-current-main-local-2026-11-18-6d8d450a-summary.json),
and [regression tests](tests/unit/test_published_local_adversarial_current_main_6d8d450a.py).
An expanded local shard on source `9112e77f` measured all 22 configured passes
across four ELF x86-64 repository fixtures. It recorded 88/88 pass rows and
528/792 completed analyzer rows with no pass/analyzer errors or missing rows;
Binary Ninja, Ghidra, and Triton were unavailable. angr emitted unsupported VEX
and CCall diagnostics, so its completed rows do not establish full decompiler
coverage. The generated Linux corpus was not run on this macOS host. This is
bounded analyzer evidence, not generalized resistance; see the [hash-bound
summary](docs/protection-adversarial-current-main-2026-11-18-9112e77f-shard-0-summary.json)
and [compressed report](docs/protection-adversarial-current-main-2026-11-18-9112e77f-shard-0.json.gz).
On source `7cb29ce1`, the next local shard covered four more fixtures and all 22
passes (88 pass rows, 528/792 analyzer rows completed, zero errors or missing
rows; eight passes applied). The same three tools remained unavailable locally.
See the [hash-bound summary](docs/protection-adversarial-current-main-2026-11-18-7cb29ce1-shard-1-summary.json)
and [compressed report](docs/protection-adversarial-current-main-2026-11-18-7cb29ce1-shard-1.json.gz).
This is partial analyzer evidence; both analyzer completeness and resistance
remain open.
The complete analyzer workflow on source `1cf52005` covered 362 fixtures (200
generated), 22 passes, 7,964 pass rows, and 71,676 analyzer slots: 55,220 rows
completed with no errors or missing rows. Ghidra and Triton completed every
row; Binary Ninja and IDA Pro were unavailable, and Unicorn reported 528
unsupported rows. Its separate 15-fixture, ten-seed VM smoke still requires
human adversarial review. See the [hash-bound summary](docs/protection-current-production-adversarial-2026-11-18-44223496306-summary.json)
and [shard/VM archive](docs/protection-current-production-adversarial-2026-11-18-44223496306.tar.gz).
Analyzer completeness and general resistance remain open.
When Unicorn reports an invalid instruction, its unavailable report retains the
failing address and a four-byte opcode prefix when readable. Other emulation
faults remain errors instead of being mislabeled as unsupported capabilities.
The test emulator now handles aligned 256-bit `VMOVDQA` memory forms and
RIP-relative `VMOVAPS` loads, register `VPBROADCASTB`, memory-form `VMOVDQU` loads and
stores, lane-local `VPSHUFLW` and `VPSHUFHW`, `VPSLLVD`, 256-bit low/high unpack
operations, and register `VEXTRACTI128` and `VINSERTI128` used by the observed
fixtures. ELF execution now starts with a Linux-style `argc`/`argv`/`envp` and
minimal auxv, including `AT_RANDOM`, so static libc startup sees the process
state it expects; the syscall boundary captures both `exit` and `exit_group`.
Its VEX2 memory decoder also ignores extension bits that do
not exist in that prefix format. Focused tests cover these instruction
semantics, oversized shifts, memory addressing, initial stack data, and lane
boundaries. Integration tests also replay every executable ELF x86-64 fixture
in `fixtures/dataset` through the local emulator and require an exit status.
This expands only the local test emulator; an analyzer campaign is still needed
before revising historical unavailable-row counts or claiming broad corpus
coverage.
The [local replay report](docs/protection-adversarial-local-vex256-2026-12-02.json)
on source `3750a8dd` measured one ELF x86-64 VEX.256 fixture through all 22
passes: IDA Pro and Unicorn each completed all 22 pair rows with zero errors or
unavailable results, and Unicorn returned exit code 42 for every original and
protected binary. Twenty passes were no-ops, one was omitted, and one applied;
this single-fixture result does not close the corpus-wide analyzer gate.
The current automated report records `human_signoff: not-attested` and
`release_decision: no-human-signoff-required`. The project has removed current
human review of resistance results from its active objectives. Human
independent review approved the historical commit
`a111f923df43a66826b71ab70db8a484532fbf3b`; the record remains for provenance.
Human independent review approved the reviewed commit only.
The project owner
confirms Marc Rivero Lopez's independence and specialist experience in binary
rewriting and virtualization. He reviewed memory, direct/indirect calls,
returns, flags, FP/SIMD, varargs/ABI,
unwinding, TLS/signals, SSA, and liveness paths; unsupported instructions must
fail closed instead of producing partial protected functions. Diagnostics
include instruction address, mnemonic, type, size, bounded opcode preview,
capability, and reason. The review covered VM ISA/opcode diversification,
dispatcher/handler alternatives, superinstructions, anti-tamper, and progressive
bytecode protection, fuzz properties, failure handling, and bounded report
data. This approval applies to that commit only and does not attest to the
current tree. A new review is outside the active release objectives.
Current VM resistance artifacts cover 10 seeds with 255 handlers per seed,
0 exact normalized cross-seed handler matches, 0 exact normalized within-seed
handler matches, all four combinations of threaded/central dispatch and
`jmp`/stack-return transfer, normalized nearest similarity mean 0.653
(328/2,295 comparisons at or above 0.8; maximum 0.933), and 12 handler stride
values documenting target handler stride diversity. These finite seed-diversity
measurements describe generated output variation; they do not measure
generalized attack cost or establish resistance to professional reverse
engineering.
The reports are
[`docs/protection-handler-clustering.json`](docs/protection-handler-clustering.json)
and [`docs/protection-bytecode-grammar.json`](docs/protection-bytecode-grammar.json).
The independent analysis report explicitly limits its evidence to one fixture
and one pass and states that it does not establish general resistance to
professional reverse engineering. These results remain evidence limitations;
published resistance results are outside the active 1.0 objectives.

On source `5b7b566a`, a 100-seed follow-up measured generated handler templates:
all 100 opcode assignments were unique, with zero within-seed duplicate
handlers, but 38 exact normalized handler matches appeared across seeds (19
pairs). The [hash-bound summary](docs/protection-vm-handler-diversity-local-2026-11-19-5b7b566a-100seeds-summary.json)
and [raw report](docs/protection-vm-handler-diversity-local-2026-11-19-5b7b566a-100seeds.json)
record this template-only measurement; they do not measure execution or
analyst attack cost, so the resistance gate remains open.

After adding seeded byte-load and SIMD move forms, the same 100-seed range on
source `c6a124a2` measured 32 normalized cross-seed handler matches in 16
pairs, down from 38; within-seed matches remained zero. The
[hash-bound summary](docs/protection-vm-handler-diversity-local-2026-11-20-c6a124a2-100seeds-summary.json)
and [raw report](docs/protection-vm-handler-diversity-local-2026-11-20-c6a124a2-100seeds.json)
record the result. This is a measured reduction, not zero-collision evidence or
a claim of generalized resistance; the gate remains open.

An audit found that five older local VM resistance reports counted 720 missing
native tamper observations as divergent. Those historical tamper claims are
retracted; their hash-bound files remain unchanged, and the resistance gate
stays open. New measurements distinguish `completed`, `partial`, and
`unavailable` tamper evidence and represent unknown divergence as `null`. See
the [correction ledger](docs/vm-resistance-metric-correction-2026-11-20.json)
and its [regression test](tests/unit/test_vm_resistance_metric_correction.py).

---

## Quick Start

```bash
# Mutate with stable passes
r2morph mutate input.elf -o output.elf -m nop -m substitute -m register

# SARIF report for CI/CD
r2morph mutate input.elf -o output.elf --format sarif --report mutations.sarif

# Reproducible run
r2morph mutate input.elf -o output.elf --seed 1337

# Runtime validation
r2morph validate original.elf mutated.elf --corpus fixtures/dataset/runtime_corpus.json

# CI gate: fail if severity below threshold
r2morph mutate input.elf -o output.elf --report report.json --min-severity bounded-only

# Display and filter reports
r2morph report report.json --only-pass nop --summary-only
r2morph report report.json --format sarif -o report.sarif
```

When file-output comparison is enabled, each runtime case must list the output
paths to monitor in `monitored_files` (or in the validator configuration). The
validation fails if file comparison is requested without any monitored paths,
so an empty file set cannot be mistaken for verified filesystem parity.
Monitored paths must resolve inside the per-run directory; absolute paths,
parent traversal, and symlinks that escape it are rejected.
Timeouts and other unsuccessful executions also fail validation even when both
the original and mutated binary produce the same failure result.
When exit-code comparison is enabled, the original run must also match the
test case's `expected_exitcode`; matching the same unexpected code is a failure.

---

## CLI Reference

### Commands

| Command | Description |
|---------|-------------|
| `r2morph mutate` | Apply mutations, validate, export binary + report |
| `r2morph validate` | Compare original vs mutated binary behavior |
| `r2morph report` | Display, filter, or convert a saved report |
| `r2morph analyze` | Analyze binary structure and functions |
| `r2morph functions` | List functions in a binary |
| `r2morph version` | Show version |

### Report Filters

| Filter | Purpose |
|--------|---------|
| `--format <json\|sarif>` | Output format (JSON default, SARIF 2.1.0) |
| `--only-pass <name>` | Restrict to one mutation pass |
| `--only-mismatches` | Show only symbolic observable mismatches |
| `--only-failed-gates` | Show only failed severity gates |
| `--only-degraded` | Show only degraded validation modes |
| `--summary-only` | Print textual triage summary only |
| `--output <file>` | Export filtered JSON |
| `--require-results` | Exit 1 when filtered view is empty |
| `--min-severity <sev>` | Require minimum severity in view |

---

## Observability

r2morph writes human-readable development logs to stderr and selects
newline-delimited JSON automatically when
`R2MORPH_ENVIRONMENT=production`. Levels, file rotation, correlation,
redaction, and event conventions are documented in
[Logging and observability](docs/observability.md).

```bash
R2MORPH_ENVIRONMENT=production R2MORPH_LOG_FILE=./r2morph.jsonl \
  r2morph mutate sample.bin -o sample.mutated
```

---

## SARIF 2.1.0 Integration

Reports in SARIF format include:

- **MITRE ATT&CK taxonomy** - T1027 (Obfuscated Files), T1027.001 (Binary Padding), T1027.002 (Software Packing)
- **Partial fingerprints** (SHA256) for deduplication across CI runs
- **Code flows** showing mutation chains per function
- **Related locations** linking mutations to validation failures
- **Disassembly snippets** in the rendered field alongside hex bytes
- **Fix suggestions** with byte-level replacements

Compatible with GitHub Code Scanning, Azure DevOps, SonarQube, and any SARIF 2.1.0 consumer.

---

## Python API

```python
from r2morph import MorphEngine
from r2morph.mutations import NopInsertionPass, InstructionSubstitutionPass, RegisterSubstitutionPass

with MorphEngine() as engine:
    engine.load_binary("input.elf").analyze()

    engine.add_mutation(NopInsertionPass())
    engine.add_mutation(InstructionSubstitutionPass())
    engine.add_mutation(RegisterSubstitutionPass())

    result = engine.run(validation_mode="structural", report_path="report.json")
    engine.save("output.elf")

print(f"Applied {result['total_mutations']} mutations")
```

---

## Detection & Analysis

| Module | Capability |
|--------|-----------|
| **Obfuscation Detector** | Commercial packer signatures (VMProtect, Themida, UPX, etc.), confidence scoring |
| **Entropy Analyzer** | Section entropy analysis for packing/encryption detection |
| **Pattern Matcher** | Anti-debug, anti-VM, string encryption, import hiding detection |
| **Similarity Hasher** | Fuzzy hashing for binary comparison (ssdeep-style) |
| **Control Flow Detector** | CFF, opaque predicates, VM dispatch, MBA expression detection |
| **Packer Signatures** | 50+ categorized signature database |

## Devirtualization (Experimental)

| Module | Status | Notes |
|--------|--------|-------|
| **VM Handler Analyzer** | Working | Pattern-based handler classification |
| **MBA Solver** | Working | Z3 SMT solver, max 8 variables, timeout-bounded |
| **CFO Simplifier** | Framework | Pattern library defined, application incomplete |
| **Binary Rewriter** | Framework | Patch/relocation infrastructure |

## Instrumentation (Experimental)

Frida integration for dynamic analysis: process spawning, script injection, API call logging, anti-analysis detection. Requires `frida` package.

---

## Report Schema

JSON reports follow a documented schema at `r2morph/reporting/report_schema.json`. Each report includes:

- **metadata**: tool version, timestamp, duration, platform
- **input/output**: binary path, architecture, format, function count
- **passes**: per-pass mutation counts, timing, diff summaries
- **mutations**: flat list with address, bytes, disassembly, function, section
- **validation**: mode, results, symbolic coverage
- **gate_evaluation**: severity gate outcomes for CI
- **summary**: aggregated statistics

---

## Requirements

- Python 3.10+
- radare2
- Optional: `lief` (PE/Mach-O/section creation), `angr` (symbolic validation), `frida` (instrumentation), `z3-solver` (MBA simplification)

---

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

---

## Support the Project

If you find r2morph useful, consider supporting its development:

<a href="https://buymeacoffee.com/seifreed" target="_blank">
  <img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" height="50">
</a>

---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

**Attribution Required:**
- Author: **Marc Rivero** | [@seifreed](https://github.com/seifreed)
- Repository: [github.com/seifreed/r2morph](https://github.com/seifreed/r2morph)

---

<p align="center">
  <sub>Made with dedication for the reverse engineering community</sub>
</p>
