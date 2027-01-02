# Release Blockers

## Active 1.0 scope — 2027-01-02

Current matrix evidence is 242/242 non-official cells (100%), with no
`not-supported` combinations. The active `cross_platform_parity` criterion has
the explicit scope `bounded-eight-group-platform-smoke`: it requires the exact
main run to produce eight complete JUnit reports covering every mapped pass
cell, with no failures, errors, or skips. This scope verifies the selected
fixtures and modeled states only; it does not establish parity for every input
or general production support. Candidate Platform Evidence run
[`53322055062`](https://github.com/seifreed/r2morph/actions/runs/53322055062)
passed all eight platform jobs. The aggregated report
[`platform-evidence-summary-53322055062.json`](platform-evidence-summary-53322055062.json)
records 1077 cases with zero failures, errors, or skips and is bound to source
SHA `faa2fbe9af849ea6e5f4bcca91e9760e0bdccefb`. The one-zero release gate is
blocked by the separate `scale_representativeness` criterion. It requires a
reproducible report covering all 16 language, symbol, and size profiles; the
benchmark workflow exists, but a qualifying, candidate-bound complete
representative measurement report is not yet available. The bounded platform smoke does not establish general platform
support.
For stable-major tags, the gate requires platform and scale evidence from the candidate
commit or an ancestor whose only later changes publish that evidence: the
readiness ledger, this blocker note, the platform summary, its published
evidence test, or `docs/scale-results.json`. Any other source, test, fixture, workflow, or build-input change
after measurement invalidates the evidence. Historical readiness status alone
cannot approve a newer product state.
The release workflow records SHA-256 values for the wheel, source archive, and
SBOM in a manifest bound to the tag version and commit, then verifies that
manifest before wheel tests, attestations, or publication.

## Installed SDK runtime contract — 2026-12-19

On macOS ARM64 with Python 3.15.3, the installed `0.4.0b1` wheel built from
source SHA `299c96a3a93b0678eee85f8ec24ff847a2040c11` passed all 11 tests in
the supplied `test_r2morph_runtime_contract.py` (SHA-256
`44255298399739828dca890df9f495bb8dc277995ce788b404744577b39db0bc`). The
basic usage example also exited successfully and reported three passes run,
zero mutations, and structural validation passed. The example verifies package
loading and result handling; this run does not establish a successful mutation
for that fixture or native Linux execution. Wheel SHA-256:
`71c637c111ef86c3e628ceafbb5eb82a4f8d83723abe8f50257049793db9760e`; source
archive SHA-256:
`9fcf0a5103a0ada3bdb087abb7fbfdb02e3f189094146f6752b7b2ebc9c20e94`.
This package check does not close the open source-bound platform parity or
scale representativeness criteria above.

The contract was repeated against commit
[`d680be49`](https://github.com/seifreed/r2morph/commit/d680be497c8dc305f54856707aba1c8a75ba0600)
using an isolated wheel install on macOS ARM64 with Python 3.15.3. All 11
supplied runtime contract tests passed (test file SHA-256 unchanged). The basic
usage example loaded the installed wheel, applied 41 mutations across three
passes, passed structural validation, and saved its output. This does not claim
native Linux execution. Wheel SHA-256:
`0a0b27e2eeb4972b4a6e2e0f244c89335dca41b483ab834b02a52b757d8930c2`; source
archive SHA-256:
`964a24c19c178e340d52a80966e62a203dbb0c7abe3f0cc687b1ab8ac723da8f`.

The contract and installed-package example were repeated from exact-main source
SHA `54ae79df4245e55d557dee2e0bf66dc68159df62` on macOS ARM64 with Python
3.15.3. All 11 supplied runtime contract tests passed against an isolated
`0.4.0b1` wheel (test file SHA-256
`44255298399739828dca890df9f495bb8dc277995ce788b404744577b39db0bc`). The
installed `examples/basic_usage.py` ran on `fixtures/dataset/elf_x86_64`,
applied one mutation across three passes, passed structural validation, and
saved both the output binary and report. Wheel SHA-256:
`6b531c8a62874b402729f35906758faf918973c391c6779bd2ab700c55fe768c`. This is
macOS ARM64/Python 3.15.3 package evidence for that fixture; it does not replace
the pending exact-main CI, cross-platform parity, or scale evidence.

The contract was also run from a non-editable wheel built from current `main`
source SHA `e3c298bc819762db65ceaa70d749d6e0ebe4d19e`, on macOS ARM64 with Python
3.15.3. All 11 tests passed. Wheel SHA-256:
`2bc642506edc6167dc33d82a07eb8309f06f8062a5daa97976238807310dc686`;
contract-test SHA-256:
`44255298399739828dca890df9f495bb8dc277995ce788b404744577b39db0bc`. The
installed `examples/basic_usage.py` also completed and saved its output and
report, with three passes run, zero mutations, and structural validation
passing. This verifies the current wheel's API contract and example execution
for this fixture; it does not show mutation efficacy or establish Linux,
cross-platform parity, or scale support.
From that same installed wheel, the documented CLI `mutate` and `validate`
commands also ran on the native Mach-O fixture: mutation completed with zero
changes and structural validation passed; validation of the saved output then
passed three runtime checks (exit code, stdout, stderr). This confirms command
syntax and package execution only, not that a mutation applied successfully.

The supplied runtime contract tests also passed 11/11 against a locally built
and installed wheel from source SHA `b96a82724faae4e2a1125a5bd2066b66b4837951`
in a Linux x86-64 container with Python 3.15.3; the import resolved from
`site-packages`. The tests use isolated temporary executables and in-memory
engine doubles. They cover byte comparison, file observations, working
directory isolation, permission preservation, and engine runtime policy, but
do not execute a transformed native ELF fixture. Contract-test SHA-256:
`44255298399739828dca890df9f495bb8dc277995ce788b404744577b39db0bc`.

Exact-main workflow run
[`50511221468`](https://github.com/seifreed/r2morph/actions/runs/50511221468)
on source SHA `421cdc87adc042af842289d0b3be36bcdabc775b` also passed its native
Linux ARM64 job. The uploaded JUnit reports contain 44 ARM64 integration cases
and four instruction-substitution cases, with zero failures, errors, or skips.
They cover the listed native fixtures and rollback/no-op checks only; they do
not establish general ARM64 parity. The broader CI and platform aggregation
remain in progress.

`SelfModifyingCode × ELF64 AArch64` accepts the pinned static `ET_EXEC` fixture
with a page-local straight-line leaf body. Exact-main Linux ARM64 run
[`49094627048`](https://github.com/seifreed/r2morph/actions/runs/49094627048)
passed native execution and syscall parity, probability-zero full-image
identity, and full-image rollback after a partial write. It requires
`single_threaded_initialization=True`; callers must invoke the transformed
function before other threads execute code from affected pages. The fixture
does not establish support for PIE, dynamic ELF, or arbitrary ARM64 functions.

`SelfModifyingCode × ELF32 ARM/A32` remains limited to static little-endian EABI
v5 A32 leaves with readable/executable page-owned code and caves. It also
requires `single_threaded_initialization=True`. Unicorn models permission
changes and checks requested cache synchronization, but does not reproduce
ARM32 kernel `cacheflush` effects; native ARM32 kernel behavior, Thumb, and
general ARM execution are not claimed. The broader cross-platform parity gate
remains open.

`CodeVirtualization × ELF64 AArch64` accepts a static `ET_EXEC` image with a
bounded register-only leaf prefix and a validated executable cave. It rejects
dynamic loading, relocations, unwind records, owned/referenced caves, and exact
or page-rounded `.text` aliases. The Unicorn fixture exercises function state,
fall-through, rollback, and rejection paths. Fifteen focused tests pass on
Python 3.14.10 and 3.15.2; native AArch64 execution is not claimed.

`PolymorphicEngine × ELF32 ARM/A32` and `× ELF64 AArch64` enable only the
pattern-substitution stage. The ARM32 evidence uses an `ET_REL` function; the
AArch64 image is `ET_EXEC`, but Unicorn emulates only the isolated function. Two
tests per cell pass on Python 3.14.10 and 3.15.2. Loader behavior, the default
multi-stage profile, and native ARM execution are not claimed.

`ImportObfuscation × ELF64 AArch64` redirects direct calls to verified
`R_AARCH64_JUMP_SLOT` imports in dynamic `ET_EXEC` images through guarded NOP
caves. Caves overlapping `e_entry`, symbols, or references are rejected; an
anonymous function range is accepted only when it exactly spans the guard, NOP
run, and terminal `RET`. Unicorn intercepts the PLT and checks arguments/result;
dynamic loader resolution and native AArch64 execution are not claimed. Seven
focused tests pass on Python 3.14.10 and 3.15.2.

`ImportObfuscation × ELF32 ARM/A32` handles direct A32 calls to verified
`R_ARM_JUMP_SLOT` imports in little-endian fixed-address `ET_EXEC` images. It
rejects PIE, unsupported relocation/call layouts, and caves claimed by the
entrypoint, symbols, functions, or references. Partial callsite and stub writes
are restored and verified; recovery failure raises `MutationRollbackError`.
Unicorn intercepts the PLT, so dynamic loader resolution and native ARM
execution are not claimed. Eight focused cases pass on Python 3.14.10 and
3.15.2.

`FunctionOutlining × ELF32 ARM/A32` moves only complete leaf functions of
register-only A32 instructions ending in `BX LR`. It rejects dynamic-loader
images, relocations, unwind, page aliases, incoming references, and zero caves
owned by functions, ELF symbols, or `e_entry`. The positive fixture exercises
the unfiltered radare2 auto-function result; it ignores an anonymous `fcn.*`
range only when its full extent consists of zero bytes and it has no xrefs or
strong symbol/entrypoint overlap. The emulator compares modeled register, CPSR,
return, and stack state for 80 inputs/flag combinations. Fourteen ELF32/ELF64
focused tests pass on Python 3.14.10 and 3.15.2. Native ARM execution is not
claimed.

`APIHashing × ELF32 ARM/A32` handles only direct calls to verified
`R_ARM_JUMP_SLOT` imports in little-endian `ET_EXEC` images. PIE and unsupported
relocations/calls are rejected. Unicorn intercepts the PLT target to compare
arguments, return values, and the hash marker; it does not simulate dynamic
symbol resolution. Partial writes are restored and verified, with
`MutationRollbackError` aborting the pipeline if recovery fails. Thirteen
focused ELF32/ELF64/Mach-O ARM32 tests pass on Python 3.14.10 and 3.15.2.
Native ARM execution is not claimed.

`CodeMobility × ELF32 ARM/A32` adds a bounded little-endian static `ET_EXEC`
preview. It moves one terminal register-only block into a validated `.text`
cave, rejects relocations, unwind, dynamic loading, page aliases, claimed
functions/symbols/entry points, and incoming references, and verifies emulated
state with Unicorn. An unrecoverable partial rollback now raises
`MutationRollbackError` and aborts the pipeline before output is saved. The
focused regression set passes 48 tests on Python 3.14.10 and 3.15.2; Ruff,
Black, and mypy pass. The matrix records 233/242 non-official cells (96.28%),
with 9 `not-supported` combinations. Native ARM execution is not claimed.
Exact-main CI remains pending.

ELF32 ARM/A32 adds bounded `ShortJumpPatching` and `CodeVirtualization`
previews; both use Unicorn to check equivalence and reject unsafe executable
layouts, with partial installation rollback verified. The Mach-O ARM32/A32
CodeVirtualization path now accounts for the text section's runtime bias when
building its bytecode pointer, and the test starts from the analyzed function
entry. The three focused suites pass 20 tests on Python 3.14.10. The matrix
records 232/242 non-official cells (95.87%), with 10 `not-supported`
combinations. These are emulated previews, not native ARM32 evidence.
Exact-main CI remains pending.

ELF ARM/AArch64 adds bounded `BlockReordering` and `OpaquePredicates` previews
for ELF32 ARM/A32, plus `CodeMobility`, `ShortJumpPatching`, `FunctionOutlining`,
and `APIHashing` previews for ELF64 AArch64. Their compiled fixtures use
Unicorn to check the stated architectural behavior and rejection/rollback
paths; APIHashing intercepts at PLT and does not model dynamic symbol
resolution. The prior six-cell regression run passed 25 focused tests on
Python 3.14.10 and 3.15.2. The matrix then recorded 230/242 non-official cells (95.04%), with 12
`not-supported` combinations. Native ARM execution and general format parity
are not claimed. Exact-main CI for this advance is pending.

The bounded `CodeVirtualization` parity gap that blocked this release scope is
now covered by experimental, test-backed PE/Mach-O previews for ARMNT Thumb,
AArch64, and Mach-O ARM32/A32; no scoped CodeVirtualization PE/Mach-O parity
cell remains unsupported. Exact-main CI for this combined advance is pending.
ELF x86-32 CodeVirtualization, ELF AArch64 AntiDisassembly and BlockReordering,
and ELF ARM32 StackStrings and A32 AntiDisassembly added five further bounded
preview cells with fail-closed and emulated evidence. At that prior update,
local validation passed 442 focused tests under Python 3.14.10 and 3.15.2; its
matrix snapshot recorded 221/242 non-official cells (91.32%) with 21
`not-supported` combinations.
The ELF ARM32/A32 `PatternSubstitution` preview now adds one bounded evidence
cell: it rewrites only an unconditional zeroing `MOV` in a 32-bit A32 function
and verifies the result and all NZCV states under Unicorn. Flag-setting,
relocation-bearing, and non-A32 functions are skipped. The object layout is
retained; native ARM32 execution is not claimed. At that update, the matrix
recorded 216/242 non-official cells (89.26%), with 26 `not-supported`
combinations.

The broader support matrix now records 21 non-official `not-supported`
combinations outside this scoped release gap. PE32 and Mach-O i386 have bounded
`CodeVirtualization` previews for complete `MOV EAX, imm32`…`RET` functions;
PE ARMNT Thumb supports only complete `MOVS r0,#imm8; NOP; BX LR` functions.
The previews verify loader/cave rejection and rollback under Unicorn.
The bounded Mach-O ARM64 `SelfModifyingCode` preview verifies the imported
protection/cache APIs and executes under Unicorn with an ASLR slide. The
bounded Mach-O i386 and ARM32/A32 `SelfModifyingCode` and Mach-O ARM32 Thumb
`ShortJumpPatching` previews now have test-backed evidence and are no longer
in that gap count. A fixed-base
PE32+ x86-64 `CodeVirtualization` preview also has bounded Unicorn evidence.
Mach-O x86-64 `CodeVirtualization` now has a fixed-image preview with ABI,
write-bound, rejection, and rollback evidence. Bounded AArch64 Unicorn previews
now cover PE32+ ARM64 and Mach-O arm64 for complete entry leaf functions using
only supported W0 immediate operations and `RET X30`. PE requires dynamic-base,
relocation-safe code; Mach-O requires PIE and slide-safe PC-relative code.
Both reject signatures/unwind metadata, verify executable caves without
incoming xrefs, and roll back entry/cave writes on validation or installation
failure. They do not claim native execution or general AArch64 support. The
Mach-O ARM32/A32 preview accepts only static non-PIE `MH_EXECUTE` functions of
`MOV r0,#imm8; BX LR`, preserves CPSR flags and registers, and tests entry/cave
rollback under Unicorn. It does not claim dyld binding or general ARM support.
Published resistance results and a current-tree human review of those results
are explicit non-goals; they do not block release readiness. Automated
resistance reports and the historical human approval remain available as
informational evidence. Binary Ninja remains optional and unavailable.

## ELF ARM32/A32 PatternSubstitution emulation preview — 2026-12-07

The ELF32 little-endian fixture contains one complete A32 function. The pass
rewrites only the four-byte, unconditional, flag-neutral `mov r4, #0` to
`eor r4, r4, r4`; functions whose analysis metadata does not confirm 32-bit
instruction mode are skipped. Unicorn compares general registers, SP, LR, and
NZCV for all 16 flag states. Radare2 reopens the object with unchanged layout.
This is bounded emulation evidence, not native ARM32 execution.

## Mach-O ARM32/A32 SelfModifyingCode synthetic-import preview — 2026-12-07

The preview accepts a fixed synthetic `MH_EXECUTE` with a page-local,
file-backed A32 leaf and synthetic import metadata for `mprotect` and
`sys_icache_invalidate`. Unicorn hooks model both imports, check the RWX-to-RX
transition and restored code/caller state, and verify byte-identical rollback
after an injected write failure. This does not prove dyld binding or native
macOS ARM32 execution. At that step the support matrix recorded 214/242
evidenced non-official cells (88.43%), with 28 `not-supported`; the subsequent
CodeVirtualization AArch64 and ARM32 previews raise it to 215/242 (88.84%),
with 27 `not-supported` and no scoped CodeVirtualization PE/Mach-O gap.

## Mach-O ARM64 SelfModifyingCode PIE emulation preview — 2026-12-07

The preview accepts only file-backed, page-local ARM64 functions in `__TEXT,__text`
and verifies the symbol, stub, and indirect pointer-table entries for both
`mprotect` and `sys_icache_invalidate`. Unicorn models those imports and checks
the result, caller state, restored bytes, and permission transitions at the
preferred image base and with an ASLR slide. Malformed segment bounds, mismatched
stub pointers, and failed or raising writes are rejected or rolled back. This
does not establish real dyld binding or native macOS execution.

## Mach-O ARM32 Thumb ShortJumpPatching preview — 2026-12-07

The bounded `MH_OBJECT` preview requires Thumb-marked symbols in executable
`__TEXT,__text`, no section relocations, a verified conditional branch target,
and two NOP halfwords of slack. The parser bounds Mach-O load commands by
`sizeofcmds` and rejects malformed or mixed ARM/Thumb inputs without writes.
Unicorn compares complete CPU, flag, stack, and PC state over 48 input/flag
combinations. Native execution is not claimed.

## Mach-O i386 SelfModifyingCode synthetic-import preview — 2026-12-07

The fixed non-PIE `MH_EXECUTE` preview validates the `_mprotect` import through
the symbol, stub, and indirect-symbol tables, then builds a cdecl decrypt stub
that restores RX permissions and traps on API failure. Unicorn explicitly
models the import and verifies the RWX-to-RX transition, restored bytes, and
preserved result/register/stack/flag state. This does not claim dyld binding or
native macOS execution.

## Mach-O ARM32 A32 APIHashing known-import dispatch preview — 2026-12-07

The synthetic `MH_EXECUTE` fixture has two verified import stubs and a guarded
`__text` NOP cave. The pass loads each known hash into `r12`; an A32 dispatcher
compares it against a known-import table and branches to the selected stub.
Unicorn checks distinct targets, arguments, LR, preserved registers, SP, and
returns; an unknown hash reaches UDF. This demonstrates dispatch among known
imports only, not dynamic export resolution, dyld binding, or native execution.
The matrix records 203/242 evidenced non-official cells and 39
`not-supported`; 10 parity cells remain.

## PE ARMNT Thumb CodeMobility bounded preview — 2026-12-07

The pinned PE32 fixture moves a terminal register-only 16-bit Thumb block
ending in `bx lr` into an unreferenced NOP cave within `.text`. The preview
requires a relocation-free PE32 ARMNT executable with no unwind metadata or
DLL characteristics, and rejects PC-relative blocks or unsafe branches without
writes. Unicorn compares GPR, SP, LR, PC, CPSR, and stack over 64 input/flag
combinations. Native Windows ARM32 execution is not claimed. The matrix records
202/242 evidenced non-official cells and 40 `not-supported`; 11 parity cells
remain.

## Mach-O i386 APIHashing synthetic-metadata emulation preview — 2026-12-07

The synthetic `MH_EXECUTE` fixture contains a `puts` import record and
`CALL rel32`; radare2 recognizes the import metadata and Unicorn models the
lazy pointer target. The test verifies trampoline semantics and rejects a `JMP`
reference without writes. This does not demonstrate dyld binding or native i386
execution. The matrix records 191/242 evidenced non-official cells and 51
`not-supported`; 21 parity cells remain.

## PE ARMNT Thumb FunctionOutlining bounded preview — 2026-12-07

The existing pinned PE32 fixture moves only a Thumb `MOVS` immediate into an
unreferenced zero-filled `.text` cave, with short branches preserving the
original flow. Relocations, unwind metadata, unsupported instructions, and
referenced caves are rejected. Unicorn compares GPR, SP, LR, PC, CPSR, and stack
across 64 input/flag combinations. Native Windows ARM32 execution is not
claimed. The matrix records 190/242 evidenced non-official cells and 52
`not-supported`; 22 parity cells remain.

## Mach-O x86-64 SelfModifyingCode fixed-image emulation preview — 2026-12-07

The pinned non-PIE Mach-O executable fixture verifies one function is encrypted,
then decrypts and executes to the same result under Unicorn, including caller-saved
GPR and XMM preservation. The imported
`mprotect` call is modeled by an emulator hook. PIE images and images without a
verified `mprotect` import are rejected without writes. This bounded preview
does not claim native macOS execution. The matrix records 189/242 evidenced
non-official cells and 53 `not-supported`; 23 parity cells remain.

## PE AArch64 PolymorphicEngine pattern-only emulation preview — 2026-12-07

The pinned PE32+ fixture enables only PatternSubstitution, applies one verified
four-byte rewrite, reopens with the same layout, and compares GPR, SP, NZCV, PC,
and stack under Unicorn across four inputs. Unsupported patterns are rejected
without writes. The default multi-stage profile and native Windows ARM64
execution are not covered. The matrix records 188/242 evidenced non-official
cells and 54 `not-supported`; 24 parity cells remain.

## PE ARMNT Thumb AntiDisassembly bounded preview — 2026-12-07

The PE32 ARMNT fixture replaces two exact Thumb NOP instructions with a branch
over an unreachable `BX LR`. Unicorn compares registers, stack, flags, and
return state over 64 inputs/flag combinations. Non-NOP bytes and references to
the decoy are rejected. The preview preserves PE layout and does not claim
native Windows ARM execution. The matrix records 184/242 evidenced non-official
cells and 58 `not-supported`; 28 parity cells remain.

## Mach-O AArch64 CodeMobility object preview — 2026-12-07

The `MH_OBJECT` fixture moves one 12-byte terminal block into a zero-filled
`__text` cave. It rejects relocations, unwind sections, and interior xrefs;
Unicorn compares integer/vector registers, FP and flags, stack, and PC for 20
input/flag combinations. This object-only preview does not claim native Mach-O
execution. The matrix records 185/242 evidenced non-official cells and 57
`not-supported`; 27 parity cells remain.

## Mach-O AArch64 FunctionOutlining object preview — 2026-12-07

The `MH_OBJECT` fixture outlines a register-only block to a zero cave in
`__text`; files with relocations, unwind sections, or incoming references are
rejected. Unicorn compares full general/vector, FP, flags, stack, and PC state
over 112 input/flag combinations. LIEF is needed to verify relocations, and the
preview does not claim executable Mach-O support. The matrix records 186/242
evidenced non-official cells and 56 `not-supported`; 26 parity cells remain.

## PE AArch64 ImportTableObfuscation emulation preview — 2026-12-07

The PE32+ fixture redirects one direct `BL` call through a stub in a guarded
`.text` NOP cave, after verifying the imported thunk's `ADRP`/`LDR`/`BR` shape.
Unicorn compares complete integer/vector, FP, flag, stack, and PC state over 64
inputs/flags; an unguarded cave is rejected without writes. The original thunk
still resolves the API, so no hidden-name resolver or native Windows execution
is claimed. The matrix records 187/242 evidenced non-official cells and 55
`not-supported`; 25 parity cells remain.

## Mach-O ARM32 A32 AntiDisassembly bounded preview — 2026-12-07

The ARMv7 little-endian `MH_OBJECT` fixture replaces two exact NOP instructions
with a branch over an unreachable `BX LR`. Unicorn compares GPR, SP, LR, CPSR,
and PC. Different bytes, references into the decoy, and executable Mach-O
headers are rejected without writes. Native ARM execution is not claimed. The
matrix now records 183/242 evidenced non-official cells and 59 as
`not-supported`; 28 parity cells remain after the PE ARMNT addition.

## PE AArch64 APIHashing bounded preview — 2026-12-07

The real PE32+ fixture resolves a verified import thunk and guarded executable
`.text` cave. Unicorn compares full integer/vector, stack, FP, and flag state
for 64 input/flag combinations and confirms an unguarded cave is rejected
without writes. The stub embeds the existing hash value convention while the
original import thunk resolves the API; no hidden-name runtime resolver or
native Windows execution is claimed. The matrix now records 182/242 evidenced
non-official cells and 60 as `not-supported`; 30 parity cells remain.

## PE ARMNT Thumb SelfModifyingCode bounded preview — 2026-12-07

The checked PE32 fixture uses a verified `VirtualProtect` IAT and no
relocations. Unicorn exercises the Thumb decrypt/execute/restore stub, checks
restored code bytes and RX page protection, and compares register, stack, and
CPSR state with the original. The API calls are modeled by emulator hooks; no
native Windows ARM32 execution is claimed. The matrix now records 181/242
evidenced non-official cells and 61 as `not-supported`; 31 parity cells remain.

## Mach-O AArch64 PolymorphicEngine bounded profile — 2026-12-07

The experimental profile enables only PatternSubstitution. Its fixture requires
a mutation in `__text`, reopens the Mach-O image, and compares register, stack,
flag, and PC state under Unicorn; unsupported rewrites are rejected unchanged.
This does not validate the default multi-stage profile or native execution.
The matrix now records 180/242 evidenced non-official cells and 62 as
`not-supported`; 32 parity cells remain.

## PE AArch64 AntiDisassembly bounded preview — 2026-12-07

The PE32+ fixture replaces two exact executable-text NOPs with a branch over
an unreachable return. Unicorn checks all GPR, SP, LR, PC, NZCV, and stack state
for 64 input/flag combinations. Incompatible bytes and references into the
decoy are rejected without writes. No native Windows ARM64 support is claimed.
The matrix now records 179/242 evidenced non-official cells and 63 as
`not-supported`; 33 parity cells remain.

## PE ARMNT Thumb BlockReordering bounded preview — 2026-12-07

The fixture reorders contiguous Thumb CFG groups with verified internal
16-bit branches and register-only instructions. Unicorn compares full register,
flag, stack, and memory state over four inputs and 16 flag states. Relocations,
unwind sections, PC-relative instructions, and other PE machines are rejected
without writes. No native Windows ARM32 support is claimed. The matrix now
records 178/242 evidenced non-official cells and 64 as `not-supported`; 34
parity cells remain.

## Mach-O AArch64 ImportTableObfuscation bounded preview — 2026-12-07

The signed native fixture retargets a verified direct `BL` through a four-byte
stub in `__text` protected by an adjacent branch guard. Original and transformed
process output, stderr, and exit status match; invalid guards are rejected
without writes. This is bounded evidence, not general import rewriting. The
matrix now records 177/242 evidenced non-official cells and 65 as
`not-supported`; 35 parity cells remain.

## PE AArch64 FunctionOutlining bounded preview — 2026-12-07

The fixture moves supported register-only code to a zero-filled `.text` cave
and compares complete emulated state for 112 input/flag combinations.
Relocations, unwind metadata, unsupported instructions, and inbound references
into the moved interior are rejected byte-invariantly. No native Windows ARM64
support or PE metadata repair is claimed. The matrix now records 176/242
evidenced non-official cells and 66 as `not-supported`; 36 parity cells remain.

## PE ARMNT Thumb APIHashing bounded preview — 2026-12-07

The fixture exercises a direct imported `BL` call through a verified Thumb
thunk. The patch is limited to the call and a branch-guarded, unreferenced
`.text` cave; Unicorn checks GPR, stack, LR, and CPSR, and an unproven cave is
rejected without writes. The existing hash identifier convention remains, and
no native Windows ARM32 support is claimed. The matrix now records 175/242
evidenced non-official cells and 67 as `not-supported`; 37 parity cells remain.

## PE ARMNT Thumb ShortJumpPatching bounded preview — 2026-12-07

The fixture widens only supported conditional Thumb `B` instructions with a
matching target, no relocation, unreferenced adjacent NOP slack, and an
in-range wide branch. Unicorn compares registers and CPSR; incompatible
machine, target, relocation, range, and slack cases are rejected. No native
Windows ARM32 support is claimed. The matrix now records 174/242 evidenced
non-official cells and 68 as `not-supported`; 38 parity cells remain.

## Mach-O AArch64 AntiDisassembly bounded preview — 2026-12-07

The little-endian object fixture replaces two exact NOPs with a branch over an
unreachable return. Unicorn checks full state; incompatible bytes and a
reference into the decoy remain unchanged. This does not claim executable
Mach-O or native ARM64 support. The matrix now records 173/242 evidenced
non-official cells and 69 as `not-supported`; 39 parity cells remain.

## PE AArch64 CodeMobility bounded preview — 2026-12-07

The PE32+ fixture moves one terminal register-only block within file-backed
executable `.text`, then checks full emulated state for 112 input/flag
combinations. Relocations, unwind metadata, and inbound references into the
moved region are rejected byte-invariantly. No native Windows ARM64 execution
or PE layout metadata repair is claimed. The matrix now records 172/242
evidenced non-official cells and 70 as `not-supported`; 40 parity cells remain.

## PE ARMNT Thumb ControlFlowFlattening bounded preview — 2026-12-07

The PE32 fixture replaces a verified Thumb NOP run with a branch over
flag-neutral MOV instructions. It compares all general registers, SP, LR, CPSR,
and PC under Unicorn across four inputs and 16 incoming flag states. The pass
keeps unsupported prefixes unchanged; this does not establish native Windows
ARM32 support. The matrix now records 171/242 evidenced non-official cells and
71 as `not-supported`; 41 parity cells remain.

## Mach-O AArch64 BlockReordering bounded preview — 2026-12-07

The object-only fixture reorders four blocks in a 32-byte leaf function and
checks full general/vector, FP, stack, flags, PC, and memory state under
Unicorn. The gate rejects non-object Mach-O, relocations, unwind sections,
external references, and unsupported instructions without changing bytes.
Because radare2 does not discover this fixture through `aflj`, its exported
symbol is selected explicitly in the test. This is emulated object evidence,
not executable or native Mach-O support. The matrix now records 170/242
evidenced non-official cells and 72 as `not-supported`; 42 parity cells remain.

## PE ARMNT Thumb OpaquePredicates bounded preview — 2026-12-07

The pinned PE32 fixture replaces exactly three unrelocated, unreferenced Thumb
NOP halfwords at a `.text` block entry with complementary conditional branches
and an unreachable flag-neutral instruction. Unicorn checks all general
registers, stack, CPSR, and PC over four inputs and 16 incoming flag states.
This is emulated preview evidence, not native Windows ARM32 support. The matrix
now records 169/242 evidenced non-official cells and 73 as `not-supported`; 43
parity cells remain.

## Mach-O AArch64 ShortJumpPatching bounded preview — 2026-12-07

The pinned Mach-O object fixture widens four conditional branch forms only
when they have no relocation, agree with their encoded targets, and have
adjacent NOP space. Unicorn compares full general-register, stack, NZCV, and PC
state across five paths. This is emulated preview evidence, not native Apple
Silicon support. The matrix now records 168/242 evidenced non-official cells
and 74 as `not-supported`; 44 parity cells remain.

## Mach-O AArch64 APIHashing bounded preview — 2026-12-07

Native Apple Silicon evidence patches real `malloc` and `free` `BL` call sites
to stubs in a fixed, unreferenced `__TEXT,__text` NOP sled that is skipped by a
branch and ends at `RET`. It verifies output, exit status, text-only changes,
and the ad-hoc Mach-O signature. The stub loads the API identifier into
scratch `w16` and branches to the original import; it does not hide the import
name or provide hash-based runtime resolution. The matrix now records 165/242
evidenced non-official cells and 77 as `not-supported`.

## PE AArch64 BlockReordering bounded preview — 2026-12-07

This preview reorders contiguous leaf functions up to 256 bytes using a
register-only instruction whitelist and direct, in-range `B`/`B.cond` branches.
It rejects relocations, unwind records, PC-relative data, calls, and outside
references. The pinned fixture compares all GPR/vector state, FP state, flags,
and memory under Unicorn and validates the PE checksum/integrity. No native
Windows ARM64 execution is claimed. The matrix now records 166/242 evidenced
non-official cells and 76 as `not-supported`.

## Mach-O ARM32 A32 StackStrings bounded preview — 2026-12-07

This preview accepts fixed little-endian ARMv7 `MH_PRELOAD` images without
relocations or dynamic-link commands. It requires one literal `LDR r0`
followed by direct `BL`, a callee with at most four register arguments, and an
aligned caller stack; XOR_SINGLE and ADD_SHIFT are the only supported modes.
The fixture compares return, SP, `r4`, and CPSR under Unicorn, and rejects
relocatable files, other file types, PLAIN, and XOR_ROLLING unchanged. It does
not establish native ARM support or standard `MH_EXECUTE` support. The matrix
now records 167/242 evidenced non-official cells and 75 as `not-supported`.

## Mach-O ARM32 A32 OpaquePredicates bounded preview — 2026-12-06

This pass replaces exactly three aligned NOPs at a block entry in executable
`__text` with BEQ/BNE branches that converge beyond an unreachable MOV.
The fixed object fixture compares all GPRs, CPSR, SP, LR and return flow
for four R0 values and all 16 NZCV combinations under Unicorn, and rejects
non-NOP inputs unchanged. This is emulated evidence, not native ARM
execution. The matrix now records 162/242 evidenced non-official cells
and 80 as `not-supported`.

## PE ARMNT Thumb StackStrings bounded preview — 2026-12-06

This pass accepts a single literal-pointer load into `r0` followed immediately
by a direct `BL`; only XOR_SINGLE and ADD_SHIFT encodings are supported. The
pinned PE fixture verifies literal removal, stack alignment, and execution
under Unicorn, and rejects unsupported encodings and misaligned callers
without changing the image. This is emulated evidence, not native Windows
ARM32 execution. The matrix now records 163/242 evidenced non-official cells
and 79 as `not-supported`.

## Mach-O ARM32 A32 DataFlowMutation bounded preview — 2026-12-06

This pass accepts little-endian ARMv7 leaves containing only register-to-
register MOV instructions and one final `bx lr`. Its object fixture verifies
the mutation and ABI observables under Unicorn, and rejects branches, memory
operations, and unsupported formats. This is emulated evidence, not native ARM
execution. The matrix now records 164/242 evidenced non-official cells and 78
as `not-supported`.

## PE ARM64 ShortJumpPatching bounded preview — 2026-12-06

This pass widens only `CBZ/CBNZ/TBZ/TBNZ` with a matching encoded target,
no relocation, valid `.text` bounds, and four adjacent ARM64 NOP bytes.
The fixed PE fixture checks each form, full GPR/SP/NZCV equivalence under
Unicorn, write bounds, preserved PE layout, and rejection without slack.
Windows CI includes the emulation; no native Windows ARM64 execution is claimed.
Matrix evidence now records 161/242 non-official cells, with 81 `not-supported`.

## PE ARMNT Thumb DataFlowMutation bounded preview — 2026-12-06

This pass accepts only PE32 ARMNT and leaf functions with 16-bit low-register
`MOV` instructions ending in `bx lr`. The fixed fixture proves an actual
mutation, ABI state under Unicorn, unchanged rejection for branch/memory
functions, and rejection of other PE machines. Linux CI runs the emulation;
no native Windows ARM32 execution is claimed. The matrix now records 160/242
non-official cells as evidenced and 82 as `not-supported`.

## Mach-O ARM32 PatternSubstitution bounded preview — 2026-12-06

This A32 object-file preview changes only unconditional, non-S `MOV r0-r12,#0`
to same-width `EOR Rd,Rd,Rd`. Its pinned fixture compares all 16 initial
NZCV states, registers, SP, LR, return flow, and four-byte write boundaries
under Unicorn; it rejects `MOVS` unchanged. The CI smoke is Linux/Unicorn; no
native ARM execution is claimed. Matrix evidence rises to 159/242, with 83
non-official cells still `not-supported`.

## PE ARM64 OpaquePredicates bounded preview — 2026-12-06

This preview accepts only PE32+ ARM64 little-endian and NOPs at block entries
inside executable `.text`; its 24-byte CBZ/CBNZ-on-XZR cave must also fit in
that section. The pinned fixture checks both predicate types, register/SP/LR/
NZCV/PC equivalence for two functions under Unicorn, PE layout, write bounds,
and safe rejection without a NOP candidate. Thirty-four related tests passed; two platform-conditional tests were skipped.
This is emulated evidence, not native Windows ARM64 execution. The matrix now
records 162/242 non-official cells as evidenced and 80 as `not-supported`.

## Mach-O ARM64 OpaquePredicates bounded preview — 2026-12-06

This preview replaces only aligned block-entry NOPs in executable
`__TEXT.__text` with a four-byte branch to a bounded 24-byte CBZ/CBNZ-on-XZR
trampoline cave. Its pinned fixture checks both predicate outcomes, two
functions, register/SP/LR/NZCV/PC equivalence under Unicorn, write bounds, and
safe rejection without a NOP candidate. Thirty related tests passed and seven
were skipped.
This is emulated evidence, not native Apple Silicon execution. The matrix now
records 157/242 non-official cells as evidenced and 85 as `not-supported`.

## PE ARMNT Thumb PatternSubstitution bounded preview — 2026-12-06

This preview rewrites only the four-byte non-flag-setting `MOV.W r0-r12, 0`
form to `EOR.W`. Its SHA-256-pinned PE32 fixture checks an exact instruction
edit and matching flags, SP, LR, and execution under Unicorn; flag-setting
`MOVS` is rejected without writes. Seven focused tests passed locally. This is
emulated evidence, not native Windows ARM32 execution. The matrix now records
156/242 non-official cells as evidenced and 86 as `not-supported`.

## Mach-O ARM64 StackStrings bounded preview — 2026-12-06

This preview accepts only one direct `ADR` or `ADRP/ADD` reference into `x0`
followed by `BL`, and only XOR_SINGLE or ADD_SHIFT encoding. Its hash-pinned
fixture checks a real mutation, literal removal, cave/text bounds, and equal
result, SP, LR, and NZCV under Unicorn; unsupported plain and rolling modes
leave the file unchanged. Forty-five focused StackStrings tests passed. This
is emulated evidence, not native Apple Silicon execution. The matrix now
records 155/242 non-official cells as evidenced and 87 as `not-supported`.

## Mach-O ARM64 PatternSubstitution bounded preview — 2026-12-06

The preview only rewrites `mov Wd/Xd, WZR/XZR` to same-width `eor`. A pinned
Mach-O fixture proves one four-byte rewrite confined to `__TEXT.__text` and
compares registers, SP, LR, NZCV, and PC for three inputs under Unicorn. Four
focused tests passed. This is emulated evidence, not native Apple Silicon
execution. The matrix now records 155/242 non-official cells as evidenced and
87 as `not-supported`.

## PE ARM64 StackStrings bounded preview — 2026-12-06

This preview accepts a unique direct `ADR` or `ADRP/ADD` reference into `x0`
followed by `BL`, and builds the string in a separate executable cave. The
hash-pinned fixture confirms the literal is removed and return value, SP, LR,
and flags match under Unicorn; only XOR_SINGLE and ADD_SHIFT are enabled. Forty
focused/regression tests passed. This is emulated evidence, not native Windows
ARM64 execution. The matrix now records 153/242 non-official cells as evidenced
and 89 as `not-supported`; `cross_platform_parity` remains open.

## PE ARM64 PatternSubstitution bounded preview — 2026-12-06

The preview only rewrites `mov Wd/Xd, WZR/XZR` to same-width `eor`. A pinned
fixture proves a real four-byte rewrite confined to `.text` and compares
registers, SP, LR, NZCV, and PC for three inputs under Unicorn. Fifteen focused
tests passed. The preview is emulated, not native Windows ARM64 evidence. The
matrix now records 153/242 non-official cells as evidenced and 89 as
`not-supported`; `cross_platform_parity` remains open.

## PE ARM64 ControlFlowFlattening bounded preview — 2026-12-06

The preview only transforms aligned NOP sleds into a branch over unreachable
instructions. The hash-pinned PE fixture requires a real mutation confined to
`.text`, unchanged image layout, and equal results for two inputs under
Unicorn. Nine focused/regression tests passed. This is emulated evidence, not
native Windows ARM64 execution. The matrix now records 153/242 non-official
cells as evidenced and 89 as `not-supported`; `cross_platform_parity` remains
open.

## ELF AArch64 StackStrings bounded preview — 2026-12-06

The preview accepts only little-endian static ELF64 with a unique direct
`ADR` or `ADRP/ADD` string reference into `x0`, followed immediately by `BL`.
It uses an aligned cave and restores SP/LR; only XOR_SINGLE and ADD_SHIFT are
allowed because plain mode leaves the string visible in code. The Unicorn
fixture checks exit status and verifies plain and rolling modes make no writes.
Thirty-eight focused/regression tests passed. The matrix now records 150/242
non-official cells as evidenced and 92 as `not-supported`; `cross_platform_parity`
remains open while exact-main CI runs.

## PE32+ ARM64 DataFlowMutation emulation preview — 2026-12-06

This preview accepts only PE32+ ARM64 and reuses the register-only, branch-free
leaf-function gate. A hash-pinned fixture confirms three real mutations stay
inside the target function and `.text`, then compares ARM64 registers, SP, LR,
and flags for three inputs under Unicorn. Six focused tests passed locally.
This is emulated evidence, not native Windows ARM64 execution. The matrix now
records 149/242 non-official cells as evidenced and 93 as `not-supported`;
`cross_platform_parity` remains open while exact-main CI runs.

## ELF AArch64 PatternSubstitution bounded preview — 2026-12-06

The only enabled rewrite is `mov xN/xzr` or `mov wN/wzr` to same-width
`eor reg, reg, reg`. It preserves instruction size and flags; the compiled ELF
fixture requires a real rewrite and compares three inputs under Unicorn.
Thirteen focused tests passed locally across the new and existing pattern
substitution suites. The matrix now records 148/242 non-official cells as
evidenced and 94 as `not-supported`; `cross_platform_parity` remains open while
exact-main CI runs.

## Mach-O ARM64 ControlFlowFlattening native bounded preview — 2026-12-06

The Apple Silicon smoke exercises the aligned NOP-sled branch-over-dead-code
strategy. It requires a real change confined to the target function and
`__text`, verifies ad-hoc signing, and compares native stdout, stderr, and exit
status before and after mutation. The focused integration passed locally on
Python 3.15.2. The matrix now records 147/242 non-official cells as evidenced
and 95 as `not-supported`; `cross_platform_parity` remains open while exact-main
CI runs.

## ELF AArch64 DataFlowMutation bounded preview — 2026-12-06

The preview accepts only statically linked, branch-free leaf functions with a
register-only ARM64 instruction subset. Its fixture requires an actual mutation,
compares three inputs under Unicorn, and verifies branchy and memory-access
functions are rejected unchanged. Five focused tests passed locally on Python
3.15.2. The support matrix now records 146/242 non-official cells as evidenced
and 96 as `not-supported`; `cross_platform_parity` remains open while exact-main
CI runs.

## Mach-O ARM64 DataFlowMutation bounded preview — 2026-12-06

The pass supports only branch-free leaf functions on Mach-O ARM64. It limits
substitutions to Darwin caller-saved registers and rejects calls, branches,
system services, implicit memory operations, other formats, and unmodeled
architecture boundaries before mutation. The native Apple Silicon smoke
compiles and runs the original and mutated programs, checks ad-hoc signing, and
compares output and exit status. Fifty-three focused tests passed locally on
Python 3.15.2; the full unit suite passed (6,248 passed, 7 skipped). This bounded
preview adds one matrix cell and does not close `cross_platform_parity`; exact-
main CI for the change is pending.

## ELF AArch64 ControlFlowFlattening bounded preview — 2026-12-06

The AArch64 strategy is limited to aligned NOP sleds. It replaces each sled
with an unconditional branch over unreachable `add x16` instructions, leaving
the function's live state unchanged. A compiled ELF AArch64 fixture compares
original and mutated function results for two inputs under Unicorn; this is
not native process evidence and does not establish general control-flow
flattening. Sixty-nine focused tests and the full unit suite passed locally on
Python 3.15.2 (6,251 passed, 7 skipped). This adds one matrix cell and does not
close `cross_platform_parity`; exact-main CI for the change is pending.

## PE x86-64 SelfModifyingCode bounded preview — 2026-12-06

The fixed-base PE32+ path requires AMD64, no ASLR or relocations, a bounded
image, and a verified 8-byte `KERNEL32!VirtualProtect` IAT entry. Its Win64
decryptor preserves GPRs, flags, and FPU/XMM state, uses aligned shadow space,
and stops in distinct traps if page protection cannot be changed or restored.
The MinGW fixture ran under Wine: original and transformed programs both
returned 42, preserved `GetLastError` and page protection, kept section layout
and file size, and changed bytes only inside `.text`. Fifty focused unit tests,
seven integration tests, Ruff, Black, and the support-matrix check passed
locally. The required native Windows x64 smoke is now part of CI but has not yet
run; this remains bounded experimental evidence, not general PE parity.

## Mach-O i386 PolymorphicEngine substitution-only preview — 2026-12-06

The hash-pinned test configures the public engine with `InstructionSubstitution`
as its sole enabled stage, seed 4, and forced variation. It requires one actual
substitution, limits writes to `__text`, reopens the object with radare2, and
compares EAX, ECX, EDX, EBP, ESP, and defined flags under Unicorn. This
experimental cell does not establish the default multi-stage profile, native
execution, or general Mach-O support. The focused integration passed locally
on Python 3.15.2; the full unit suite passed locally (6,241 passed, 7 skipped).
Exact-main CI run [`47685956455`](https://github.com/seifreed/r2morph/actions/runs/47685956455)
passed all 24 jobs on source `c00c7dc3`.

## Mach-O i386 ControlFlowFlattening object/emulation bounded stable — 2026-12-14

Resolved for the pinned i386 Mach-O object profile. CI run
[`49195792079`](https://github.com/seifreed/r2morph/actions/runs/49195792079)
passed four required cases: function-bounded mutation and Unicorn state parity,
byte-identical probability-zero behavior, partial-write rollback, and
validation-rejection rollback. This profile does not claim native i386
execution, executable-image support, or general CFF coverage.

## Mach-O i386 CodeMobility object/emulation experiment — 2026-12-06

The hash-pinned fixture proves the public pass moves one block to an executable
cave and changes its trampoline. It checks object integrity, radare2 reopen,
and equal EAX, EDI, ESP, and defined flags under Unicorn. This is
object-only/emulated evidence, not native i386 execution or broad cave
coverage. The focused integration passed locally on Python 3.15.2; the full
unit suite passed locally (6,240 passed, 7 skipped). Exact-main CI run
[`47685956455`](https://github.com/seifreed/r2morph/actions/runs/47685956455)
passed all 24 jobs.
It adds one experimental support cell
without closing cross-platform parity.

## Mach-O i386 FunctionOutlining object/emulation experiment — 2026-12-06

The hash-pinned fixture proves the public pass relocates one chunk within the
existing `__text` section (`functions_outlined=1`, `chunks_relocated=1`). It
checks object integrity, radare2 reopen, and equal EAX, EDI, ESP, and defined
flags under Unicorn. This is object-only/emulated evidence, not native i386
execution or broad function/ABI coverage. The focused integration passed
locally on Python 3.15.2; exact-main CI run
[`47685956455`](https://github.com/seifreed/r2morph/actions/runs/47685956455)
passed all 24 jobs. It adds
one experimental support cell without closing cross-platform parity.

## Mach-O i386 BlockReordering object/emulation experiment — 2026-12-06

The hash-pinned object reorders four blocks in one function through the public
pass. The test verifies radare2 reopen, unchanged object layout, and equal EAX,
EDI, ESP, and defined flags under Unicorn. This is object-only/emulated
evidence, not native i386 execution or broad binary coverage. The full unit
suite passed locally (6,237 passed, 7 skipped), along with all five focused
Mach-O i386 integration tests, on Python 3.15.2. Exact-main CI run
[`47681049559`](https://github.com/seifreed/r2morph/actions/runs/47681049559)
found one stale support-note assertion; the fixture and behavior integrations
passed. The assertion is corrected and exact-main rerun is pending. It adds one
experimental support cell without closing cross-platform parity.

## Mach-O i386 StackStrings object/emulation experiment — 2026-12-06

The hash-pinned object applies the public StackStrings pass to one direct cdecl
`push`/`call` reference. The test verifies the literal is removed, EAX, ESP,
and defined flags match under Unicorn, and radare2 reopens the object with its
layout unchanged. This is object-only/emulated evidence, not native i386
execution or general call-reference coverage. The full unit suite passed
locally (6,236 passed, 7 skipped), along with all four focused Mach-O i386
integration tests, on Python 3.15.2. Exact-main CI run `47676302644` passed all
24 jobs on source `9ab05e90`. The latest run
[`47685956455`](https://github.com/seifreed/r2morph/actions/runs/47685956455)
also passed all 24 jobs after correcting the stale support-note assertion. It
adds one experimental support cell without
closing cross-platform parity.

## Mach-O i386 OpaquePredicates object/emulation experiment — 2026-12-06

The hash-pinned object applies one deterministic always-false predicate and
relocates a block through an `rel32` trampoline. The test verifies both
emulated return values (207 and 107), stack pointer, and defined flags for
three ECX inputs, plus radare2 reopen and unchanged object layout. This is
object-only/emulated evidence, not native i386 execution. The focused test
passed locally on Python 3.15.2; exact-main CI is pending. It adds one
experimental support cell without closing cross-platform parity.

## Mach-O i386 DataFlowMutation object/emulation experiment — 2026-12-06

The hash-pinned object applies one dead-register substitution, `mov ecx, 123`
to `mov eax, 123`. The test verifies radare2 reopen, unchanged object header
and size, and equal EAX, stack pointer, and defined flags under Unicorn for
three inputs. This is object-only/emulated evidence and does not claim native
i386 execution or general instruction coverage. The focused test passed
locally on Python 3.15.2; exact-main CI is pending. It adds one experimental
support cell without closing cross-platform parity.

## Mach-O i386 ShortJumpPatching object/emulation preview — 2026-12-06

The hash-pinned i386 Mach-O object exercises the actual pass on one `jecxz`
count-zero branch with seven bytes of NOP slack. The test verifies the local
guard/near-jump bytes, unchanged object layout, radare2 reopen, and matching
branch, stack pointer, and defined flags under Unicorn for three ECX values.
This evidence does not cover other `loop*` instructions or native i386
execution. The focused test passed locally on Python 3.15.2; exact-main CI is
pending. It adds one evidenced support cell without closing cross-platform
parity.

## Progressive bytecode evidence classification — 2026-12-06

The VM resistance report now distinguishes per-fixture growth observed,
not exercised, and failed. The aggregate publishes exercised, unexercised, and
failed fixture counts and requires at least one exercised fixture with no
failures before reporting growth as observed. This prevents a fixture that
never creates nested regions from being counted as positive evidence. Focused
local checks pass; the existing published resistance campaign is unchanged,
and the human review and overall resistance gates remain open.

## Mach-O i386 PatternSubstitution object/emulation bounded stable — 2026-12-14

Resolved for the hash-pinned i386 Mach-O object and one exact `and eax, 0` to
`sub eax, eax` plus NOP rewrite. CI run
[`49195792079`](https://github.com/seifreed/r2morph/actions/runs/49195792079)
passed four required cases, including modeled flag parity, byte-identical
probability-zero behavior, partial-write rollback, and validation-rejection
rollback. This profile does not claim native i386 execution, executable-image
support, or other substitution rules.

## Mach-O i386 AntiDisassembly object-only experiment — 2026-12-06

The hash-pinned i386 Mach-O object fixture replaces exactly four NOP padding
bytes (`90909090`) with the existing four-byte AntiDisassembly decoy
(`eb02e800`). The focused test checks the changed offsets, unchanged object
size and header, and radare2 reopen. It passed locally on Python 3.15.2 and in
exact-main CI run
[`47663753048`](https://github.com/seifreed/r2morph/actions/runs/47663753048),
which passed all 24 jobs; its integration job runs the complete non-slow
`tests/integration` suite. This is object-only evidence and makes no native
i386 runtime claim. It adds one evidenced target cell and does not close
cross-platform parity or resistance.

## PE x86 SelfModifyingCode runtime preview — 2026-12-06

The new experimental cell is limited to fixed-base PE32 x86 executables with
ASLR disabled, stripped relocations, and a verified `KERNEL32!VirtualProtect`
IAT entry. PE32+, relocatable images, and binaries without a verifiable import
fail closed before writes. The decryptor saves GPRs, flags, and x87/SSE state,
restores the original page protection, and uses distinct traps for protection
change and restoration failures. The local MinGW/Wine test preserves exit code
42, `GetLastError`, and code-page protection. Exact-main CI run
[`47650179554`](https://github.com/seifreed/r2morph/actions/runs/47650179554)
shows the original returns 42 on native Windows but the mutated image reaches
the initial `VirtualProtect` failure trap. The native fixture now probes that
page directly through the C ABI before exercising the generated stub. The C
probe passes. JUnit addresses showed that radare2 returns VAs on Windows and
RVAs locally; adding the image base twice caused the invalid page `0x8042000`.
The stub now normalizes through radare2's `baddr` and the PE image bounds, and
a unit contract requires identical bytes from RVA and VA inputs. The native
Windows JUnit artifact for exact-main run
[`47652213508`](https://github.com/seifreed/r2morph/actions/runs/47652213508)
reports this fixture as 1 passed, 0 failed. The wider workflow's remaining
jobs were superseded before completion. This does not
establish general PE x86 parity.

## Mach-O i386 InstructionExpansion object/emulation experiment — 2026-12-06

The dedicated hash-pinned i386 fixture applies the existing same-width rule
`shl eax, 1` → `add eax, eax` (`d1e0` → `01c0`). The structural test checks the
exact bytes, unchanged file size and header, and radare2 reopen. Unicorn
compares EAX, CF/PF/ZF/SF/OF, and a following `jz` outcome across six inputs;
AF is excluded because SHL leaves it undefined. This is object-only/emulated
evidence, not native Mach-O runtime support. Exact-main run
[`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
passed 24/24 jobs on `c719ae03`, including 1,636 integration tests passed,
158 skipped, and two deselected. It adds one evidenced cell and does not close
cross-platform parity or resistance.

## PE ARMNT Thumb-1 ConstantUnfolding experiment — 2026-12-06

The dedicated hash-pinned PE ARMNT fixture limits ConstantUnfolding to
`movs r1, #0` → `eors r1, r1`, using the same two-byte Thumb-1 encoding width.
The test checks the actual pass result, exact bytes, file size and header,
radare2 reopen, and Unicorn equality for R1/CPSR across four initial C/V states.
Other architectures, PE x86, and high registers do not use this rule. This is
bounded emulated evidence, not native Windows ARM32 execution. Focused local
checks passed; exact-main run
[`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
passed 24/24 jobs on a tree containing this fixture. It adds one evidenced cell
and does not close cross-platform parity or resistance.

## Mach-O i386 DeadCodeInjection object experiment — 2026-12-06

The dedicated hash-pinned 20-byte i386 Mach-O fixture contains one two-byte
NOP padding run. DeadCodeInjection replaces only that run with `mov esi, esi`
(`89f6`), preserves the file size and header, and the mutated object reopens
with radare2. Focused local test, Ruff, and Black passed. This is object-only
evidence, not native runtime support; exact-main run
[`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
passed 24/24 jobs on a tree containing this fixture. It adds one evidenced cell
and does not close cross-platform parity or resistance.

## PE ARMNT Thumb-2 InstructionExpansion experiment — 2026-12-06

The hash-pinned PE ARMNT fixture has a 20-byte function and changes only the
four-byte non-S `lsl.w r1, r1, #1` instruction to `add.w r1, r1, r1`. The
structural test checks the exact bytes, function, PE header, file size, and
radare2 reopen; Unicorn compares R0–R6 and CPSR for four initial C/V states.
This is bounded emulated evidence, not native Windows ARM32 execution. Focused
local checks passed; exact-main run
[`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
passed 24/24 jobs on a tree containing this fixture. It adds one evidenced cell
and does not close cross-platform parity or resistance.

## Mach-O i386 RegisterSubstitution object experiment — 2026-12-06

The dedicated hash-pinned i386 Mach-O fixture exercises the existing x86
register-substitution implementation. The structural test changes only the
two-byte `mov ecx, ecx` encoding to `mov edx, edx`, preserves file size and
header, and reopens the object with radare2. The focused local tests and
formatting checks passed. This is object-only evidence, not native runtime
support; exact-main run
[`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
passed 24/24 jobs on a tree containing this fixture. It adds one evidenced cell
and does not close cross-platform parity or resistance.

## Exact-source adversarial campaign — 2026-12-06

Campaign [`47607326376`](https://github.com/seifreed/r2morph/actions/runs/47607326376)
completed 33/33 jobs for source `8f6d1e89872f697a4a44b9067c759ee2839edd9b`:
362 fixtures, 22 passes, 7,964 pass pairs, 71,676 analyzer rows, zero errors,
and zero missing rows. The [manifest](protection-adversarial-run-2026-12-06-47607326376.json),
[merged report](protection-adversarial-campaign-2026-12-06-47607326376.json.gz),
[maturity report](maturity-evidence-adversarial-2026-12-06-47607326376.json.gz),
and [integrity test](../tests/unit/test_published_adversarial_run_47607326376.py)
bind the result to the run, source, artifact hashes, and limits. IDA Pro was
unavailable in CI because `idat` was missing (7,964 unavailable rows); the
optional Binary Ninja slot was also unavailable and is not a release blocker.
The VM smoke passed 10 automated checks across 15 fixtures and 10 seeds, but
the report explicitly keeps human adversarial review pending. These results do
not establish generalized resistance or cross-platform parity; both readiness
gates remain open.

## Exact-source platform aggregate — 2026-12-06

Differential run
[`47604409770`](https://github.com/seifreed/r2morph/actions/runs/47604409770)
completed 86/86 jobs for source `8f6d1e89872f697a4a44b9067c759ee2839edd9b`.
The platform aggregate reports 146 cases across six targets with no failures,
errors, or skips. Its ELF x86-32 required set includes ShortJumpPatching,
StackStrings, APIHashing and ImportObfuscation with real PLT imports,
FunctionOutlining, and PolymorphicEngine. The Windows PE set includes native
APIHashing for x86 and x86-64; the macOS x86-64 set includes Rosetta import
obfuscation. The [manifest](platform-differential-run-2026-12-06-47604409770.json),
[compressed aggregate](platform-evidence-summary-47604409770.json.gz), and
[integrity test](../tests/unit/test_published_platform_run_47604409770.py)
pin the source, artifact hash, required cases, and results. These bounded
results supersede older pending exact-run notes for those cases only; they do
not establish cross-platform parity, and both global readiness gates remain
open. The Linux x86-64 exact-main CI run [`47603096668`](https://github.com/seifreed/r2morph/actions/runs/47603096668)
also passed the native TLS `not` / conditional-branch virtualization fixture;
this corrects its earlier pending note and remains a single bounded case.

## PE ARM64 InstructionExpansion native smoke — 2026-12-06

Exact-main run
[`47595574131`](https://github.com/seifreed/r2morph/actions/runs/47595574131)
on source `3446ddc9be79b8767dc3b50095ff23dfbf950cea` passed the six required
Windows ARM64 PE cases: NOP insertion, StringObfuscation, RegisterSubstitution,
InstructionSubstitution, ConstantUnfolding, and InstructionExpansion. The JUnit
had zero failures, errors, or skips and SHA-256
`a3f8a7d3a600da020bbe5bb077f2fda8bf2761b9833cb32cf5cc139de2a17a2a`. This is
runtime evidence for the pinned fixtures; it does not establish PE ARM64 parity.
The enclosing CI run was later cancelled; this completed job and its JUnit
remain valid evidence for the six pinned fixtures.

## PE ARM64 DeadCodeInjection structural preview — 2026-12-06

The pinned 1 KiB PE32+ ARM64 fixture contains one 20-byte function. The local
structural test confirms that DeadCodeInjection replaces only its four-byte
NOP with `mov x11, x11`, preserves the PE header and file size, and reopens the
image through radare2. Exact-main run
[`47596431832`](https://github.com/seifreed/r2morph/actions/runs/47596431832)
on source `39466dd69e5e921eb0dbbb0e53b0053f2ff0e718` passed the seven-case
Windows ARM64 smoke with zero failures, errors, or skips. JUnit SHA-256:
`481be59f3a2b84b80455208e61cd4f48089692f5049a850b35dafedf674bf1b2`. This is
bounded fixture evidence and does not establish PE ARM64 parity.

## Mach-O i386 InstructionSubstitution object experiment — 2026-12-06

The structural integration test reuses the hash-pinned i386 Mach-O object and
defines its function explicitly because radare2 `aa` does not discover one.
InstructionSubstitution changes only the two-byte `mov eax, eax` encoding to
`90 90`, preserves the object header and size, and reopens the mutated object.
This evidence is object-only and makes no executable-image or runtime claim.

## Mach-O ARMv7 InstructionSubstitution object experiment — 2026-12-06

The structural integration test reuses the hash-pinned ARMv7 Mach-O object and
defines its function explicitly because radare2 `aa` does not discover one.
InstructionSubstitution changes only the four-byte `mov r2, r2` encoding to
`bic r2, r2, #0`, an identity operation that does not update ARM condition flags.
The test verifies the architecture, exact changed bytes, unchanged object header
and size, and successful reopen. This evidence is object-only and makes no
executable-image or runtime claim.

## Mach-O ARMv7 RegisterSubstitution object experiment — 2026-12-06

The structural integration test reuses the hash-pinned ARMv7 Mach-O object and
defines its function explicitly because radare2 `aa` does not discover one.
RegisterSubstitution changes only the four-byte `mov r2, r2` self-MOV to
`mov r1, r1`. The fixture consists of identity self-MOVs followed by `bx lr`,
so this candidate does not change the return register or flags. The test checks
the exact changed offsets, architecture, unchanged object header and size, and
successful reopen. Evidence is object-only; no executable-image or runtime
claim is made.

## Mach-O ARMv7 InstructionExpansion object experiment — 2026-12-06

The test uses the hash-pinned ARMv7 Mach-O object compiled from the checked-in
assembly fixture. InstructionExpansion replaces only `lsl r1, r1, #1` with
`add r1, r1, r1`; both are four-byte ARM instructions without flag-setting
suffixes. It verifies the changed instruction bytes and offsets, unchanged
header and file size, and radare2 reopen. Unicorn compares both function bodies
through the instruction before `bx lr`; `r0`, `r1`, `r2`, `r3`, and CPSR match.
This is bounded structural/emulated evidence only: it does not exercise a native
Mach-O ARM32 executable or return path.

## Mach-O ARMv7 ConstantUnfolding object experiment — 2026-12-06

The structural integration test reuses the hash-pinned ARMv7 Mach-O object and
defines its function explicitly because radare2 `aa` does not discover one.
With seed 7, ConstantUnfolding changes only `mov r2, 0` to `eor r2, r2, r2`,
from `0020a0e3` to `022022e0`; both encodings are four bytes. The ARM32 EOR form
does not set flags and leaves `r2=0`. The test checks the record, exact byte
offsets, unchanged object header and size, and radare2 reopen. Unicorn compares
the body through the instruction before `bx lr`; the observed registers and
CPSR are equal. This is object-only bounded emulation, not native runtime
evidence.

## Mach-O ARMv7 DeadCodeInjection object experiment — 2026-12-06

The structural integration test uses a hash-pinned ARMv7 Mach-O object with a
single four-byte A32 NOP slot. DeadCodeInjection replaces only that slot with
`mov r5, r5` (`00f020e3` to `0550a0e1`). It checks the mutation record, exact
changed offsets, unchanged header and file size, and radare2 reopen. Unicorn
compares the function body through the instruction before `bx lr`; checked
registers and CPSR are identical. This is bounded object/emulator evidence and
does not claim native Mach-O ARM32 execution.

## PE ARMNT Thumb DeadCodeInjection structural experiment — 2026-12-06

The pinned PE ARMNT fixture (`machine=0x1c4`) contains one 12-byte Thumb
function. The local test confirms a single two-byte NOP replacement with
`mov r6, r6`, no other byte changes, unchanged PE headers and size, and
successful radare2 reopen. This is structural evidence only; native Windows
ARM32 execution is unavailable and is not claimed.

## PE ARMNT Thumb RegisterSubstitution structural experiment — 2026-12-06

The pinned PE ARMNT Thumb fixture (`machine=0x1c4`) contains one 10-byte
function. The local test confirms that RegisterSubstitution renames `r1` to
`r2` across one `movs` and one `adds`, changing only the two expected 16-bit
instruction encodings while leaving `r0=42`, `bx lr`, PE headers, and file size
intact. Radare2 reopens the mutated image. This is structural evidence only;
native Windows ARM32 execution is not claimed.

## PE ARMNT Thumb InstructionSubstitution structural experiment — 2026-12-06

The integration test reuses the hash-pinned PE ARMNT Thumb fixture and verifies
that InstructionSubstitution changes its two-byte NOP into `mov r8, r8`, leaves
the return-value instruction and branch intact, changes no other bytes, and
preserves PE size and headers. Radare2 reopens the image. This is structural
evidence only; native Windows ARM32 execution is not claimed.

This ledger records the remaining blockers from the current release-hardening
review. It is not a feature roadmap and must not be read as a support claim.
The machine-readable [1.0 readiness ledger](one-zero-readiness.json) records
the evidence requirements and keeps stable-major releases blocked while any
criterion remains open or in progress.

## Mach-O i386 object-only NOP insertion preview — 2026-12-05

The pinned i386 Mach-O object contains a redundant `mov eax, eax`; the focused
test declares its function explicitly because radare2 `aa` does not discover
object symbols. Locally, Python 3.14.10 with radare2 6.2.6 applied exactly one
two-byte NOP mutation, preserved the file size and 28-byte Mach-O header, and
reopened the object as i386 Mach-O. The macOS ARM64 differential job and
platform evidence aggregator require the object-only case. The exact-main CI
run [`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
passed all 24 jobs on source `c719ae03`; its integration log records this test
as passed. This is experimental structural evidence only: it does not
establish an executable i386 Mach-O or runtime behavior, and cross-platform
parity stays open.

## Native Windows ARM64 PE string obfuscation — 2026-12-05

The Windows ARM64 job passed the original and StringObfuscation-mutated PE
fixture with matching exit code 42, stdout, and stderr. Its two required JUnit
cases (NOP insertion and StringObfuscation) passed with zero failures, errors,
or skips. The [manifest](protection-platform-windows-arm64-pe-mutations-2026-12-05-47574651833.json),
[JUnit](protection-platform-windows-arm64-pe-mutations-2026-12-05-47574651833.xml),
and [integrity test](../tests/unit/test_published_windows_arm64_pe_mutations_47574651833.py)
bind the result to source `fefa351c`. This adds native evidence to one PE ARM64
StringObfuscation cell; it does not establish full platform parity. The
enclosing workflow was in progress when the job result was captured.

## ELF x86-32 import obfuscation with a real PLT import — 2026-12-05

The new fixture confirms existing `iij` discovery on a dynamic ELF32 binary
with `puts@PLT`, then verifies the redirected call and executable-cave stub.
Original and mutated executions record the same imported call and exit code
under Unicorn. The exact-main ELF x86-32 aggregate now requires this proof. It
strengthens one existing cell and does not close platform parity.

## ELF x86-32 API hashing with a real PLT import — 2026-12-05

The new fixture contains a real `puts@PLT` call and `R_386_JMP_SLOT` relocation.
The pass discovers the import without supplied metadata; original and mutated
executions produce the same imported-call record and exit code under Unicorn.
The exact-main ELF x86-32 workflow now requires the case. This improves the
bounded cell evidence and does not close cross-platform parity.

## Mach-O x86-64 import obfuscation preview — 2026-12-05

The generated fixture discovers the dyld `puts` stub, redirects one call
through an executable cave, and preserves stdout, stderr, and exit status under
Rosetta. The integration case is now required by the Intel macOS evidence
workflow and platform aggregator. The exact-source platform run
[`47604409770`](https://github.com/seifreed/r2morph/actions/runs/47604409770)
passed its macOS x86-64 differential job, including the Rosetta import
obfuscation test. This adds one bounded cell to the support matrix and does not
close cross-platform parity.

## Exact-source differential campaign — 2026-12-05

Differential run [`47548016561`](https://github.com/seifreed/r2morph/actions/runs/47548016561)
completed 86/86 jobs on source `9aadde615bc1a5bf71c6365b576ee10055c371d8`.
The Linux ELF x86-64 core and extended matrices classified 10,860 and 13,032
pass/seed runs, with complete evidence and zero errors or semantic failures.
They applied 3,510 and 3,409 transformations; 7,350 and 9,623 runs were
omitted because no eligible function was available. The public compatibility
corpus passed 370 samples and 2,220 radare2 static-recovery measurements. The
[manifest](differential-run-2026-12-05-47548016561.json),
[core report](differential-corpus-merged-47548016561.json.gz),
[extended report](extended-maturity-merged-47548016561.json.gz),
[maturity report](maturity-evidence-merged-47548016561.json.gz),
[public compatibility report](public-compatibility-merged-47548016561.json.gz),
[VM semantic contracts](vm-semantic-contracts-merged-47548016561.json.gz), and
[integrity test](../tests/unit/test_published_differential_run_47548016561.py)
bind the evidence to the exact run and source. The matrices cover Linux ELF
x86-64 only; the maturity artifact retains 22 decompiler-comparability
blockers. Full `cross_platform_parity` and `published_resistance_results` stay
open.

## Exact-source platform smoke aggregates — 2026-12-05

The six platform jobs in run [`47548016561`](https://github.com/seifreed/r2morph/actions/runs/47548016561)
completed 138 JUnit cases: ELF ARM32 (8), ELF ARM64 (9), ELF x86-32 (22),
macOS ARM64 (37), macOS x86-64 (18), and Windows PE (44). Each platform
aggregate is complete with zero failures, errors, skipped tests, or missing
required cases. The [manifest](platform-differential-run-2026-12-05-47548016561.json),
[aggregate summary](platform-evidence-summary-47548016561.json.gz), six
[compressed JUnit reports](platform-elf-arm32-47548016561.xml.gz), and
[integrity test](../tests/unit/test_published_platform_run_47548016561.py)
preserve source and result hashes. These are scoped smoke tests; they do not
mean every pass/platform matrix cell has evidence. The support matrix remains
104/242 non-official cells, so full `cross_platform_parity` and
`published_resistance_results` stay open.

## PE ARM32 Thumb NOP structural preview — 2026-12-05

The new ARMNT Thumb fixture contains a redundant 16-bit `mov r3, r3`. Its
structural test requires one semantics-neutral self-move replacement, changed
`.text`, unchanged PE header and file size, preserved `.rdata`, and successful
radare2 reopen. It passed locally on macOS ARM with Python 3.15.2. The support
matrix adds this as experimental evidence only; no native Windows ARM32 runtime
claim is made. Non-official evidence is now 104/242 cells (42.98%), with 138
cells unclaimed. Exact-main CI run
[`47542246742`](https://github.com/seifreed/r2morph/actions/runs/47542246742)
passed 24/24 jobs on source `9bdaa53a`; the integration suite passed 1,607,
skipped 149, and deselected two tests. Full `cross_platform_parity` remains
open, and this preview makes no native Windows ARM32 claim.

## PE ARM64 NOP insertion structural preview — 2026-12-05

The ARM64 PE fixture has a function large enough to exercise one safe NOP
substitution. The structural integration case verifies one applied mutation,
changed code, unchanged header and image size, preserved `.rdata`, and
successful radare2 reopen. It passed locally on macOS ARM with Python 3.15.2.
The native `windows-11-arm` job
[`47538242193`](https://github.com/seifreed/r2morph/actions/runs/47538242193/job/145730523501)
passed on source `21249cae`; the original and mutated images both returned 42.
The [hash-pinned manifest](protection-platform-windows-arm64-nop-2026-12-05-47538242193.json)
and [JUnit report](protection-platform-windows-arm64-nop-2026-12-05-47538242193.xml)
record one test, zero failures, zero errors, and zero skips. The first enclosing
CI run found a Black-format issue in a test contract; it was corrected in the
current source. Exact-main CI run
[`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
passed the structural integration case on descendant source `c719ae03`; its
native Windows ARM64 evidence remains the bounded run above. This is one
fixture and one pass: the matrix then had 104/242 non-official cells with
evidence (138 without evidence), so `cross_platform_parity` remains open.

## PE ARM32/ARM64 StringObfuscation structural previews — 2026-12-05

Added 2 KiB PE32 ARMNT/Thumb and PE32+ ARM64 fixtures with entry routines and
unreferenced `.rdata` strings. Both integration cases verify the PE machine,
one applied encoding, unchanged file size and `.text`, unchanged PE header, and
successful radare2 reopen after mutation. They passed locally on macOS ARM with
Python 3.15.2. The fixtures and sources are
[`pe_arm32_string_obfuscation.exe`](../tests/fixtures/pe_arm32_string_obfuscation.exe),
[`pe_arm32_string_obfuscation.s`](../tests/fixtures/pe_arm32_string_obfuscation.s),
[`pe_arm64_string_obfuscation.exe`](../tests/fixtures/pe_arm64_string_obfuscation.exe)
and
[`pe_arm64_string_obfuscation.s`](../tests/fixtures/pe_arm64_string_obfuscation.s);
the [test](../tests/integration/test_pe_arm64_string_obfuscation.py) pins the
fixture hashes. This is structural evidence for one unreferenced string per
machine, not native Windows ARM execution. At this point in the ledger,
non-official evidence was 100/242 cells; 142 remained without evidence and
`cross_platform_parity` stayed open. The following Mach-O object previews add
two evidenced cells.

## Mach-O i386/ARMv7 StringObfuscation object previews — 2026-12-05

Added real Mach-O object fixtures for i386 and ARMv7. Each test applies one
string mutation and checks the object header, code section, and file size remain
unchanged, then reopens the object with radare2. Both passed locally on macOS
ARM with Python 3.15.2. The tests pin fixture hashes and their matching assembly
sources are in `tests/fixtures/`. The available linker rejects 32-bit Mach-O
architectures, so no executable or runtime claim is made. The evidence adds two
cells to the `StringObfuscation` pass, bringing the matrix to 102/242
non-official cells with evidence; 140 remain without evidence. It does not
close overall parity.

## Current-main parser and rewriter fuzz campaign — 2026-12-05

Workflow [`47517834043`](https://github.com/seifreed/r2morph/actions/runs/47517834043)
completed on source `151500003708ba8be391c782530b38c3807afd54` on Ubuntu,
macOS, and Windows. Each platform ran 5,000 deterministic cases across 11
targets, totaling 150,471 target executions with zero failures. The
[hash-pinned summary](continuous-fuzz-2026-12-05-47517834043-summary.json),
three compressed reports, and
[integrity test](../tests/unit/test_published_continuous_fuzz_47517834043.py)
preserve the results. The campaign is bounded robustness evidence; it does not
prove arbitrary-input semantic equivalence, cross-platform mutation parity, or
generalized resistance to reverse engineering. Binary Ninja remains optional.

Binary Ninja remains an explicit benchmark result. Binary Ninja is optional for
release signoff; its unavailable status does not block the analyzer criterion;
other required analyzer gaps still do. This project does not require or request
a Binary Ninja license.

## Current-source automated independent review — 2026-12-05

Workflow [`47519049794`](https://github.com/seifreed/r2morph/actions/runs/47519049794)
passed all 27 automated checks on source
`09070fbefa4e1002a92bf464de6396122c42e99a`, including 150,471 archived
cross-platform fuzz target runs and a 64-case independent fuzz recheck. The
[report](independent-review-2026-12-05-47519049794.json),
[hash manifest](independent-review-run-2026-12-05-47519049794.json), and
[integrity test](../tests/unit/test_published_independent_review_47519049794.py)
preserve the result. The report correctly records `human_signoff:
not-attested`: the existing approval applies to an older commit, so the VM
release decision remains blocked pending matching independent human review.

## Current-source 32-shard adversarial campaign — 2026-12-05

Adversarial workflow
[`47486594794`](https://github.com/seifreed/r2morph/actions/runs/47486594794)
completed all 33 jobs for source `30f7925fbc50ff51b0736b9fa7f145001db57c7b`.
It covered 362 fixtures and 7,964 pass pairs. Local IDA Pro 9.5 replay analyzed
2,376 unique binaries whose hashes matched the replay manifests. All analyses
completed; 2,367 binaries produced pseudocode and nine did not, with no
analysis or decompiler errors. Thirty-nine first attempts reached the 60-second
limit and completed under a 180-second retry limit. The [hash-bound report](protection-adversarial-idat-replay-2026-12-05-47486594794-all-shards.json),
[input reports and manifests](protection-adversarial-idat-replay-2026-12-05-47486594794-all-shards-inputs.tar.gz),
[merged analyzer report](protection-adversarial-idat-replay-2026-12-05-47486594794-all-shards-merged.json.gz),
and [integrity test](../tests/unit/test_published_ida_replay_47486594794_all_shards.py)
pin the evidence. Binary Ninja remains optional. The measurements are bounded
to this corpus and do not close generalized resistance or cross-platform
parity; both readiness criteria remain open.

## Decompiler comparability for all measured passes — 2026-12-05

The exact-source differential base reported 22 passes without attached
decompiler comparison. Merging its hash-pinned maturity file with adversarial
workflow [`47486594794`](https://github.com/seifreed/r2morph/actions/runs/47486594794)
and the local IDA replay makes all 22 passes comparable across the three
required tools: radare2, angr, and Ghidra. The computed
decompiler-comparability blocker count is now zero. IDA Pro 9.5 analyzed all
7,964 pairs and had comparable applied-pair results for 21/22 passes; for
`BlockReordering`, nine of 14 applied pairs had pseudocode for both binaries.
The [baseline](maturity-evidence-differential-2026-12-05-47483552811.json),
[recomputed maturity report](maturity-evidence-adversarial-2026-12-05-47486594794.json),
and [integrity test](../tests/unit/test_published_ida_replay_47486594794_all_shards.py)
pin and reproduce the merge. Binary Ninja remains optional. This closes only
the measured decompiler-comparability gap; it does not demonstrate generalized
resistance or cross-platform parity, and both global readiness criteria remain
open.

## Native Linux ELF x86-64 SelfModifyingCode smoke — 2026-12-04

The integration job of exact-main CI run
[`47374737270`](https://github.com/seifreed/r2morph/actions/runs/47374737270)
passed
[`test_elf_x86_64_self_modifying_code_preserves_native_exit_code`](../tests/integration/test_self_modifying_code_native.py).
Its log confirms a real mutation and native exit-code/output parity; the
integration suite finished with 1,600 passed, 141 skipped, and two deselected.
This is one fixed-address Linux ELF x86-64 fixture, not general platform
parity. The subsequent exact-main CI run
[`47383899365`](https://github.com/seifreed/r2morph/actions/runs/47383899365)
passed all 19 jobs on `50a8c8bb`, including this integration suite. Neither the
fixture nor the full CI run establishes general platform parity.

## Current-source 32-shard adversarial campaign — 2026-12-04

Run [`47372144101`](https://github.com/seifreed/r2morph/actions/runs/47372144101)
completed all 33 jobs on source
`f15edc7e8db2321a4c2980fcd41f7513675cfe47`. Its aggregate covers 362 fixtures
and 7,964 pass pairs. Seven of the eight required analyzers completed all rows
without errors; IDA Pro was unavailable in CI. Local IDA Pro 9.5 replay
completed all 7,964 pairs across 2,376 unique binaries whose SHA-256 values
matched the replay manifests. IDA analyzed all binaries without errors; 2,367
produced pseudocode and nine did not. Three binaries each timed out in three
60-second attempts, then completed under a 180-second retry limit. The
[hash-bound report](protection-adversarial-idat-replay-2026-12-04-47372144101-all-shards.json),
[reports and manifests bundle](protection-adversarial-idat-replay-2026-12-04-47372144101-all-shards-inputs.tar.gz),
and [integrity test](../tests/unit/test_published_ida_replay_47372144101_all_shards.py)
preserve and verify the evidence. Binary Ninja remains optional. These bounded
measurements do not establish generalized resistance or close the cross-platform
parity and published-resistance criteria.

## Current-source 32-shard adversarial campaign — 2026-12-04

Run [`47275215587`](https://github.com/seifreed/r2morph/actions/runs/47275215587)
completed 33/33 jobs on source `502967080422b43f7fe3b8345c71395f70415345`.
Across 362 fixtures and 7,964 pass pairs, all eight required analyzers
completed every row without errors. Binary Ninja was unavailable and remains
optional. IDA Pro 9.5 replayed all 7,964 rows after analyzing 2,376 unique,
SHA-256-verified binaries; 2,367 produced pseudocode and nine did not, with no
analysis or decompiler errors. Thirty-seven first attempts reached the 60-second
timeout and completed on retry with a 180-second limit. The benchmark applied
2,371 transformations (29.77% of pairs).

The [hash-bound aggregate](protection-adversarial-idat-replay-2026-12-04-47275215587.json.gz),
[32 input manifests](protection-adversarial-idat-replay-2026-12-04-47275215587-input-manifests.tar.gz),
[summary and artifact digests](protection-adversarial-idat-replay-2026-12-04-47275215587-summary.json),
and [integrity regression](../tests/unit/test_published_adversarial_ida_replay_47275215587.py)
preserve the measurements. The original and protected binaries remain in the
workflow artifacts and were SHA-256 checked before analysis. This campaign
provides bounded analyzer evidence; it does not demonstrate generalized
resistance. `cross_platform_parity` and `published_resistance_results` remain
open in the [readiness ledger](one-zero-readiness.json). Binary Ninja does not
block either criterion.

## Native Windows PE FunctionOutlining previews — 2026-12-04

The Windows PE job in exact-main differential run
[`47258246671`](https://github.com/seifreed/r2morph/actions/runs/47258246671)
passed all 40 required cases with zero failures, errors, or skips. This includes
native x86 and x86-64 FunctionOutlining fixtures. The [hash-bound report](protection-platform-windows-pe-2026-12-04-47258246671.json)
and [JUnit artifact](protection-platform-windows-pe-2026-12-04-47258246671.xml)
pin the source, artifact digest, and exact case rows. These bounded previews do
not close cross-platform parity or claim general PE support; the enclosing
differential campaign was still running when the job artifact was captured.

## Completed differential campaign — 2026-12-04

Differential run [`47260193614`](https://github.com/seifreed/r2morph/actions/runs/47260193614)
completed 86/86 jobs on source `81ebab85b2be49dedb4294d4ff1462c2362d350d`.
The Linux ELF x86-64 core matrix covered all ten selected passes across 10,860
classified executions (3,510 applied; 7,350 omitted). Its 12-pass extended
matrix classified 13,032 executions (3,409 applied; 9,623 omitted). Both had
complete evidence for every row and zero semantic failures or errors. The
public compatibility corpus passed 370 samples across six passes and 2,220
radare2 static-recovery measurements with zero failures.

Six platform previews completed 130 cases: ELF ARM32 (8), ELF ARM64 (9), ELF
x86-32 (21), macOS ARM64 (37), macOS x86-64 (15), and Windows PE (40), all with
zero failures, errors, or skips. The source-bound
[campaign manifest](differential-run-2026-12-04-47260193614.json) pins both
aggregate artifact digests and report hashes. Exact-main CI run
[`47267580653`](https://github.com/seifreed/r2morph/actions/runs/47267580653)
passed 19/19 jobs on `50296708` after one retry of the integration job's Ubuntu
package installation.

This evidence is bounded: the core matrices cover Linux ELF x86-64 and the
other rows are previews. The support matrix remains at 90/242 evidenced cells;
full `cross_platform_parity` and `published_resistance_results` remain open.
The adversarial campaign runs separately and is required before resistance can
be assessed.

## Exact-source differential campaign — 2026-12-05

Differential run [`47483552811`](https://github.com/seifreed/r2morph/actions/runs/47483552811)
completed all 86 jobs on source `30f7925fbc50ff51b0736b9fa7f145001db57c7b`.
The core and extended Linux ELF x86-64 matrices classified 10,860 and 13,032
runs with complete evidence and no errors or semantic failures. Six bounded
platform previews completed 138 cases; the public compatibility corpus covered
370 samples and 2,220 static-recovery measurements, all without reported
failures. Exact-main CI run
[`47467099240`](https://github.com/seifreed/r2morph/actions/runs/47467099240)
passed 19/19 jobs on the same source. The [manifest](differential-run-2026-12-05-47483552811.json)
and [integrity test](../tests/unit/test_published_differential_run_47483552811.py)
pin these results. The core matrices do not cover other platform/format pairs;
the six previews do not establish complete parity. The maturity artifact still
records 22 decompiler blockers, and the campaign does not establish generalized
resistance. Both global readiness criteria remain open.

## Exact-main CI for the full-shard replay evidence — 2026-12-04

Commit `d8eae289` passed all 19 jobs in exact-main CI run
[`47247996011`](https://github.com/seifreed/r2morph/actions/runs/47247996011),
including unit and integration suites, lint, type checking, property/fuzz
validation, installed-wheel smoke, and the configured Linux, Windows, and macOS
Python 3.12–3.14 matrix.

## Current-source 32-shard campaign with full local IDA replay — 2026-12-04

Adversarial workflow
[`47196628030`](https://github.com/seifreed/r2morph/actions/runs/47196628030)
completed all 32 shard jobs and its aggregate (33/33 jobs) for source
`61bcc71fb7386cb48f26319bde1223f8c26f4744`. IDA Pro 9.5 replayed all 7,964
pass pairs from the hash-verified workflow inputs: 2,376 unique binaries were
analyzed, 2,367 produced pseudocode, and nine produced none without analyzer or
decompiler errors. Both binaries produced pseudocode in 7,937 pairs. The
[aggregate report](protection-adversarial-idat-replay-2026-12-03-47196628030-all-shards.json)
and [CI reports/manifests bundle](protection-adversarial-idat-replay-2026-12-03-47196628030-all-shards-inputs.tar.gz)
pin the measurements, artifact IDs, and input hashes. Binary files remain in
the workflow artifacts and were SHA-256 checked during replay. The integrity
regression is
[`test_published_ida_replay_47196628030_all_shards.py`](../tests/unit/test_published_ida_replay_47196628030_all_shards.py).
This establishes a complete local IDA replay for this campaign; it does not
close the broader `published_resistance_results` or `cross_platform_parity`
criteria. Binary Ninja is optional and is excluded from required analyzers.

## Exact-main CI verification — 2026-12-03

CI run [`47096882224`](https://github.com/seifreed/r2morph/actions/runs/47096882224)
passed all 19 jobs on source
`906279d1df47da76ce699a5affbf6d084f4a9723`, with no failed or skipped jobs.
The run covers the configured Linux, Windows, and macOS matrices, wheel smoke,
lint, type checking, and property/fuzz checks. This confirms the tested commit's
CI health; cross-platform parity and published resistance remain open in the
[1.0 readiness ledger](one-zero-readiness.json).

## Completed adversarial campaign on prior source — 2026-12-03

Adversarial benchmark run
[`47097582326`](https://github.com/seifreed/r2morph/actions/runs/47097582326)
completed all 32 shard jobs and its aggregate successfully on source
`906279d1df47da76ce699a5affbf6d084f4a9723`. The campaign run is complete, but
its source predates current `main`; it does not close
`published_resistance_results` for the current source. A queued repeat against
older source `a5c02041` was cancelled. Binary Ninja remains optional; no license
is requested or needed for release signoff.

## IDA Pro replay for adversarial shard 7 — 2026-12-03

The public benchmark runner does not have IDA Pro installed. Its hash-bound
shard 7 replay inputs were analyzed locally with IDA Pro
`9.5.261026.365f1f33`: all 87 unique original/protected binaries produced
function counts and pseudocode, covering all 264 pass pairs with zero analyzer
errors. The [replay report](protection-adversarial-idat-replay-2026-12-03-47097582326-shard7.json)
pins the source commit, workflow run, benchmark report SHA-256, replay manifest
SHA-256, analyzer version, binary hashes, and pair mapping; the
[replay input manifest](protection-adversarial-idat-replay-2026-12-03-47097582326-shard7-manifest.json)
is retained alongside it. This completes the required IDA slot for one shard
only; it does not close the full-campaign
`published_resistance_results` criterion. Binary Ninja remains optional.

## IDA Pro replay for adversarial shards 1, 2, 3, 5, and 6 — 2026-12-03

IDA Pro 9.5 locally replayed 1,320 pass pairs from the hash-pinned artifacts
for shards 1, 2, 3, 5, and 6 of workflow run
[`47097582326`](https://github.com/seifreed/r2morph/actions/runs/47097582326).
The replay completed analysis for 422 unique binaries and produced pseudocode
for 421; one protected `elf_vm_flagsynth_x86_64` binary after `BlockReordering`
had zero detected functions and no pseudocode, with no decompiler error. This
is retained as an explicit unavailable decompiler result rather than counted
as successful pseudocode analysis. Together with shard 7, local replay now
covers 1,584 pass pairs and 509 unique binaries, with one no-pseudocode result.
The [hash-bound report](protection-adversarial-idat-replay-2026-12-03-47097582326-shards-01-02-03-05-06.json)
records the source commit, workflow artifacts and IDs, benchmark report hashes,
manifests, pair mapping, analyzer version, all metrics, and the limitation.
Each of the five [replay input manifests](protection-adversarial-idat-replay-2026-12-03-47097582326-shard01-manifest.json),
[2](protection-adversarial-idat-replay-2026-12-03-47097582326-shard02-manifest.json),
[3](protection-adversarial-idat-replay-2026-12-03-47097582326-shard03-manifest.json),
[5](protection-adversarial-idat-replay-2026-12-03-47097582326-shard05-manifest.json),
and [6](protection-adversarial-idat-replay-2026-12-03-47097582326-shard06-manifest.json)
is retained and hash-checked by a regression test. These partial replays do not
close the full-campaign `published_resistance_results` criterion. Binary Ninja
is optional and is never a release requirement.

## IDA Pro replay for adversarial shards 0 and 9 — 2026-12-03

IDA Pro 9.5 locally replayed 528 pass pairs from shards 0 and 9 of workflow run
[`47097582326`](https://github.com/seifreed/r2morph/actions/runs/47097582326).
All 170 unique original/protected binaries completed analysis and produced
pseudocode, with zero decompiler errors. The [hash-bound report](protection-adversarial-idat-replay-2026-12-03-47097582326-shards-00-09.json)
and [shard 0 input manifest](protection-adversarial-idat-replay-2026-12-03-47097582326-shard00-manifest.json)
and [shard 9 input manifest](protection-adversarial-idat-replay-2026-12-03-47097582326-shard09-manifest.json)
preserve the workflow artifact IDs and hashes, pair mapping, and analyzer
metrics. Across the eight locally replayed shards (0, 1, 2, 3, 5, 6, 7, and 9),
IDA has analyzed 638 unique binaries; 637 produced pseudocode and one protected
binary from shard 1 did not. The 24 remaining campaign shards and
`published_resistance_results` criterion remain open. Binary Ninja stays
optional and is not required for this work.

## IDA Pro replay for adversarial shards 8, 17, and 18 — 2026-12-03

IDA Pro 9.5 locally replayed 748 pass pairs from shards 8, 17, and 18 of
workflow run [`47097582326`](https://github.com/seifreed/r2morph/actions/runs/47097582326).
All 259 unique binaries completed analysis and produced pseudocode, with zero
decompiler errors. The [hash-bound report](protection-adversarial-idat-replay-2026-12-03-47097582326-shards-08-17-18.json)
and three input manifests preserve the artifact IDs and hashes, pair mapping,
analyzer version, and metrics; a regression test checks their integrity.
Together with the eight previously replayed shards (0, 1, 2, 3, 5, 6, 7, and
9), local replay now covers eleven shards, 2,860 pass pairs, and 840 unique
binaries. One protected binary from shard 1 yielded no pseudocode. These
partial replays do not close `published_resistance_results`; 21 shards of this
workflow run have not been replayed locally. Binary Ninja remains optional.

## IDA Pro replay for adversarial shards 21 and 22 — 2026-12-03

IDA Pro 9.5 locally replayed 484 pass pairs from shards 21 and 22 of workflow
run [`47097582326`](https://github.com/seifreed/r2morph/actions/runs/47097582326).
All 159 unique binaries completed analysis and produced pseudocode, with zero
decompiler errors. The [hash-bound report](protection-adversarial-idat-replay-2026-12-03-47097582326-shards-21-22.json)
and two input manifests preserve the artifact IDs and hashes, pair mapping,
analyzer version, and metrics; a regression test checks their integrity.
Across all thirteen locally replayed shards, IDA has covered 3,344 pass pairs
and 999 unique binaries. The one binary without pseudocode remains the
protected shard 1 output. Nineteen shards from this workflow run have not been
replayed locally; generalized resistance remains open. Binary Ninja remains
optional.

## IDA Pro replay for adversarial shards 4 and 23 — 2026-12-03

IDA Pro 9.5 locally replayed 506 pass pairs from shards 4 and 23 of workflow
run [`47097582326`](https://github.com/seifreed/r2morph/actions/runs/47097582326).
Analysis completed for all 180 unique binaries, with no decompiler errors; 179
produced pseudocode. One protected `elf_vm_carry_rotate_x86_64` output after
`BlockReordering` had zero detected functions and no pseudocode. The
[hash-bound report](protection-adversarial-idat-replay-2026-12-03-47097582326-shards-04-23.json)
and two input manifests preserve that outcome and are covered by a regression
test. Together with the prior local replay, fifteen shards now cover 3,850
pairs and 1,136 unique binaries, with two no-pseudocode results. Seventeen
shards from this workflow run have not been replayed locally; generalized
resistance remains open. Binary Ninja remains optional.

## IDA Pro replay for adversarial shards 25 and 26 — 2026-12-03

IDA Pro 9.5 locally replayed 484 pass pairs from shards 25 and 26 of workflow
run [`47097582326`](https://github.com/seifreed/r2morph/actions/runs/47097582326).
All 156 unique binaries completed analysis and produced pseudocode, with zero
decompiler errors. The [hash-bound report](protection-adversarial-idat-replay-2026-12-03-47097582326-shards-25-26.json)
and two input manifests preserve the artifact IDs and hashes, pair mapping,
analyzer version, and metrics; a regression test checks their integrity.
Across all seventeen locally replayed shards, IDA has covered 4,334 pass pairs
and 1,292 unique binaries. Two protected outputs from shards 1 and 23 yielded
no pseudocode. Fifteen shards from this workflow run have not been replayed
locally; generalized resistance remains open. Binary Ninja remains optional.

## Native Windows PE preview evidence — 2026-12-03

The Windows PE job in exact-main differential run
[`47077676577`](https://github.com/seifreed/r2morph/actions/runs/47077676577/job/144153078540)
passed 31 native cases with no failures, errors, or skips. Its JUnit report,
workflow artifact digest, and source commit are preserved in the
[hash-bound manifest](protection-platform-windows-pe-2026-12-03-47077676577.json)
and checked by a regression test. The enclosing differential campaign was
still in progress when captured; this bounded PE preview does not close the
cross-platform parity criterion.
The campaign `47077676577` failed aggregation because its pytest `-k` filter
omitted PE x86 ShortJumpPatching. The corrected campaign `47091938729` then ran
32 cases, but its validator still expected 31 and did not list the x86 case as
required. The filter and required-case list now include both architectures. Exact-main run
[`47095563354`](https://github.com/seifreed/r2morph/actions/runs/47095563354/job/144215481383)
passed all 32 Windows PE cases with no failures, errors, or skips; the JUnit
SHA-256 is `b790ba7379da2b60d6234f1b77b872414eb699f0d95ce1199f2944ff65211d3d`.
The report is preserved in [its manifest](protection-platform-windows-pe-2026-12-03-47095563354.json).
The enclosing campaign had not completed when captured, so this does not close
platform parity.

## ELF x86-32 APIHashing trampoline preview — 2026-12-03

APIHashing now has a bounded ELF x86-32 fixture that patches a known API
call-through trampoline and preserves exit code 42 under Unicorn locally. The
fixture supplies import metadata and does not verify dynamic-loader import
discovery. Exact-main CI run
[`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
passed its native Linux x86-32 integration case. This bounded fixture still
does not validate dynamic-loader import discovery or establish general ELF
x86-32 or cross-platform parity.

## ELF x86-32 CodeMobility preview — 2026-12-03

CodeMobility now moves one relocatable ELF x86-32 basic block into executable
NOP padding and preserves exit code 42 under Unicorn locally. Exact-main CI run
[`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
passed the native Linux x86-32 integration case. One bounded block fixture
does not establish general ELF x86-32 or cross-platform parity.

## ELF x86-32 FunctionOutlining preview — 2026-12-03

FunctionOutlining now relocates non-entry chunks from one conditional ELF
x86-32 fixture to executable NOP padding and preserves exit code 42 under
Unicorn locally. Exact-main CI run
[`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
passed the native Linux x86-32 integration case. One fixture does not establish
general ELF x86-32 or cross-platform parity.

## ELF x86-32 PolymorphicEngine bounded preview — 2026-12-03

The engine applies instruction substitution to one complex ELF x86-32 fixture
and preserves exit code 42 under Unicorn locally. Other stages are disabled in
this fixture, so it does not validate the default multi-stage engine profile.
Exact-main CI run
[`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
passed the native Linux x86-32 integration case. Other stages remain
unvalidated; this one fixture does not establish general ELF x86-32 or
cross-platform parity.

## ELF x86-32 ImportTableObfuscation bounded preview — 2026-12-03

The pass redirects one call to a local ELF x86-32 function through an executable
cave stub and preserves exit code 42 under Unicorn locally. The fixture injects
known import metadata, so dynamic-loader import discovery is not covered.
Exact-main Linux run
[`47095563354`](https://github.com/seifreed/r2morph/actions/runs/47095563354/job/144215481195)
passed the fixture as part of 21/21 cases with no failures, errors, or skips.
Its JUnit SHA-256 is
`3a6242044be100f527507920a5085a7e226a6b7495a1e065816f55876e78a7f5`; evidence
is preserved in [the manifest](protection-platform-elf-x86-32-2026-12-03-47095563354.json).
One fixture does not establish general ELF x86-32 or cross-platform parity.

## ELF x86-32 ControlFlowFlattening bounded preview — 2026-12-03

The fixture requires a real mutation of flag-dead NOP padding before a
flag-setting instruction and preserves exit code 42 under Unicorn locally. The
exact-main Linux native job in
[`47095563354`](https://github.com/seifreed/r2morph/actions/runs/47095563354/job/144215481195)
passed this case within its 21/21 unskipped cases. The report and JUnit digest
are recorded in [the manifest](protection-platform-elf-x86-32-2026-12-03-47095563354.json).
This bounded fixture does not establish general pass or platform parity.

## ShortJumpPatching `jrcxz` semantic regression — 2026-12-03

The extended maturity shard in exact-main run
[`47067725444`](https://github.com/seifreed/r2morph/actions/runs/47067725444)
detected a `jrcxz` rewrite that sent the taken path through fallthrough. On the
optimized GCC fixture, the original returned 24 and the mutated binary returned
20. The pass now preserves the condition with a local branch trampoline and a
near relative jump. Local ELF x86-64 Unicorn tests cover both taken and
fallthrough outcomes, and PE x86/x86-64 fixtures pass under Wine. Exact-main
revalidation of the corrected pass and campaign remains pending; the old shard
is retained as failure evidence and must not be used to claim resistance.

## ELF x86-32 OpaquePredicates preview — 2026-12-03

OpaquePredicates now has one bounded ELF x86-32 integration fixture. It requires
an applied predicate and preserves exit code 42 under Unicorn on the local
macOS host. The pass chooses a dead scratch register from liveness instead of
assuming `edx` is dead; under cdecl, `edx` can carry the high half of a return
value. The native integration test passed in exact-main CI run
[`47065478767`](https://github.com/seifreed/r2morph/actions/runs/47065478767),
job 144111462422. The overall run failed three stale evidence-summary assertions,
which are now covered by updated unit contracts and workflow gates; the
dedicated platform evidence workflow must still pass. This cell remains an
experimental preview and does not close general ELF x86-32 parity.

## Mach-O x86-64 DataFlowMutation preview — 2026-12-03

DataFlowMutation declares experimental Mach-O x86-64 support. A native fixture
requires a liveness-guided mutation and preserves the process result. The
Intel macOS installed-wheel smoke passed on Python 3.12, 3.13, and 3.14 in
exact-main CI run [`47033979860`](https://github.com/seifreed/r2morph/actions/runs/47033979860).
Its [hash-pinned manifest](protection-platform-macho-x86-64-data-flow-2026-12-03-47033979860.json)
records the source commit, workflow and test hashes, job IDs, and outcomes. The
case is limited to one dead-register substitution and does not establish
general Mach-O or cross-platform parity.

## PE x86-64 DataFlowMutation preview — 2026-12-03

DataFlowMutation now declares one bounded PE x86-64 preview. Its MinGW fixture
requires a liveness-guided substitution, repairs and validates the PE checksum,
and preserves native output under Wine. Exact-main CI run
[`47044781329`](https://github.com/seifreed/r2morph/actions/runs/47044781329)
passed all 19 jobs, including this native Windows smoke. The
[hash-pinned manifest](protection-platform-windows-pe-2026-12-03-47044781329.json)
records the source commit, job, artifact digest, and five no-skip JUnit reports.
This bounded case does not establish general PE or cross-platform parity.

## PE x86 DataFlowMutation preview — 2026-12-03

DataFlowMutation also declares one bounded PE x86 preview. Its MinGW fixture
requires a liveness-guided mutation, repairs and validates the PE checksum, and
preserves native output under Wine. The exact-main native Windows smoke passed
in CI run [`47044781329`](https://github.com/seifreed/r2morph/actions/runs/47044781329);
its [JUnit report](protection-platform-windows-pe-2026-12-03-47044781329/windows-pe-data-flow-mutation-x86.xml)
is hash-pinned in the manifest. This bounded case does not establish general
PE x86 parity.

## Native Windows PE x86 StackStrings smoke — 2026-12-03

The StackStrings PE x86 bridge now patches only the relative `call`; it leaves
the relocation-bearing `push imm32` untouched and returns through the original
caller cleanup. The regression fixture requires the PE Dynamic Base flag.
Exact-main CI run [`47010994570`](https://github.com/seifreed/r2morph/actions/runs/47010994570)
passed all 19 jobs, including the native Windows StackStrings x86 smoke and two
AntiDisassembly smokes. The [manifest](protection-platform-windows-pe-2026-12-03-47010994570.json)
pins the source commit, job, artifact digest, and three no-skip JUnit reports.
Follow-up exact-main run [`47015377046`](https://github.com/seifreed/r2morph/actions/runs/47015377046)
also passed all 19 jobs with the fixture explicitly requiring the Dynamic Base
flag.
This verifies one bounded ASLR-enabled PE x86 call pattern and does not close
general PE x86 or cross-platform parity.

## ELF x86-32 PatternSubstitution preview — 2026-12-02

The PatternSubstitution pass now has an experimental ELF x86-32 target cell.
Its fixture rewrites `and eax, 0`, requires a real mutation, and verifies exit
code 42. It passed locally under Unicorn; the Linux x86-64 exact-main workflow
runs the same ELF32 fixture natively and requires it. This bounded case does not
establish general ELF x86-32 parity.

## Mach-O x86-64 AntiDisassembly preview — 2026-12-03

The native x86-64 Mach-O fixture provides executable NOP padding and twelve
candidate functions. AntiDisassembly must inject at least one mutation, ad-hoc
code signing must verify, and execution must preserve exit code, stdout, and
stderr. The case passed locally under Rosetta on Apple Silicon. The Intel
exact-main CI run [`47024898215`](https://github.com/seifreed/r2morph/actions/runs/47024898215)
passed 19/19 jobs, including the native installed-wheel smoke on Python 3.12,
3.13, and 3.14. Its [manifest](protection-platform-macho-x86-64-anti-disassembly-2026-12-03-47024898215.json)
pins the source/workflow hashes and job IDs; this bounded preview does not
establish general Mach-O parity.

## PE x86 BlockReordering preview — 2026-12-02

BlockReordering now accepts PE x86 in addition to PE x86-64. The native fixture
reorders a branching function, requires a real mutation, repairs and checks PE
integrity, and compares return code and stdout across nine inputs. It passed
locally under Wine. Exact-main Windows PE run
[`47095563354`](https://github.com/seifreed/r2morph/actions/runs/47095563354)
passed 32 required cases with no failures, errors, or skips, including x86 and
x86-64 BlockReordering. This is a bounded preview and does not establish
general PE x86 parity.

## StackStrings Mach-O x86-64 preview — 2026-12-02

The StackStrings pass now recognizes radare2 Mach-O `MACH064` x86-64 metadata
and `__cstring` sections. A native fixture provides a 512-byte executable NOP
cave, transforms a unique RIP-relative call argument using XOR stack construction,
checks that the literal is absent, verifies ad-hoc signing, and compares exit
status, stdout, and stderr. The exact case passed locally under Rosetta on an
Apple Silicon host. Exact-source platform run
[`47604409770`](https://github.com/seifreed/r2morph/actions/runs/47604409770)
passed the Intel macOS differential job with this case included. The
support-matrix cell is preview evidence for this single fixture and does not
establish general Mach-O parity.

## StackStrings PE x86-64 preview — 2026-12-02

A local Wine fixture builds a unique string on the stack with XOR encoding and
checks the decoded argument through a local function, preserving the process
result and removing the cleartext literal. The exact-main Windows
format-differential job passed all 23 required cases, including this test, in
[run 46915318697](https://github.com/seifreed/r2morph/actions/runs/46915318697/job/143581608636).
The hash-pinned [JUnit report](protection-platform-windows-pe-2026-12-02-46915318697.xml)
records zero failures, errors, and skips. The manifest and an integrity test
pin the source commit, job, artifact, report hash, and case. This is one bounded
preview fixture and does not establish general PE parity. At that run, the
non-official matrix had 56/242 evidenced cells; later current-main evidence is
recorded below.

## Current-main PatternSubstitution Mach-O x86-64 preview — 2026-12-02

The installed-wheel smoke in exact-main CI run
[`46888381924`](https://github.com/seifreed/r2morph/actions/runs/46888381924/job/143485732215)
passed on macOS Intel with Python 3.13. Its 770 cross-platform unit tests and
nine package smoke cases passed, including
`test_macho_x86_64_pattern_substitution_preserves_native_observables`. The
fixture preserves exit code, stdout, and stderr for one compiled program. The
matrix records the Mach-O x86-64 cell as preview evidence; this does not prove
full Mach-O or cross-platform parity. At that point in the ledger, the
non-official matrix had 54/242 evidenced cells; 188 remained without evidence.

Exact-current-main CI workflow [`46799399050`](https://github.com/seifreed/r2morph/actions/runs/46799399050)
passed all 19 jobs on commit `baf550a9c8b869c08dfe602f47a1285a236221d0`.
This validates the published differential-evidence commit; it does not close
the three release criteria below.

The newer CI run [`46812532971`](https://github.com/seifreed/r2morph/actions/runs/46812532971)
failed before tests started: its Linux matrix resolved `ubuntu-latest` to
Ubuntu 26.04, and the 15-minute apt-install timeout expired while downloading
cross-compilers and `qemu-user`. The matrix is pinned to Ubuntu 24.04 and its
dependency-install timeout is now 30 minutes. The next exact-main CI run must
verify the correction. That run reached tests in every job and reported 6,017
passed with two stale workflow-contract assertions failing: one expected the
previous `ubuntu-latest` label, and one expected every apt installation to use
15 minutes. Both assertions now reflect the pinned runner and bounded
15/30-minute installs. Exact-main CI run
[`46822001885`](https://github.com/seifreed/r2morph/actions/runs/46822001885)
passed all 19 jobs on commit `499a563dcfda95f0a3b80fc988a7df005a13fa08`.

The first 32-shard adversarial attempt [`46796367469`](https://github.com/seifreed/r2morph/actions/runs/46796367469)
ran on `f79ad63a` and exposed a validator bug: duplicated workflow logic counted
unavailable optional Binary Ninja as a blocker. Nine shard artifacts were
produced, each recording all expected angr runs; the shards failed validation,
so this is not complete campaign evidence. The workflow validator now calls the
shared blocker and total calculations, which exclude optional analyzer gaps.
A full run on the corrected workflow is still required.

## Corrected adversarial workflow shard 3 with local IDA replay — 2026-12-02

Shard 3/32 from corrected workflow
[`46804665651`](https://github.com/seifreed/r2morph/actions/runs/46804665651)
ran on source `8c8cd256038559e9f3abdb4e15bece806f11f600`. Its 12 ELF x86-64
fixtures covered all 22 passes (264 rows), with no missing pass or analyzer
rows and no analyzer errors. The hash-verified input pairs were replayed with
IDA Pro 9.5 on macOS ARM64/Python 3.14.10: 264/264 IDA rows completed, with no
decompiler error-count delta. Binary Ninja was unavailable in all 264 rows and
remains optional. Eight passes had no applied transformation in this shard, so
the result does not demonstrate resistance for those passes. The full 32-shard
workflow and the analyzer, cross-platform parity, and published resistance
criteria remain open. The [summary](protection-adversarial-current-main-shard-03-2026-12-02-8c8cd25-summary.json),
[merged report](protection-adversarial-current-main-shard-03-2026-12-02-8c8cd25.json.gz),
[CI base report](protection-adversarial-current-main-shard-03-2026-12-02-8c8cd25-ci-base.json.gz),
[replay inputs](protection-adversarial-current-main-shard-03-2026-12-02-8c8cd25-replay-inputs.tar.gz),
and [integrity test](../tests/unit/test_published_current_main_adversarial_ida_shard_03.py)
pin the run, measurements, and binary hashes.

## Corrected adversarial workflow shards 1, 2, 5, 6, and 7 with local IDA replay — 2026-12-02

Five more shards from run `46804665651` each covered 12 repository ELF x86-64
fixtures and all 22 passes. IDA Pro 9.5 completed 264/264 rows per shard
(1,320/1,320 total) on macOS ARM64/Python 3.14.10; there were no IDA errors,
unavailable rows, or decompiler error-count deltas. The CI reports and manifests
pin the original/protected binary hashes. Between six and eight passes per
shard had no applied transformation, so these rows do not establish resistance
for those passes. The other shards in the 32-shard workflow and the full
analyzer, cross-platform parity, and published resistance criteria remain open.
See the [hash-bound summary](protection-adversarial-current-main-ida-shards-01-02-05-06-07-2026-12-02-8c8cd25-summary.json),
[replay report](protection-adversarial-current-main-ida-shards-01-02-05-06-07-2026-12-02-8c8cd25.json.gz),
[source inputs](protection-adversarial-current-main-ida-shards-01-02-05-06-07-2026-12-02-8c8cd25-inputs.tar.gz),
and [integrity test](../tests/unit/test_published_current_main_adversarial_ida_shards_01_02_05_06_07.py).

## Corrected adversarial workflow shards 0, 9, 10, 11, and 13 with local IDA replay — 2026-12-02

Five more shards from run `46804665651` add 1,254/1,254 completed IDA Pro 9.5
rows on macOS ARM64/Python 3.14.10. Shards 0 and 9 each have 12 fixtures and
264 pass rows; shards 10, 11, and 13 each have 11 fixtures and 242 rows. No IDA
errors, unavailable rows, or decompiler error-count deltas were observed. Five
to eight passes per shard had no applied transformation, so this evidence does
not establish resistance for every pass. The remaining shards and all general
release criteria remain open. See the [summary](protection-adversarial-current-main-ida-shards-00-09-10-11-13-2026-12-02-8c8cd25-summary.json),
[replay report](protection-adversarial-current-main-ida-shards-00-09-10-11-13-2026-12-02-8c8cd25.json.gz),
[source inputs](protection-adversarial-current-main-ida-shards-00-09-10-11-13-2026-12-02-8c8cd25-inputs.tar.gz),
and [integrity test](../tests/unit/test_published_current_main_adversarial_ida_shards_00_09_10_11_13.py).

## Corrected adversarial workflow shards 8, 14, 15, 17, 18, and 19 with local IDA replay — 2026-12-02

Six additional shards from run `46804665651` add 1,474/1,474 completed IDA Pro
9.5 rows on macOS ARM64/Python 3.14.10. Shard 8 contains 12 fixtures (264
rows); the other five each contain 11 fixtures (242 rows). There were no IDA
errors, unavailable rows, or decompiler error-count deltas. The replay artifacts
include each CI report, manifest, and hash-verified input binary. Across the
published evidence, 17/32 shards now have 4,312/4,312 completed IDA rows.
Individual shards still have passes without applied transformations; this does
not establish resistance. The remaining matrix shards and release criteria
remain open. See the [hash-bound summary](protection-adversarial-current-main-ida-shards-08-14-15-17-18-19-2026-12-02-8c8cd25-summary.json),
[replay report](protection-adversarial-current-main-ida-shards-08-14-15-17-18-19-2026-12-02-8c8cd25.json.gz),
[source inputs](protection-adversarial-current-main-ida-shards-08-14-15-17-18-19-2026-12-02-8c8cd25-inputs.tar.gz),
and [integrity test](../tests/unit/test_published_current_main_adversarial_ida_shards_08_14_15_17_18_19.py).

## Corrected adversarial workflow shards 4, 12, 21, 22, 23, 25, 26, and 27 with local IDA replay — 2026-12-02

Eight more shards from run `46804665651` add 1,958/1,958 completed IDA Pro
9.5 rows on macOS ARM64/Python 3.14.10. Shard 4 has 12 fixtures (264 rows);
the other seven have 11 fixtures each (242 rows). There were no IDA errors,
unavailable rows, or decompiler error-count deltas. The bundle preserves each
CI report, manifest, and hash-verified input binary. The published replay
coverage is now 25/32 shards and 6,270/6,270 rows. Several passes still have no
applied transformation in individual shards, so this evidence does not close
resistance. See the [hash-bound summary](protection-adversarial-current-main-ida-shards-04-12-21-22-23-25-26-27-2026-12-02-8c8cd25-summary.json),
[replay report](protection-adversarial-current-main-ida-shards-04-12-21-22-23-25-26-27-2026-12-02-8c8cd25.json.gz),
[source inputs](protection-adversarial-current-main-ida-shards-04-12-21-22-23-25-26-27-2026-12-02-8c8cd25-inputs.tar.gz),
and [integrity test](../tests/unit/test_published_current_main_adversarial_ida_shards_04_12_21_22_23_25_26_27.py).

## Corrected adversarial workflow shards 16, 28, 29, 30, and 31 with local IDA replay — 2026-12-02

Five more shards add 1,210/1,210 IDA Pro 9.5 rows on macOS ARM64 and bring the
published replay coverage to 30/32 shards (7,480/7,480 rows). There were no
final IDA errors, unavailable rows, or decompiler error-count deltas. One
`ControlFlowFlattening` result for `generated_threads_gcc-static-o2` exceeded
the initial 60-second analyzer timeout. A retry with a 300-second timeout
completed both binary measurements in 56.47 and 58.13 seconds with zero
decompiler errors; both attempts are pinned with exact input hashes. Shards 20
and 24 remained at the time this batch was published. See the [hash-bound
summary](protection-adversarial-current-main-ida-shards-16-28-29-30-31-2026-12-02-8c8cd25-summary.json),
[replay report](protection-adversarial-current-main-ida-shards-16-28-29-30-31-2026-12-02-8c8cd25.json.gz),
[source inputs](protection-adversarial-current-main-ida-shards-16-28-29-30-31-2026-12-02-8c8cd25-inputs.tar.gz),
and [integrity test](../tests/unit/test_published_current_main_adversarial_ida_shards_16_28_29_30_31.py).

## Corrected adversarial workflow shards 20 and 24 with local IDA replay — 2026-12-02

The final two shards from corrected workflow
[`46804665651`](https://github.com/seifreed/r2morph/actions/runs/46804665651)
add 484/484 completed IDA Pro 9.5 rows on macOS ARM64/Python 3.14.10. Neither
shard had IDA errors, unavailable rows, decompiler errors, or retries. The
published local replay now covers all 32 shards and 7,964/7,964 rows. The
original campaign completed all 33 jobs. Its four AVX-related Unicorn rows are
covered by the supplemental replay below; Binary Ninja remains optional and
unavailable. Several mutation passes were no-ops in these shards. This
completes IDA replay coverage only and does
not close the analyzer, cross-platform parity, or published resistance gates.
See the [hash-bound summary](protection-adversarial-current-main-ida-shards-20-24-2026-12-02-8c8cd25-summary.json),
[replay report](protection-adversarial-current-main-ida-shards-20-24-2026-12-02-8c8cd25.json.gz),
[source inputs](protection-adversarial-current-main-ida-shards-20-24-2026-12-02-8c8cd25-inputs.tar.gz),
and [integrity test](../tests/unit/test_published_current_main_adversarial_ida_shards_20_24.py).

## Supplemental Unicorn replay for the four unsupported AVX rows — 2026-12-02

The original campaign marked four `CodeVirtualization` Unicorn measurements
unavailable because Unicorn 2.1.4 did not execute VEX2/VEX3 256-bit `VMOVUPS`
memory forms. The test emulator now implements those unaligned memory loads
and stores. On replay source commit `223135ca1733cddb239109a1ad26eae4d2dfd604`,
all four exact input pairs completed (eight measurements) with Unicorn 2.1.4;
original and protected binaries each returned exit code 42. The evidence pins
the campaign CI reports, manifests, and binary hashes. It fills only those four
rows; the all-analyzer criterion remained open at the time pending an aggregate
coverage check. See the [hash-bound summary](protection-adversarial-current-main-unicorn-avx-replay-2026-12-02-223135c-summary.json),
[replay report](protection-adversarial-current-main-unicorn-avx-replay-2026-12-02-223135c.json.gz),
[source inputs](protection-adversarial-current-main-unicorn-avx-replay-2026-12-02-223135c-inputs.tar.gz),
and [integrity test](../tests/unit/test_published_current_main_adversarial_unicorn_avx_replay.py).

## Required analyzer matrix complete for the corrected 32-shard campaign — 2026-12-02

The aggregate test
[`test_published_current_main_adversarial_analyzer_matrix.py`](../tests/unit/test_published_current_main_adversarial_analyzer_matrix.py)
checks every source CI report from campaign
[`46804665651`](https://github.com/seifreed/r2morph/actions/runs/46804665651):
all six baseline required analyzers completed 7,964/7,964 rows, IDA Pro 9.5
completed 7,964/7,964 hash-verified local replays, and Unicorn's 7,960 CI rows
plus the four exact AVX replays cover all 7,964 rows. There were no required
analyzer errors or missing rows. Binary Ninja remains optional; its 7,964 CI
slots are unavailable and do not block this criterion. The ledger now marks
`all_named_adversarial_analyzers` complete. Cross-platform parity and published
resistance remain open.

The hash-bound historical [`independent-review.json`](independent-review.json)
is preserved for its workflow manifest. The release contract checks the
separate [`independent-review-current.json`](independent-review-current.json)
snapshot generated from current source; it does not count that automated report
as a human signoff.

## Completed differential campaign on current product trees — 2026-12-02

Differential workflow
[`46784779797`](https://github.com/seifreed/r2morph/actions/runs/46784779797)
passed all 86 jobs. It ran on commit `7096f07cbf32e7c491d36360fcfa13162e1ffd5c`;
its `r2morph` and `scripts` tree hashes match current-main commit
`f79ad63a03d32b915ee26ff30ec44b82cd7f689d`, whose exact-source CI workflow
[`46788924548`](https://github.com/seifreed/r2morph/actions/runs/46788924548)
passed 19/19 jobs. Core and extended Linux ELF x86-64 matrices classified
10,860 and 13,032 pass-seed rows, respectively, with complete evidence and zero
errors or semantic mismatches. The public corpus passed 370 samples across six
passes and 2,220 radare2 static-recovery rows; three-seed VM/QEMU comparison
passed 1,005/1,005 fixture pairs; 46 composition cases passed. Six bounded
platform previews passed 81/81 cases across ELF ARM32/ARM64/x86-32, macOS
ARM64/x86-64, and Windows PE. The maturity report still has 22 decompiler
blockers. Public compatibility analyzer slots for angr, Ghidra, IDA Pro, and
Triton were omitted; Binary Ninja is optional. These bounded correctness and
preview results do not close full cross-platform parity, all-required-analyzer
coverage, or generalized resistance. The [manifest](differential-run-2026-12-02-46784779797.json),
[reports](differential-corpus-merged-46784779797.json.gz), and
[integrity test](../tests/unit/test_published_differential_run_46784779797.py)
pin scope, hashes, and archive digests.

## Current-main updated-script repository shard 1 — 2026-12-02

On source `7096f07cbf32e7c491d36360fcfa13162e1ffd5c`, one deterministic
repository-fixture shard (1/32) covered six ELF x86-64 fixtures and all 22
adversarial passes. The campaign classified 132 pass rows, with 13 applied
transformations, zero errors, and no missing pass rows. It classified all 1,188
analyzer rows: 924 completed, 264 unavailable, zero errors, and no missing
rows. IDA Pro 9.5 and Ghidra 12.2 completed all 132 rows each. Triton (required)
and Binary Ninja (optional) were unavailable on the macOS ARM64 host. The
benchmark script tree differs from the November shards, so this result is not
aggregated with them. It does not establish semantic equivalence,
cross-platform parity, or generalized resistance. The [hash-bound summary](protection-adversarial-local-current-main-repository-shard-01-2026-12-02-7096f07-summary.json),
[compressed report](protection-adversarial-local-current-main-repository-shard-01-2026-12-02-7096f07.json.gz),
[replay bundle](protection-adversarial-local-current-main-repository-shard-01-2026-12-02-7096f07-artifacts.tar.gz),
and [regression test](../tests/unit/test_published_current_main_adversarial_repository_shard_01_7096f07.py)
pin the fixture hashes, outputs, analyzer rows, and limits. The analyzer and
1.0 readiness gates remain open.

## Current-main updated-script repository shard 2 — 2026-12-02

On source `c4b358171658c8931a9469f88b473b4e4427d9fe`, deterministic repository
shard 2/32 covered five additional ELF x86-64 fixtures and all 22 adversarial
passes. The campaign classified 110 pass rows, with 11 applied transformations,
zero errors, and no missing rows. It classified all 990 analyzer rows: 770
completed, 220 unavailable, zero errors, and no missing rows. IDA Pro 9.5 and
Ghidra 12.2 each completed all 110 rows. Triton (required) and Binary Ninja
(optional) were unavailable on the macOS ARM64 host. This bounded result does
not establish semantic equivalence, cross-platform parity, or generalized
resistance. The [hash-bound summary](protection-adversarial-local-current-main-repository-shard-02-2026-12-02-c4b3581-summary.json),
[compressed report](protection-adversarial-local-current-main-repository-shard-02-2026-12-02-c4b3581.json.gz),
[replay bundle](protection-adversarial-local-current-main-repository-shard-02-2026-12-02-c4b3581-artifacts.tar.gz),
and [regression test](../tests/unit/test_published_current_main_adversarial_repository_shard_02_c4b3581.py)
pin the input hashes, outputs, and limits. The analyzer and 1.0 readiness gates
remain open.

## Current-main Triton replay for repository shards 1 and 2 — 2026-12-02

The original/protected pairs from the current-main shards above were replayed
with the CI-pinned `triton-library==1.0.0rc4` wheel on CPython 3.12.16,
Linux x86-64. The benchmark's `_triton_metric` measured both binaries for all
242 fixture/pass pairs: 132 from shard 1 and 110 from shard 2. All rows
completed with zero errors, and the report's pair hashes match the preserved
artifact manifests. The [hash-bound replay report](protection-adversarial-triton-current-main-shards-01-02-2026-12-02.json)
and [integrity test](../tests/unit/test_published_current_main_triton_shards_01_02.py)
pin the measurements. This closes Triton coverage for these two shards only;
the all-named-analyzer gate remains open for the rest of the corpus, and does
not establish cross-platform parity or generalized resistance.

## Current-main local all-pass analyzer sample — 2026-11-26

On source `d15c33bdf4932c25ba89e212ab808e2ad7c42814`, the CLI benchmark
classified all 22 adversarial passes on the single repository fixture
`elf_vm_arith_x86_64`. IDA Pro 9.5 and Ghidra 12.2 each completed 22/22 rows
with zero tool errors; IDA's decompiler error-count delta was zero. The complete
set of nine analyzer slots contained 198 rows: 154 completed, 44 unavailable,
and zero errors. The unavailable rows were Triton (22) and optional Binary
Ninja (22); Binary Ninja availability does not block release signoff. Two
passes applied and 20 were no-ops on this fixture. The analyzer release gate
remains open because required Triton is unavailable and this sample does not
cover the full corpus. The [hash-bound summary](protection-adversarial-local-current-main-allpasses-one-fixture-2026-11-26-d15c33-summary.json),
[compressed raw report](protection-adversarial-local-current-main-allpasses-one-fixture-2026-11-26-d15c33.json.gz),
and [regression test](../tests/unit/test_published_current_main_allpasses_one_fixture_d15c33.py)
pin the result and its limits.

## Current-main repository-only analyzer shards 0–1 — 2026-11-26

Two deterministic shards (0/32 on `14e8e052540d7df6daa47e532fd48ac2d8fbc3a6`
and 1/32 on `45a58d95ebed7c95d12c642e86fc07f415788137`) covered 12 repository
ELF fixtures across all 22 passes. The product source and benchmark scripts
were identical across both commits. The sample contains 264 pass rows and 2,376
analyzer rows: 1,848 completed, 528 unavailable, zero errors, and no missing
rows. IDA Pro 9.5 and Ghidra 12.2 each completed all 264 rows. Triton (required)
and Binary Ninja (optional) account for the unavailable rows. This macOS run
excluded the remaining repository fixtures and generated ELF/C++ corpus, which
requires the Linux x86-64 toolchain. The evidence does not close analyzer
coverage, semantic parity, or generalized resistance. The [combined
summary](protection-adversarial-local-current-main-repository-shards-00-01-2026-11-26-summary.json),
[shard 0 report](protection-adversarial-local-current-main-repository-shard-00-2026-11-26-14e8e0.json.gz),
[shard 1 report](protection-adversarial-local-current-main-repository-shard-01-2026-11-26-45a58d.json.gz),
and [regression test](../tests/unit/test_published_current_main_repository_shards_00_01_45a58d.py)
pin the fixture hashes, tool rows, and limits.

## Current-source file-output fuzz campaign — 2026-11-26

Continuous Fuzzing run
[45737909955](https://github.com/seifreed/r2morph/actions/runs/45737909955)
passed on source `3b23bd501b41dbda8b4feda1480acd88ce1f8e57` on Ubuntu,
macOS 15, and Windows. Each runner completed 5,000 cases per target, including
157 sampled calls through the high-level binary file-output path, for 150,471
target runs total and zero failures. That target checked the selected patch
bytes and reparsed each result using one ELF fixture; it does not test execution
equivalence. The [hash-bound manifest](continuous-fuzz-2026-11-26-45737909955-summary.json),
three [raw platform reports](continuous-fuzz-2026-11-26-45737909955-ubuntu-latest.json),
[macOS](continuous-fuzz-2026-11-26-45737909955-macos-15.json),
[Windows](continuous-fuzz-2026-11-26-45737909955-windows-latest.json), and
[regression test](../tests/unit/test_published_continuous_fuzz_45737909955.py)
pin the evidence. This bounded campaign does not establish exhaustive fuzz
coverage, full compatibility, semantic equivalence, or generalized resistance;
those release gates remain open.

## Current-source CI and Intel Mach-O smoke — 2026-11-26

CI run
[`45732733952`](https://github.com/seifreed/r2morph/actions/runs/45732733952)
passed all 19 jobs on source `ba3e7cfac5edec624816fcdbd4b4797bea5246b4`.
The Intel macOS installed-package smoke includes native x86-64 Mach-O
constant-unfolding and dead-code-injection cases; both are now recorded as
experimental pass/target evidence in [`support-matrix.json`](support-matrix.json).
This is evidence for those two cells only. It does not close full platform
parity, all-analyzer availability, or published generalized VM resistance.

## Follow-up adversarial analyzer and VM campaign — 2026-11-25

Workflow
[`45608329375`](https://github.com/seifreed/r2morph/actions/runs/45608329375)
completed all 33 jobs on source `36567b7c659df7bff5ef7b4b938f22d33765b990`.
The product source is unchanged through current `main` (`5c369008`); changes
after the benchmark commit are documentation-only. The campaign measured 362
Linux ELF x86-64 fixtures (200 generated) across 22 passes and 7,964 pass runs.
All 71,676 analyzer rows were classified: 55,220 completed, 16,456 unavailable,
and zero errors or missing rows. `angr`, custom, Ghidra, objdump, radare2, and
Triton completed all rows. Unicorn could not emulate 528 rows; IDA Pro and
Binary Ninja were unavailable for every row. The attached maturity artifact
records zero decompiler blockers for these 22 measured passes, improving on the
22 blockers reported by the earlier differential campaign. Ten-seed VM
measurements found 10 opcode assignments, 2 dispatch variants, 12 handler
stride variants, and 328/2,295 similarity comparisons above 0.8. These bounded
structural metrics do not demonstrate generalized resistance. The
all-named-analyzer, platform-parity, and published-resistance gates remain
open, as does matching independent human review. The [hash-bound summary](protection-adversarial-run-2026-11-25-45608329375-summary.json),
[merged report](protection-adversarial-run-2026-11-25-45608329375.json.gz),
[maturity report](protection-maturity-evidence-2026-11-25-45608329375.json.gz),
[seed diversity](protection-vm-seed-diversity-2026-11-25-45608329375.json),
[bytecode grammar](protection-bytecode-grammar-2026-11-25-45608329375.json),
and [regression test](../tests/unit/test_published_adversarial_run_45608329375.py)
pin the results and limits.

## Current-source partial differential snapshot — 2026-11-25

Workflow
[`45528080704`](https://github.com/seifreed/r2morph/actions/runs/45528080704)
ran on source `da383ba850ad71c4a58cf68d15e1a35dff667770`. At capture, 51 of 83
jobs had succeeded, 15 were active, 17 were queued, and none had failed. The run
was later canceled before completion. The captured artifacts include six
platform smoke slices with 78/78 cases passing;
23 of 24 VM semantic shards with 963/963 fixture-seed cases passing; and 19 of
48 Linux ELF x86-64 shard-seed cells for each of the core and extended matrices.
The captured core rows classified 4,320 runs and the extended rows 5,184 runs;
each set had complete evidence and zero errors or semantic failures. Six listed
artifacts were not downloaded at capture. The
[hash-bound partial manifest](protection-differential-partial-2026-11-25-45528080704/summary.json)
and regression test preserve exact artifacts and limits. This is not the
campaign aggregate or full platform/pass parity; all-named-analyzer,
cross-platform-parity, and generalized-resistance gates remain open.

## Current-source CI and continuous fuzz validation — 2026-11-25

GitHub CI run
[`45599431923`](https://github.com/seifreed/r2morph/actions/runs/45599431923)
completed all 19 jobs successfully on source
`9c9177952decf745674715563fbfa8e73a92a090`. It covered unit, integration,
stable-product, installed-wheel, property/fuzz, lint, type-check, and the
Ubuntu, macOS ARM64, macOS Intel, and Windows Python 3.12–3.14 matrix. This
includes the Intel macOS Mach-O regression that exposed the unsafe NOP padding
replacement before the fix. The matching continuous-fuzz workflow
[`45599431832`](https://github.com/seifreed/r2morph/actions/runs/45599431832)
passed all three platform jobs on the same source.

These runs validate the tested package paths and bounded fuzz targets for this
commit. They do not establish full pass-by-platform parity, availability of all
named analyzers, or generalized resistance. The current-source full
differential campaign [`45602419475`](https://github.com/seifreed/r2morph/actions/runs/45602419475)
is still running; the three 1.0 readiness gates remain open.

## Current-source CI validation — 2026-11-24

GitHub CI run
[`45505954601`](https://github.com/seifreed/r2morph/actions/runs/45505954601)
completed all 19 jobs successfully on source
`0a9a9c35aaa54f80b65f222213713b78f6757e80`, with no failed or skipped jobs.
The run covered unit, integration, stable-product, installed-wheel, property
and fuzz tests; lint, type checking, release-contract and support-matrix
validation, Bandit, and `pip-audit`; and Ubuntu, macOS ARM64, macOS Intel, and
Windows runners on Python 3.12, 3.13, and 3.14. The broad Ubuntu/Python 3.12
coverage job also passed. The matching continuous-fuzz workflow
[`45505954616`](https://github.com/seifreed/r2morph/actions/runs/45505954616)
passed all three platform jobs on the same source commit.

These checks validate the current dependency and package configuration and
regression suites; they do not establish all-pass analyzer availability,
binary-format/architecture parity, or generalized resistance. The separate
adversarial benchmark `45488041450` later completed on source
`4d456ac818845e6fdd92ccce9411dc60612d7105`; it used the older dependency stack
and is superseded for current analyzer results by the 2026-11-25 campaign below.
The three 1.0 readiness gates remain open.

## Completed differential campaign — 2026-11-25

Workflow [`45544822953`](https://github.com/seifreed/r2morph/actions/runs/45544822953)
completed all 86 jobs successfully on pinned source
`1dabf440aa7b2a9443a67c692fa14c03d24c9fe5`. The Linux ELF x86-64 core matrix
classified 10,860 runs across ten passes (3,480 applied, 7,380 omitted); its
twelve extended passes classified 13,032 runs (3,406 applied, 9,626 omitted).
Every row had complete evidence, with zero errors or semantic failures. The run
also passed 2,208 composition cases, 370 public compatibility samples with
2,220 radare2 recovery measurements, 1,005/1,005 VM fixture-seed cases with
all QEMU oracle pairs matching, and 78/78 cases in six bounded platform preview
slices. The public compatibility report is byte-identical to the previous
campaign's aggregate. The [hash-bound manifest](differential-run-2026-11-25-45544822953.json)
records artifact identities, digests, and scope; the
[platform summary and JUnit reports](protection-platform-preview-2026-11-25-45544822953.json)
pin each platform slice. The maturity report still has 22 decompiler blockers;
public-corpus optional decompiler runners were omitted. This campaign does not
establish universal correctness or full pass-by-platform parity. The
all-named-analyzers, cross-platform-parity, and published-resistance gates
remain open.

## Current-main repository-only analyzer shard 8 — 2026-11-26

Shard 8/32 measured five repository ELF x86-64 fixtures across 22 passes. Its
110 pass rows produced 990 analyzer rows: 770 completed, 220 unavailable,
zero errors, and no missing rows. IDA Pro 9.5 and Ghidra 12.2 each completed
all 110 rows. Triton was unavailable for 110 required rows. Binary Ninja was
unavailable for 110 optional rows; its diagnostic status is retained while it
is excluded from blocker totals. Twelve pass-fixture rows applied a
transformation. The [hash-bound summary](protection-adversarial-local-current-main-repository-shard-08-2026-11-26-3eead60d-summary.json),
[compressed report](protection-adversarial-local-current-main-repository-shard-08-2026-11-26-3eead60d.json.gz),
and [regression test](../tests/unit/test_published_current_main_repository_shards_00_08_20261126.py)
pin this bounded result. It does not close corpus coverage, platform parity, or
generalized resistance.

The combined [shards 0–8 summary](protection-adversarial-local-current-main-repository-shards-00-08-2026-11-26-summary.json)
contains 47 fixtures and 9,306 analyzer rows: 7,238 completed, 2,068
unavailable, zero errors, and no missing rows. Binary Ninja's 1,034 unavailable
rows are optional; the 1,034 Triton rows are required. The analyzer, parity,
and resistance gates remain open.

## Current-main repository-only analyzer shard 9 — 2026-11-26

Shard 9/32 measured five repository ELF x86-64 fixtures across 22 passes. Its
110 pass rows produced 990 analyzer rows: 770 completed, 220 unavailable,
zero errors, and no missing rows. IDA Pro 9.5 and Ghidra 12.2 each completed
all 110 rows. Triton was unavailable for 110 required rows. Binary Ninja was
unavailable for 110 optional rows; its diagnostic status remains visible but
is excluded from blocker totals. Twelve pass-fixture rows applied a
transformation. The [hash-bound summary](protection-adversarial-local-current-main-repository-shard-09-2026-11-26-390787dc-summary.json),
[compressed report](protection-adversarial-local-current-main-repository-shard-09-2026-11-26-390787dc.json.gz),
and [regression test](../tests/unit/test_published_current_main_repository_shards_00_09_20261126.py)
pin the evidence and its limits.

The combined [shards 0–9 summary](protection-adversarial-local-current-main-repository-shards-00-09-2026-11-26-summary.json)
contains 52 fixtures and 10,296 analyzer rows: 8,008 completed, 2,288
unavailable, zero errors, and no missing rows. Binary Ninja's 1,144 unavailable
rows are optional; the 1,144 Triton rows are required. The analyzer, parity,
and resistance gates remain open.

## Current-main repository-only analyzer shard 7 — 2026-11-26

Shard 7/32 measured five repository ELF x86-64 fixtures across 22 passes. Its
110 pass rows produced 990 analyzer rows: 770 completed, 220 unavailable,
zero errors, and no missing rows. IDA Pro 9.5 and Ghidra 12.2 each completed
all 110 rows. Triton was unavailable for 110 required rows. Binary Ninja was
unavailable for 110 optional rows; it remains in diagnostics and is excluded
from blocker totals. Nine pass-fixture rows applied a transformation. This
sample does not close corpus coverage, platform parity, or generalized
resistance. The [hash-bound summary](protection-adversarial-local-current-main-repository-shard-07-2026-11-26-ba677ef7-summary.json),
[compressed report](protection-adversarial-local-current-main-repository-shard-07-2026-11-26-ba677ef7.json.gz),
and [regression test](../tests/unit/test_published_current_main_repository_shards_00_07_20261126.py)
pin the measurements.

The combined [shards 0–7 summary](protection-adversarial-local-current-main-repository-shards-00-07-2026-11-26-summary.json)
contains 42 fixtures and 8,316 analyzer rows: 6,468 completed, 1,848
unavailable, zero errors, and no missing rows. Binary Ninja's 924 unavailable
rows are optional; the 924 Triton rows are required. Earlier raw reports retain
their historical blocker fields; shard 5 onward excludes optional analyzer
availability from blocker totals. The analyzer, parity, and resistance gates
remain open.

## Completed adversarial analyzer and VM campaign — 2026-11-24

Adversarial workflow
[`45488041450`](https://github.com/seifreed/r2morph/actions/runs/45488041450)
completed all **32 analyzer shards and the aggregate job** successfully
(33/33 jobs) on source `4d456ac818845e6fdd92ccce9411dc60612d7105`. The merged
report covers 362 Linux ELF x86-64 fixtures, including 200 generated C/C++
fixtures, across 22 passes and 7,964 pass runs. All 71,676 analyzer slots were
present, with 55,220 completed, 16,456 unavailable, and zero missing rows or
tool errors. Binary Ninja and IDA Pro were unavailable for all 7,964 rows;
Unicorn could not emulate 528 unsupported-instruction rows. Code virtualization
applied to all 362 samples and reported 14 functions with unsupported
exception/unwinding or SSA-liveness capabilities; this is not a claim of full
function coverage.

The automated VM smoke covered 15 fixtures and 10 seeds. It recorded semantic
parity, diverging tamper probes, and opcode, dispatcher, handler, and grammar
diversity; progressive bytecode growth was supported for 6 fixtures. There
were no exact normalized cross-seed matches, but 328/2,295 comparisons exceeded
the 0.8 similarity threshold (maximum 0.933). The campaign explicitly marks
human adversarial review as pending, so these bounded measurements do not
establish generalized resistance.

This run predates the current dependency bounds: it used source requirements
`angr>=9.3.2` and `pycparser>=3.1,<3.2`; `main` now requires `angr>=10.0.7`
and `pycparser>=3.11,<3.12`. The campaign therefore does not validate analyzer
behavior under the current dependency stack. It also covers Linux ELF x86-64
only. The hash-bound [summary](protection-adversarial-run-2026-11-24-45488041450-summary.json),
[merged analyzer report](protection-adversarial-run-2026-11-24-45488041450.json.gz),
[VM resistance report](protection-vm-resistance-run-2026-11-24-45488041450.json.gz),
[seed-diversity report](protection-vm-seed-diversity-2026-11-24-45488041450.json),
[bytecode-grammar report](protection-vm-bytecode-grammar-2026-11-24-45488041450.json),
and [regression test](../tests/unit/test_published_adversarial_run_45488041450.py)
preserve the evidence and its limits. All three 1.0 readiness gates remain open.

## Current-dependency adversarial analyzer and VM campaign — 2026-11-25

Workflow [`45548803519`](https://github.com/seifreed/r2morph/actions/runs/45548803519)
completed all 32 analyzer shards and its aggregate job (33/33) on source
`1dabf440aa7b2a9443a67c692fa14c03d24c9fe5`, which uses the current dependency
bounds. The merged report covers 362 Linux ELF x86-64 fixtures, including 200
generated C/C++ fixtures, across all 22 passes and 7,964 pass runs. All 71,676
expected analyzer slots were present: 55,220 completed, 16,456 unavailable,
and zero errored or missing rows. `angr`, custom, Ghidra, objdump, radare2, and
Triton completed all 7,964 rows. Unicorn completed 7,436 rows and could not
emulate 528 unsupported-instruction rows. Binary Ninja and IDA Pro were
unavailable for all 7,964 rows. Code virtualization applied to all 362
fixtures and virtualized 639 functions; 14 functions reported unsupported
exception/unwinding or SSA-liveness capabilities.

The attached maturity evidence records 46/46 composition cases without
failure, error, or skip for its measured scope. Separately, the automated VM
smoke covered 15 fixtures and ten seeds, preserved semantic parity, and saw all
tamper probes diverge. Progressive bytecode growth was supported for 6/15
fixtures. There were no exact normalized cross-seed matches; 328/2,295
comparisons exceeded the 0.8 similarity threshold (maximum 0.933). The report
still marks human adversarial review pending. These bounded results do not
establish full analyzer availability, platform parity, or generalized
resistance.

The [hash-bound summary](protection-adversarial-run-2026-11-25-45548803519-summary.json),
[merged report](protection-adversarial-run-2026-11-25-45548803519.json.gz),
[maturity report](protection-maturity-adversarial-run-2026-11-25-45548803519.json.gz),
[VM resistance report](protection-vm-resistance-run-2026-11-25-45548803519.json.gz),
[seed-diversity report](protection-vm-seed-diversity-run-2026-11-25-45548803519.json),
[bytecode-grammar report](protection-vm-bytecode-grammar-run-2026-11-25-45548803519.json),
and [regression test](../tests/unit/test_published_adversarial_run_45548803519.py)
pin the artifacts and limits. The analyzer and published-resistance gates
remain open.

## Current-source partial differential snapshot — 2026-11-20

Workflow
[`44661095783`](https://github.com/seifreed/r2morph/actions/runs/44661095783)
ran on source `f319f1e4c47f80b678b8a397dcdbcb0fa1d17f87`. At the pinned
snapshot, 16 of 81 jobs had succeeded, 13 were active, 52 were queued, and zero
had failed. Windows PE and ELF ARM32, ARM64, and x86-32 passed 39 selected
cases with no failures, errors, or skips. The macOS ARM64 job and the full
matrix had not completed.

One core shard classified 230 rows across 10 passes (76 applied; 154 omitted
as ineligible); one extended shard classified 276 rows across 12 passes (71
applied; 205 omitted as ineligible). Both recorded complete evidence for every
row and zero errors or semantic failures. Eleven VM semantic shards passed
461/461 fixture-seed cases on Linux ELF x86-64. These are partial slices, not
full corpus, platform, or resistance conclusions. The
[hash-bound summary and reports](protection-differential-partial-2026-11-20-44661095783/summary.json)
and [regression test](../tests/unit/test_published_differential_partial_44661095783.py)
preserve and verify the exact evidence. The parity, all-analyzer, and published
resistance criteria remain open.

## Completed differential campaign on pinned source — 2026-11-20

The manually dispatched workflow
[`44676092171`](https://github.com/seifreed/r2morph/actions/runs/44676092171)
completed all 86 jobs successfully on source `2f54c47ee08dee65a2aeda406ee4bd8a3a78bbfc`.
Its merged artifact reports 10,860 core and 13,032 extended classifications,
all with complete evidence, zero failures, and zero errors. A generated public
compatibility corpus passed all 360 samples across six passes; 44 directional
composition pairs completed 2,208 cases with no failures or errors. The
[summary](differential-run-2026-11-20-44676092171-summary.json) pins the merged
artifact digest, report hashes, and aggregate counts. The evidence belongs to
that source revision, does not claim results for later code changes, and does
not establish parity for PE, Mach-O, ARM, AArch64, or x86. The named-analyzer
and published-resistance gates remain open.

## Local installed-wheel release validation — 2026-11-16

The wheel and source distribution for `0.4.0-alpha.3` were built from source
commit `2c50cff3d40c9a37831f4725c3222e8c7ed6a355` on Python 3.12.16/macOS
ARM64. Twine validated both artifacts, the isolated installed wheel imported
the public API and reported the expected CLI version, and the complete
release-suite command passed with **7,006 passed, 226 skipped, 0 failed**.
`pip-audit` generated a CycloneDX SBOM and found no known vulnerabilities.
Wheel, sdist, and SBOM SHA-256 values are pinned in the
[local release validation manifest](release-validation-local-2026-11-16-2c50cff3.json).

This is a local package-validation run, not the release workflow: it does not
create GitHub provenance or publish to PyPI, and it ran on macOS ARM64 rather
than the workflow's Linux runner. Stable release remains blocked by the open
1.0 readiness criteria and the missing human approval for the exact source
tree. The matching GitHub CI run
[`43914393719`](https://github.com/seifreed/r2morph/actions/runs/43914393719)
passed all 15 jobs on the same source commit.

## Local package validation — 2026-11-20

Source commit `5f414ed0584f991588642554d9bd1ad498ad91bd` built the
`0.4.0-alpha.3` wheel and sdist on Python 3.13.17/macOS arm64. Twine accepted
both artifacts; the installed wheel imported from an isolated environment,
reported its CLI version, and passed the 318-test package smoke. The complete
checkout unit suite passed 5,845 tests with 12 skips. The audit of
`requirements.txt` found zero known vulnerabilities and generated a 114-component
CycloneDX SBOM. The [manifest](release-validation-local-2026-11-20-5f414ed.json)
pins wheel, sdist, and SBOM hashes. This local run does not verify coverage
thresholds, replace the pending GitHub CI result, generate GitHub provenance,
publish to PyPI, or close the exact-tree review and 1.0 readiness criteria.

## Current-source adversarial campaign — 2026-11-18

Workflow
[`44142495055`](https://github.com/seifreed/r2morph/actions/runs/44142495055)
completed all 32 shard jobs and its aggregate on source commit
`b656b0dcd34af43e13db7e9b117ea401c2fbe6fd`. The campaign covered 362 ELF
x86-64 samples, 22 passes, and 7,964 pass rows. It observed all 71,676 expected
analyzer rows: 55,220 completed (77.04%), 16,456 unavailable, zero errors, and
zero missing rows. Angr, the custom analyzer, Ghidra, objdump, radare2, and
Triton completed every row. Unicorn completed 7,436 rows and reported 528
unavailable because the installed emulator did not support instructions in
those fixtures. Binary Ninja was unavailable for all 7,964 rows because its
module/license was absent; IDA Pro was unavailable for all rows because `idat`
was absent. The all-named-analyzers gate remains open.

The automated VM smoke covered 15 fixtures and ten seeds. Semantic parity,
distinct output, opcode/dispatcher/handler/grammar diversity, and tamper-probe
divergence were observed; progressive growth was supported on six fixtures.
There were no exact normalized cross-seed matches, while 388/2,295 comparisons
exceeded 0.8 similarity (maximum 0.927). These finite generated-output
observations are not attack-cost measurements or proof of generalized
resistance. The campaign report keeps human adversarial review pending. Marc
Rivero Lopez's independent approval applies to commit
`a111f923df43a66826b71ab70db8a484532fbf3b`; later production changes are outside
that review, so matching human signoff and published general resistance remain
open.

The independent automated second pass
[`44166019050`](https://github.com/seifreed/r2morph/actions/runs/44166019050)
passed all 28 evidence checks on the same source. It records
`human_signoff: not-attested` and blocks the VM milestone pending a matching
human review. The updated report, review-run manifest, benchmark summary,
archive, and regression contract are
[`independent-review.json`](independent-review.json),
[`protection-independent-review-run-2026-11-18-44166019050.json`](protection-independent-review-run-2026-11-18-44166019050.json),
[`protection-adversarial-2026-11-18-44142495055-summary.json`](protection-adversarial-2026-11-18-44142495055-summary.json),
[`complete shard archive`](protection-adversarial-2026-11-18-44142495055.tar.gz),
and [`test_published_adversarial_campaign_44142495055.py`](../tests/unit/test_published_adversarial_campaign_44142495055.py).

Workflow
[`44223496306`](https://github.com/seifreed/r2morph/actions/runs/44223496306)
completed all 32 analyzer shards on source `1cf52005310a527b86c68b4ff713ce248f1432d7`.
Production files under `r2morph/` and `scripts/` are unchanged through
`42a07930b4140d3598a8dd509e67cc229dadb86a`. The corpus contained 362 fixtures,
including 200 generated ELF/C++ fixtures, and covered all 22 passes: 7,964/7,964
pass rows and 71,676/71,676 analyzer slots, with 2,343 applied passes, zero
errors, and zero missing rows. 55,220 analyzer rows completed; Binary Ninja and
IDA Pro were unavailable for all rows, and Unicorn could not run 528 unsupported
instruction rows. Ghidra and Triton completed all 7,964 rows. The accompanying
VM smoke ran 15 fixtures and ten seeds, but its human adversarial review remains
pending. This is bounded analyzer and generated-output evidence, not generalized
resistance. The [hash-bound summary](protection-current-production-adversarial-2026-11-18-44223496306-summary.json),
[raw shard and VM archive](protection-current-production-adversarial-2026-11-18-44223496306.tar.gz),
and [regression test](../tests/unit/test_published_current_production_adversarial_44223496306.py)
preserve scope and limitations; both release gates remain open.

## Current-source local fuzz run — 2026-11-18

On source commit `0491ba06a09240eee7b36241cc4d8e4b040a7a83`, the local
Python 3.14.10/macOS ARM64 campaign ran 5,000 deterministic cases against each
of ten parser, assembler, VM, relocation, and binary-rewriter targets: 50,000
target runs, zero failures, and 106 retained recoverable Mach-O parser
diagnostics. The [hash-bound manifest](continuous-fuzz-local-2026-11-18-0491ba06.json),
[raw report](continuous-fuzz-local-2026-11-18-0491ba06-report.json), and
[regression contract](../tests/unit/test_published_local_continuous_fuzz_0491ba06.py)
pin the source and report. This single-host bounded run does not establish
arbitrary-input semantic equivalence, cross-platform parity, or adversarial
resistance; the related readiness gates remain open.

### Current-source local IDA sample — 2026-11-18

On source `6d8d450a2cabe27fdfa723b7d911ce9a5a15f35c`, a local benchmark applied
`CodeVirtualization` to `elf_vm_arith_x86_64`. IDA Pro completed decompilation
for both original and protected binaries; Unicorn returned exit code 45 for
both. Six of nine analyzer slots completed with zero errors; Binary Ninja was
unavailable because no valid license was installed, and Ghidra and Triton were
unavailable in this local environment. This single fixture does not close the
all-named-analyzers gate. The [hash-bound summary](protection-adversarial-current-main-local-2026-11-18-6d8d450a-summary.json),
[raw report](protection-adversarial-current-main-local-2026-11-18-6d8d450a.json),
and [regression test](../tests/unit/test_published_local_adversarial_current_main_6d8d450a.py)
preserve the measurement and limits.

## Latest completed CI validation

CI run [`43701797813`](https://github.com/seifreed/r2morph/actions/runs/43701797813)
completed all 15 jobs successfully on source commit `670a967c`. It covered the
installed-wheel smoke, integration and product tests, property/fuzz checks,
type checking, linting, the Linux, macOS, and Windows Python matrix, and broad
Linux coverage on Python 3.12. Changes through audited source `fc21d286` only
update the Windows differential workflow and its regression contracts; no
package runtime code changed.

On `fc21d286`, the local full suite passed on Python 3.14 with 6,923 passed,
225 skipped, and 82.15% coverage. CI run
[`43703694686`](https://github.com/seifreed/r2morph/actions/runs/43703694686)
then completed all 15 jobs successfully, including Linux / Python 3.12. The
matching Windows PE differential workflow
[`43703694688`](https://github.com/seifreed/r2morph/actions/runs/43703694688)
and dependent adversarial benchmark
[`43703700102`](https://github.com/seifreed/r2morph/actions/runs/43703700102)
were cancelled before completion. For source `1cf69382`, CI
[`43708730522`](https://github.com/seifreed/r2morph/actions/runs/43708730522)
is running, and differential workflow
[`43708730512`](https://github.com/seifreed/r2morph/actions/runs/43708730512)
is queued; its dependent adversarial benchmark
[`43708735434`](https://github.com/seifreed/r2morph/actions/runs/43708735434)
was cancelled and awaits the differential workflow result. These results do
not claim complete current-head CI or close the analyzer-coverage,
cross-platform-parity, and resistance criteria.

An additional one-fixture differential run on source `49649d9e` applied
`CodeVirtualization` to `elf_vm_varargs_x86_64` under Linux arm64 with QEMU
x86-64 user emulation. The original and transformed programs both returned
`69`; stdout and stderr hashes matched, Unicorn agreed, and the run recorded
100% complete-evidence coverage. The protected output grew by 24,525 bytes,
with 85 additional instructions, 11 basic blocks, and 17 CFG edges. A separate
manual decompiler check produced pseudocode for the original variadic function
and the protected dispatcher; it is explicitly excluded from automated
analyzer-slot counts. The hash-bound [summary](protection-differential-varargs-local-2026-11-15-49649d9e-summary.json)
and [raw report](protection-differential-varargs-local-2026-11-15-49649d9e.json)
retain the measurements. This is one emulated fixture and one applied pass,
not native x86-64 platform parity or generalized resistance; the corresponding
readiness criteria remain open.

On Python 3.14.10, the full suite at `49649d9e` passed with 6,931 passed,
225 skipped, and 82.14% coverage. The focused published-evidence and release
gate checks passed again after adding the hash-bound artifacts.

The IDA adapter now preserves decompiler outcomes as completed, unavailable,
error, or partial and records only bounded error type/count fields. It no
longer turns a decompiler exception into zero-valued metrics. The regression
contract is `tests/unit/test_adversarial_ida_decompiler_result.py`; native
headless execution was not available during that earlier run because `idat`
was not on `PATH`, so it added no analyzer coverage or resistance evidence.
The full Python 3.14.10 suite with this adapter update passed 6,936 tests,
skipped 225, and reached 82.15% coverage; the five focused IDA result tests
also pass independently.

A fresh local run on source `1f783f57` located IDA 9.5 in its application
bundle and applied `CodeVirtualization` to `elf_vm_arith_x86_64`. IDA and
Ghidra 12.2 both completed decompilation; angr, radare2, objdump, Unicorn, and
the custom analyzer also completed, with no tool errors or missing rows.
Unicorn returned 45 for both original and transformed binaries. Binary Ninja
reported an unavailable license to the benchmark process, while Triton was
not installed on this macOS ARM64 host. The hash-bound [summary](protection-adversarial-current-main-local-2026-11-15-1f783f57-summary.json)
and [raw report](protection-adversarial-current-main-local-2026-11-15-1f783f57.json)
retain the results. This is one fixture and one applied pass; all-analyzer
coverage and generalized resistance remain open.

The full local suite for the evidence update passed with 6,943 passed, 225
skipped, and 82.14% coverage under Python 3.14.10. Black, Ruff, mypy, and
Bandit passed on a clean worktree; pip-audit reported no known vulnerabilities
for the fully resolved Linux/Python 3.13 dependency set, including optional
extras.

### Native Mach-O ARM64 differential rerun

On the current source commit `7d3e5946`, macOS ARM64 with Python 3.14.10 and
Clang 23.1.5 ran the five selected native execution cases in
`tests/integration/test_mutation_nop_insertion_arm64.py` under `-W error`:
NOP insertion, constant unfolding, instruction expansion, instruction
substitution, and NOP-plus-substitution composition all passed. The
[hash-bound report](protection-platform-macos-arm64-local-2026-11-16-7d3e5946.json)
records the fixture and test-source hashes, command, outcomes, and limitations;
the report contract is checked by
`tests/unit/test_published_native_macho_arm64_7d3e5946.py`. Seven other cases in
the module were deselected. This is one native host and five selected cases; it
does not close full Mach-O ARM64 pass parity or cross-platform parity.

### Current-main native Mach-O ARM64 integration module

On source `848d0f5b45338af97514a6c1a3a6e13bc4658e49`, macOS ARM64 with Python
3.13.11 and Clang 23.1.5 ran the complete
`tests/integration/test_mutation_nop_insertion_arm64.py` module with warnings
treated as errors. All 12 cases passed, including native execution comparisons,
compiled control-flow and memory fixtures, encoding-change checks, and rejection
of an unrepresentable immediate. The hash-bound
[report](protection-platform-macos-arm64-local-2026-11-16-848d0f5b.json) records
the exact test and fixture hashes. This is bounded evidence for one host and
one existing test module; it does not establish full Mach-O parity or close the
cross-platform readiness criterion.

### Current-main native Mach-O ARM64 string-obfuscation smoke

CI run [`45477619052`](https://github.com/seifreed/r2morph/actions/runs/45477619052)
tested source `a4f4dcba12020cda4fa7717c4361c027d4b09081` on macOS ARM64 with
Python 3.12. The dedicated generated-fixture case passed, confirming that the
unreferenced evidence string was mutated, the `puts("hello")` string stayed
intact, ad-hoc signing verified, and native output matched. The
[hash-bound report](protection-macho-arm64-string-2026-11-24-a4f4dcba.json)
pins the test-source and JUnit hashes; the
[JUnit report](protection-macho-arm64-string-2026-11-24-a4f4dcba.xml) contains
one passing case. Its contract is checked by
`tests/unit/test_published_native_macho_arm64_string_20261124.py`. This is a
single bounded check for one pass and does not establish full Mach-O ARM64 pass
parity or close the cross-platform readiness criterion.

### Current-source native Mach-O x86-64 smoke

The macOS Intel job in differential workflow
[`45480009561`](https://github.com/seifreed/r2morph/actions/runs/45480009561),
on source `a4f4dcba12020cda4fa7717c4361c027d4b09081`, passed all three native
Mach-O x86-64 cases: instruction substitution, register substitution, and
string obfuscation. The
[hash-bound report](protection-macho-x86-64-native-2026-11-24-a4f4dcba.json)
records the job, artifact, source test hash, and JUnit hash; the
[JUnit report](protection-macho-x86-64-native-2026-11-24-a4f4dcba.xml) has zero
failures, errors, or skips. This is bounded execution evidence for three passes
on one macOS Intel runner. It does not establish full Mach-O pass parity or
close the cross-platform readiness criterion.

### Selected current-source platform differential jobs — 2026-11-25

Six completed preview jobs from differential workflow
[`45517036412`](https://github.com/seifreed/r2morph/actions/runs/45517036412)
ran against source commit `7a278ceaea15a8872a00b9c0d75ed6d2d8dddd6`. Their
JUnit artifacts contain 78 passing cases with zero failures, errors, or skips:
ELF x86-32 (8), ELF ARM32 (6), ELF ARM64 (7), macOS ARM64 (36), macOS x86-64
(3), and Windows PE (18). The raw JUnit reports, GitHub artifact IDs and ZIP
digests, and per-report SHA-256 values are pinned in
[`platform-differential-preview-2026-11-25-45517036412.json`](platform-differential-preview-2026-11-25-45517036412.json)
and checked by
[`test_published_platform_differential_preview_45517036412.py`](../tests/unit/test_published_platform_differential_preview_45517036412.py).
This is a partial snapshot: the other jobs in the workflow had not finished
when it was recorded. The selected checks are bounded previews and do not
establish full pass-by-platform parity or close the `cross_platform_parity`
1.0 criterion.

### Partial cross-platform jobs on current package code

Differential workflow run [`43949336892`](https://github.com/seifreed/r2morph/actions/runs/43949336892)
ran on source `6c60d58d186fc7725465313b79ce488dee1ee0c4`. Five dedicated
preview jobs completed successfully: macOS ARM64 (37 tests), Windows PE (18),
ELF ARM32 (6), ELF ARM64 (7), and ELF x86-32 (8). All 76 JUnit cases passed
with no failures, errors, or skips. The individual [JUnit reports](cross-platform-differential-macos-arm64-43949336892.xml),
[Windows report](cross-platform-differential-windows-pe-43949336892.xml),
[ARM32 report](platform-elf-arm32-43949336892.xml),
[ARM64 report](platform-elf-arm64-43949336892.xml),
[x86-32 report](platform-elf-x86-32-43949336892.xml), and the
[hash-bound summary](protection-platform-partial-run-2026-11-16-43949336892.json)
preserve the initial evidence snapshot. The full workflow has since completed
successfully: all 85 jobs passed, and its [platform aggregate](platform-evidence-summary-43949336892.json)
reports five complete targets and 76/76 passing required cases with no failures,
errors, skips, or missing required cases. The [completion manifest](protection-platform-completed-run-2026-11-16-43949336892.json)
pins this result to the aggregate hash. These bounded preview tests do not
establish full pass-by-platform parity or close the `cross_platform_parity`
1.0 criterion.

### Differential corpus and extended-pass campaign

Differential workflow [`43835267898`](https://github.com/seifreed/r2morph/actions/runs/43835267898)
completed successfully on source commit `7d3e5946`. The Linux ELF x86-64 core
campaign covered all 10 core passes and 1,086 complete-evidence rows per pass;
the separately merged extended campaign covered all 12 additional passes with
the same row count. Both reports recorded 100% complete-evidence coverage and
zero errors, semantic failures, or runtime-observable failures. Applied runs
were fewer than evidence rows where passes explicitly omitted ineligible
samples. The compact
[hash-bound summary](protection-differential-run-2026-11-16-43835267898.json)
pins the source commit, per-pass outcomes, and hashes of the raw report
members. The campaigns do not close cross-platform parity: the core report
still scopes platform gaps to PE, Mach-O, ARM, AArch64, and x86, and they do
not establish analyzer completeness or generalized resistance.

## Current-main continuous fuzz campaign

The latest main-push workflow
[`44683267033`](https://github.com/seifreed/r2morph/actions/runs/44683267033)
passed on source commit `24d68c8c2bffd6695df205fc60f64dfe619f0ab1` across
macOS 15, Ubuntu, and Windows. Each runner built and installed the package
wheel, then ran 5,000 deterministic cases against each of ten targets, for
150,000 target runs total and zero failures. Each report retained 103
`macho_load_commands.warning` diagnostics. The raw reports, workflow artifact
IDs and SHA-256 digests, source-script hash, and limits are pinned in the
[summary](continuous-fuzz-2026-11-20-44683267033-summary.json) and its three
platform reports. This bounded campaign does not establish arbitrary-input
semantic equivalence, exhaustive fuzz coverage, complete platform parity, or
independent adversarial validation; those gates remain open.

Workflow run [`43654009381`](https://github.com/seifreed/r2morph/actions/runs/43654009381)
passed on source commit `7374619a` across Ubuntu, macOS, and Windows. Each
platform installed and tested the built wheel, then ran 5,000 deterministic
cases against each of 10 targets: 150,000 target runs total with zero failures.
Reports and SHA-256 digests are retained in the
[campaign summary](continuous-fuzz-2026-11-14-43654009381-summary.json) and its
three platform reports. The optional native Keystone installation ran only on
macOS; all platforms still recorded 5,000 assembly target runs. This closes
the current parser/VM/rewriter fuzzing evidence gap for those bounded inputs,
but does not establish arbitrary-input semantic equivalence or independent
adversarial validation.

A later run [`43666015524`](https://github.com/seifreed/r2morph/actions/runs/43666015524)
passed on source commit `f8586a1b` across the same three runners. It repeated
the 5,000-case, 10-target campaign on the installed wheel: 150,000 target runs
total and zero recorded failures. Each report records 103
`macho_load_commands.warning` diagnostics; these remain visible and are not
counted as campaign failures. The hash-bound
[summary](continuous-fuzz-2026-11-15-f8586a1-summary.json) and the retained
[Ubuntu](continuous-fuzz-2026-11-15-f8586a1-ubuntu.json),
[macOS](continuous-fuzz-2026-11-15-f8586a1-macos.json), and
[Windows](continuous-fuzz-2026-11-15-f8586a1-windows.json) reports establish
bounded multi-platform fuzzing for this implementation revision. They do not
establish arbitrary-input semantic equivalence, cross-platform behavioral
parity, or independent adversarial validation.

A second manually dispatched run [`43672705546`](https://github.com/seifreed/r2morph/actions/runs/43672705546)
used seed `20261115` on source commit `09310435`, with the same 5,000 cases per
target on Ubuntu, macOS, and Windows. All 150,000 target runs completed without
failures. The reports recorded 108 `macho_load_commands.warning` diagnostics
per platform. Their report hashes and source revision are retained in the
[second-seed summary](continuous-fuzz-2026-11-15-09310435-summary.json) and its
[Ubuntu](continuous-fuzz-2026-11-15-09310435-ubuntu.json),
[macOS](continuous-fuzz-2026-11-15-09310435-macos.json), and
[Windows](continuous-fuzz-2026-11-15-09310435-windows.json) reports. This
independent seed broadens bounded fuzz input coverage; it does not establish
arbitrary-input semantic equivalence, cross-platform parity, or independent
adversarial validation.

A third run [43678223817](https://github.com/seifreed/r2morph/actions/runs/43678223817)
completed on source commit `0e39d3ab5c24ec9100d602986f1cac9aa54ffa88`, using
seed `20260827`. Ubuntu, macOS, and Windows each ran 5,000 cases against all
10 targets, totaling 150,000 target runs with zero failures. Each report
retained 103 recoverable `macho_load_commands.warning` diagnostics. The
hash-bound [summary](continuous-fuzz-2026-11-15-0e39d3a-summary.json) and
[Ubuntu](continuous-fuzz-2026-11-15-0e39d3a-ubuntu.json),
[macOS](continuous-fuzz-2026-11-15-0e39d3a-macos.json), and
[Windows](continuous-fuzz-2026-11-15-0e39d3a-windows.json) reports establish
another bounded three-platform fuzz campaign. They do not establish arbitrary
input semantic equivalence, cross-platform behavioral parity, or independent
adversarial validation.

Continuous fuzz workflow [`43719827578`](https://github.com/seifreed/r2morph/actions/runs/43719827578)
also passed on source `ec0cfa8e` across Ubuntu, macOS, and Windows. Each runner
completed 5,000 cases against each of 10 targets: 150,000 target runs total,
with zero failures. The three reports and their SHA-256 hashes are pinned in
the [summary](continuous-fuzz-2026-11-15-43719827578-summary.json). The
Windows JSON is stored with normalized LF line endings; its original artifact
SHA-256 is also preserved in the summary. Each platform retained 103
`macho_load_commands.warning` diagnostics for malformed inputs; they remain
visible and are not counted as campaign failures. This
bounded run adds current-source fuzz evidence but does not prove arbitrary
input equivalence or cross-platform behavioral parity.

The handler generator was re-measured on source commit `f8586a1b` across 32
seeds, with 255 handlers per generated interpreter. All 32 opcode assignments
differed, both dispatcher variants occurred, and there were zero exact
normalized collisions within or across seeds. The nearest-handler similarity
mean was `0.723` and `3,439` of `7,905` comparisons were at least `0.8`, so
zero exact matches do not imply low structural similarity. This campaign
measures one interpreter per seed. A separate current-source run on the same
implementation commit `f8586a1b` then covered 10 ELF x86-64 fixtures across 32
seeds each: all 320 artifacts were distinct, emulator-observed exit codes
matched their baselines, while tamper divergence was not established: native
execution was unavailable and all tampered native exit codes were missing.
Every fixture had zero exact normalized handler collisions
across and within seeds. Opcode, dispatcher, and bytecode grammar diversity
were observed; progressive bytecode growth was supported on 7 of the 10
fixtures. The hash-bound [campaign summary](protection-vm-resistance-local-2026-11-15-f8586a1-32seed-10fixtures-summary.json)
and compressed [full report](protection-vm-resistance-local-2026-11-15-f8586a1-32seed-10fixtures.json.gz)
record this bounded automated evidence. Native ELF execution was unavailable
on the macOS ARM64 host, and the run does not substitute for independent human
adversarial review; the `published_resistance_results` criterion therefore
remains open. The earlier tamper result is explicitly retracted in the
[metric correction ledger](vm-resistance-metric-correction-2026-11-20.json).
The earlier [pre-change measurement](protection-vm-handler-diversity-local-2026-11-15-32seeds-summary.json)
remains as historical evidence.

A current-main local analyzer measurement on `f7246d5d` also completed the
`elf_vm_arith_x86_64` CodeVirtualization pair with IDA Pro 9.5, Ghidra 12.2,
radare2, angr, objdump, Unicorn, and the custom analyzer. IDA and Ghidra both
produced pseudocode for the protected fixture, and Unicorn observed exit code
45 for both original and protected binaries. Seven of nine expected analyzer
slots completed with zero tool errors; Binary Ninja remained unavailable due
to its license, and Triton was unavailable on the macOS ARM64 host. angr logged
an unhooked-address warning while its metric completed. This is one fixture
and one applied pass, so it adds current-source evidence without closing the
all-analyzer or resistance gates. The hash-bound [report summary](protection-adversarial-current-main-local-2026-11-15-f7246d5d-summary.json)
and its [raw report](protection-adversarial-current-main-local-2026-11-15-f7246d5d.json)
retain the exact measurements and limitations.

A repeat on `ec0cfa8e` built upstream Triton from source for the isolated
Python 3.13 environment and reran the same fixture/pass pair. Triton decoded
3,861 instructions in the protected binary and reported semantic support for
3,850; IDA Pro 9.5, Ghidra 12.2, angr, radare2, objdump, Unicorn, and the custom
analyzer also completed. Unicorn returned 45 for both binaries. Eight of nine
analyzer slots completed with zero tool errors. Binary Ninja remained
unavailable because its license was unavailable to the benchmark process.
The source report, fixture hash, and upstream Triton revision are pinned in
the [summary](protection-adversarial-current-main-local-2026-11-15-ec0cfa8e-summary.json)
and [raw report](protection-adversarial-current-main-local-2026-11-15-ec0cfa8e.json).
This is still one fixture and one applied pass; all-analyzer coverage and
generalized resistance remain open.

A fresh local run on current source `cbc61cef` applied CodeVirtualization to
the same `elf_vm_arith_x86_64` fixture. IDA Pro 9.5 and Ghidra 12.2 both
completed original/protected decompilation, and Unicorn observed exit code 45
for both binaries. Seven of nine analyzer slots completed without errors;
Binary Ninja was present but its license was unavailable, and Triton was not
installed. The report hash, fixture hash, tool outcomes, and limitations are
bound in the [summary](protection-adversarial-local-codevirtualization-2026-11-15-cbc61cef-summary.json)
and [raw report](protection-adversarial-local-codevirtualization-2026-11-15-cbc61cef.json).
This confirms the local IDA/Ghidra setup for one fixture and one pass, but does
not close all-analyzer coverage or establish generalized resistance.

The same current source ran all 22 named passes on that fixture. Two passes
applied and the other 20 were explicit no-ops; every pass row had 7/9 completed
analyzer slots, for 154/198 completed rows overall with zero missing or errored
rows. IDA Pro and Ghidra each completed all 22 pairs, and Unicorn returned 45
for every original/protected pair. Binary Ninja was unavailable because its
license was unavailable, Triton was not installed, and angr logged an
unhooked-address warning while completing its rows. The raw report and
hash-bound [summary](protection-adversarial-local-allpasses-2026-11-15-55369212-summary.json)
record the counts and scope. This remains one macOS fixture and does not close
all-analyzer coverage or generalized resistance.

The differential workflow [`43678223812`](https://github.com/seifreed/r2morph/actions/runs/43678223812)
produced two separately validated aggregate artifacts from source commit
`0e39d3ab`. Its five platform smoke reports cover 73 cases across ELF ARM32,
ELF ARM64, ELF x86-32, macOS ARM64, and Windows PE; every required case passed
with zero failures, errors, or skips. The hash-bound
[platform manifest](protection-platform-preview-run-2026-11-15-43678223812.json),
[platform summary](protection-platform-evidence-2026-11-15-43678223812.json),
and XML reports retain the results. The same run's VM semantic aggregate
passed 1,005 Linux ELF x86-64 fixtures over three seeds with zero QEMU
divergences, missing pairs, or unavailable pairs. Its hash-bound
[summary](protection-vm-semantic-native-parity-2026-11-15-43678223812-summary.json)
links the compressed full report. These bounded results add correctness
evidence, but do not prove general cross-platform parity or adversarial
resistance; both corresponding readiness criteria remain open.

Adversarial workflow shard 6 from run
[`43682458593`](https://github.com/seifreed/r2morph/actions/runs/43682458593)
completed on source `13ac8025` for `generated_signals_gcc-static-o2`, covering
all 22 passes and all nine expected analyzer slots. angr, Ghidra, objdump,
radare2, Triton, and the custom analyzer each completed 22 runs with no tool
errors or missing rows. Triton reached its configured instruction budget for
both original and protected measurements. Binary Ninja's module and IDA's
`idat` executable were unavailable, and Unicorn could not emulate an
instruction in this fixture. The hash-bound [shard summary](protection-adversarial-shard-2026-11-15-43682458593-06-summary.json)
and [raw report](protection-adversarial-shard-2026-11-15-43682458593-06.json)
retain these exact counts. This single-fixture shard adds Triton evidence but
does not close all-analyzer coverage or resistance.

The retained package includes 23 successfully completed shards from the same
32-shard workflow. Their reports cover 192 distinct fixtures and the same 22
passes: 38,016 analyzer rows were expected, 29,150 completed, 8,866 were
unavailable, and none were missing or errored. Binary Ninja and IDA Pro were
unavailable throughout this runner; Unicorn completed 3,806 rows and was
unavailable for 418 fixture rows.
The [partial-run summary](protection-adversarial-partial-run-2026-11-15-43682458593-summary.json)
binds each report hash and successful job to the compressed
[report bundle](protection-adversarial-partial-run-2026-11-15-43682458593.json.gz).
These bounded results leave complete analyzer coverage and generalized
resistance open.

The original run completed with 31 successful shards and one failed shard:
`OpaquePredicates` exceeded its 180-second worker budget on
`generated_cpp_exceptions_clangxx-static-o2`, causing the aggregate validator
to reject the run. A local profile attributed the dominant pass cost to
repeated register-alias construction in liveness analysis; commit `0e39d3ab`
caches those aliases and reduced the measured worker time from 22.405 to
10.151 seconds while producing byte-identical output. However, the failed
workflow source `13ac8025` already contains that optimization, so this timeout
shows the profile did not eliminate the CI failure. The profile is retained in
[the liveness report](profiling/2026-11-15-liveness-alias-cache.md). A full
repeat campaign with unchanged benchmark and runtime code, workflow
[`43691585628`](https://github.com/seifreed/r2morph/actions/runs/43691585628),
is in progress; it will test reproducibility, not validate the alias-cache
change. The 23-shard package above remains explicitly partial and does not
count the failed run as complete evidence.

The same C++ exception fixture was also transformed locally on the current
source commit with `OpaquePredicates` (13 mutations) and measured against all
nine analyzer slots. angr, radare2, objdump, and the custom analyzer completed
without tool errors; Binary Ninja, Unicorn, Triton, IDA Pro, and Ghidra were
unavailable on the macOS ARM64 host. The hash-bound [local report summary](protection-adversarial-local-opaque-2026-11-15-d8b9573c-summary.json)
links the raw [analyzer report](protection-adversarial-local-opaque-2026-11-15-d8b9573c.json).
This adds one applied-pass analyzer slice and leaves the all-analyzer criterion
open.

## Earlier full CI verification snapshots

At the time of this earlier snapshot, the latest completed GitHub CI run was
[`43680070257`](https://github.com/seifreed/r2morph/actions/runs/43680070257)
on source commit `13ac80258a5a51e0c872abe600bc04f52366ba0c`: all 15 jobs
passed, with zero failed or skipped jobs. It covered unit and integration
tests, installed-wheel and product smoke tests, property/fuzz validation,
lint, type checking, and Linux, macOS, and Windows on Python 3.12 and 3.13.
The later commit `68bb2d19` adds only published evidence, documentation, and a
regression test; `r2morph/`, `scripts/`, and workflow files are unchanged from
the CI-tested source. Its complete local suite passed on Python 3.14 with
6,895 passed, 225 skipped, and 82.16% coverage. GitHub CI and the differential
campaign for `68bb2d19` are still pending, so this does not claim those jobs
have validated that commit. The parity, analyzer-coverage, and resistance
criteria remain open.

Commit `e843192a45026f764c9a65e4403e6a5e28bc1037` passed CI run
[`43549915916`](https://github.com/seifreed/r2morph/actions/runs/43549915916)
with all 15 jobs successful and none skipped. The run includes unit and
integration suites, installed-wheel and product smoke tests, property and fuzz
validation, lint and type checking, and Linux, macOS, and Windows jobs on
Python 3.12 and 3.13. The subsequent release-signoff change at `576f705c` also
passed its full local suite (6,770 passed, 225 skipped); its GitHub CI run
`43558227580` is still queued as of this update. Neither run closes the separate
open 1.0 parity, analyzer-coverage, or resistance criteria below.

The seven-module native macOS ARM64 platform preview was also built from
`60dfc8da`, installed from its wheel, and executed locally on macOS 27.2 with
Python 3.12.16 and radare2 6.2.6. All 35 cases passed with zero failures,
errors, or skips; the JUnit report and wheel SHA-256 are retained in
[protection-platform-macos-arm64-2026-11-14-60dfc8d.json](protection-platform-macos-arm64-2026-11-14-60dfc8d.json)
and
[protection-platform-macos-arm64-2026-11-14-60dfc8d.xml](protection-platform-macos-arm64-2026-11-14-60dfc8d.xml).
This is bounded preview evidence and leaves cross-platform parity open.

On the current source commit `84e1202f`, a fresh wheel-backed fuzz campaign
passed locally on macOS 27.2 ARM64 with Python 3.12.16: 5,000 cases for each of
10 targets (50,000 target runs), zero failures, and 103 counted recoverable
Mach-O parser warnings. The raw result and wheel hash are retained in
[the local campaign summary](protection-fuzz-wheel-local-2026-11-14-84e1202f.json)
and [its raw report](protection-fuzz-wheel-local-2026-11-14-84e1202f-macos.json).
This adds current-commit evidence for the local macOS host only; the
three-runner fuzz campaign is still running and platform parity remains open.

The current-source VM resistance campaign on `7374619a` covered 10 ELF
fixtures and 32 seeds. Emulator-observed semantic parity was observed; tamper
divergence was not established because native execution was unavailable and
tampered exit codes were missing. Opcode, dispatcher, and bytecode grammar
diversity were observed, and progressive bytecode growth was supported on 7
fixtures. Each fixture's handler scan found four exact normalized cross-seed matches and zero
within-seed duplicates, so the zero cross-seed match criterion remains open.
Native ELF execution was unavailable on the macOS host, and independent human
adversarial review remains pending. The complete report and hashes are in the
[current VM summary](protection-vm-resistance-local-2026-11-15-32seed-10fixtures-summary.json)
and its compressed [campaign archive](protection-vm-resistance-local-2026-11-15-32seed-10fixtures.json.gz).
The prior source run remains available in
[`protection-vm-resistance-local-2026-11-14-32seed-10fixtures-summary.json`](protection-vm-resistance-local-2026-11-14-32seed-10fixtures-summary.json).

## Resolved blockers

- The latest differential workflow, run
  [`43534838628`](https://github.com/seifreed/r2morph/actions/runs/43534838628),
  completed 85/85 jobs on `72697b8b`. Core and extended campaigns classified
  23,892 executions across 22 passes, with 6,939 applications and zero errors,
  failed seeds, or semantic failures. The public corpus passed 360 samples;
  QEMU parity passed 1,005 VM fixtures; all five platform previews passed 73
  cases; and 48 fuzz shards completed 30,720 target runs with zero failures.
  This refreshes published correctness and cost evidence. It does not close
  the separate parity, all-analyzer, or resistance criteria: the previews are
  bounded, 22 decompiler maturity blockers remain, and the public static
  recovery run used radare2 only. The source reports are retained and
  hash-checked in
  [protection-differential-run-2026-11-14-43534838628.json](protection-differential-run-2026-11-14-43534838628.json).

- The 1.0 compatibility contract is explicit across all 264 pass/format/
  architecture cells. Each cell records declared support, observed status, and
  evidence; unsupported cells cannot carry evidence, and generated-matrix
  freshness is checked in CI. Every declared cell is stable within its
  documented evidence profile. Only Linux ELF x86-64 is official; this does not
  close the separate cross-platform parity criterion. Evidence:
  [support-matrix.json](support-matrix.json),
  [compatibility-corpus.md](compatibility-corpus.md), and
  [test_support_matrix_contract.py](../tests/unit/test_support_matrix_contract.py).
- The 1.0 published correctness and observed-cost criteria now cover all 22
  declared passes on official Linux ELF x86-64. Core and extended reports from
  workflow `42980449435` at `019a0551` record complete evidence, zero errors,
  and zero semantic or runtime-observable failures. The extended report covers
  13,032 seeded runs with 3,374 applied transformations and zero output-size
  delta. Its durations are observed corpus costs, not controlled benchmarks.
  This closes only `published_correctness_results` and `published_cost_results`;
  cross-platform parity and general analyzer resistance remain open. Evidence:
  [protection-differential-2026-11-11-019a0551.json](protection-differential-2026-11-11-019a0551.json),
  [protection-extended-differential-2026-11-11-019a0551.json](protection-extended-differential-2026-11-11-019a0551.json),
  and [one-zero-readiness.json](one-zero-readiness.json).
- RB-001: Per-pass maturity remains incomplete was resolved for the declared
  analyzer/decompiler effectiveness contract. The authoritative scheduled
  adversarial run `36381653200` records `7,964/7,964` expected pass rows and
  `22/22` passes comparable with complete `radare2`, `angr`, and `ghidra`
  evidence. The optional Binary Ninja and IDA slots remain explicit unavailable
  rows in that campaign. A later targeted IDA Pro run covers five
  CodeVirtualization fixture pairs, but does not fill the full pass-by-fixture
  matrix or promote the resistance claim. Evidence map:
  [pass-maturity.md](pass-maturity.md),
  [compatibility-corpus.md](compatibility-corpus.md),
  [protection-ida-targeted-2026-11-11-c70a113b.json](protection-ida-targeted-2026-11-11-c70a113b.json),
  [support-matrix.json](support-matrix.json) `maturity_evidence_blockers`
  and `maturity_blocker_totals`.
  Exit criteria: every declared pass has complete comparable evidence from the
  required three analyzers and the generated maturity summary reports zero
  decompiler effectiveness blockers.

- RB-002: The declared differential preview matrix is complete. Run
  [`36378342000`](https://github.com/seifreed/r2morph/actions/runs/36378342000)
  completed the aggregate with `5/5` platform reports, zero failures, zero
  errors, and no missing required cases for PE, Mach-O ARM64, ARM32, AArch64,
  and x86-32. The historical entry “Differential corpus coverage remains
  incomplete” is closed for this declared matrix. The bounded matrix remains
  preview evidence and does not promote those targets to parity with official
  Linux ELF x86-64; the contractual parity gap remains open. Evidence map:
  [compatibility-corpus.md](compatibility-corpus.md),
  [differential-corpus.yml](../.github/workflows/differential-corpus.yml)
  `continuous_evidence_blockers`, `continuous_evidence_blocker_totals`,
  `extended_maturity_evidence_blockers`, and
  `extended_maturity_evidence_blocker_totals`. Exit criteria: the declared
  preview platform aggregate remains complete and any new missing or failed
  platform report reopens this blocker.
  A subsequent complete run [`43165336266`](https://github.com/seifreed/r2morph/actions/runs/43165336266)
  completed 85/85 jobs. Its 10-pass core and 12-pass extended differential
  campaigns covered 10,860 and 13,032 classified runs respectively, with
  zero errors or failed seeds. The public corpus completed 360 samples with no
  differential or static-recovery failures; all five preview platform slices
  completed their 73 required cases. The hash-bound archived evidence is
  [protection-differential-run-2026-11-12-43165336266.json](protection-differential-run-2026-11-12-43165336266.json).
  This strengthens correctness and bounded preview evidence; it does not close
  the separate cross-platform parity criterion.
  The current run `43339101882` has also completed its Windows PE (17 cases)
  and ARM32 (6 cases) preview jobs with zero failures, errors, or skips. Their
  hash-bound reports are recorded in `compatibility-corpus.md`; these bounded
  job results do not complete the run's full matrix or establish platform
  parity.
  In run `43340083394`, the five individual platform jobs have since passed
  their validators and produced 73 zero-failure JUnit cases. The retained
  per-job hashes are in
  [protection-platform-preview-run-2026-11-13-c45eb58e.json](protection-platform-preview-run-2026-11-13-c45eb58e.json).
  At this update, the workflow aggregate and its differential corpus jobs are
  still running; these reports therefore remain bounded preview evidence.
  Run [`43390828239`](https://github.com/seifreed/r2morph/actions/runs/43390828239)
  later completed 85/85 jobs on `acfc0995`: 22 passes had 23,892 classified
  core/extended runs with zero errors or semantic failures; public compatibility
  passed 360 samples, and VM parity passed 1,005 fixtures. All five platform
  previews passed 73 cases, but explicitly make no parity claim. The maturity
  evidence still contains 22 decompiler blockers. See the hash-bound
  [run report](protection-differential-run-2026-11-13-43390828239.json).
  A subsequent full workflow run [`43498875302`](https://github.com/seifreed/r2morph/actions/runs/43498875302)
  on `b012cd0a` reproduced the 23,892 core/extended classifications with zero
  semantic failures, plus 1,005/1,005 VM fixtures, 360 public corpus samples,
  and 73 passing cases across five preview platforms. Its retained aggregate is
  [protection-differential-run-2026-11-13-43498875302.json](protection-differential-run-2026-11-13-43498875302.json).
  The preview matrix leaves cross-platform parity unresolved; 22 decompiler
  blockers remain, so platform parity and generalized resistance stay open.
  On current `main` (`6fd35609`), run `43413931661` also completed the native
  wheel-installed macOS ARM64 and Windows PE preview suites: 35 and 17 cases,
  respectively, with zero failures, errors, or skips. Their raw JUnit files and
  hashes are recorded in
  [protection-platform-native-preview-run-2026-11-13-43413931661.json](protection-platform-native-preview-run-2026-11-13-43413931661.json).
  This refreshes two platform slices on current `main`; it does not provide the
  full five-platform aggregate or close cross-platform parity.

- RB-003: VM semantic coverage is complete for the declared ELF x86-64 scope:
  memory, direct and indirect calls, ABI/varargs, ordinary unwinding, TLS/signals,
  threads, FP/SIMD, SSA/liveness, and the declared LSDA/landing-pad C++ corpus
  all pass their campaigns. The LSDA gate now covers seven real regression cases
  plus sixteen GCC/Clang generated profiles, with zero runtime or semantic
  failures. Unsupported language or ABI combinations remain fail-closed and are
  not silently treated as unrestricted exception virtualization. Evidence map:
  [support-matrix.json](support-matrix.json) `vm_semantic_resolved_evidence`,
  `vm_semantic_gap_scope` (empty),
  and `vm_semantic_blocker_totals`,
  [protection-vm-semantic-2026-09-18-1d0b69e4.json](protection-vm-semantic-2026-09-18-1d0b69e4.json),
  [protection-lsda-generated-cpp-2026-09-23-705bd5d0.json](protection-lsda-generated-cpp-2026-09-23-705bd5d0.json),
  [independent-review-packet.md](independent-review-packet.md). Exit criteria:
  every declared capability remains covered by a passing campaign and unsupported
  instructions continue to fail closed with precise diagnostics.

## Mixed-status blockers

- RB-004: Cross-platform parity with Linux ELF x86-64 remains incomplete.
  Declared PE, Mach-O, ARM, and AArch64 cells are stable only within their
  documented evidence profiles; that support does not establish parity with the
  official target. Evidence map:
  [support-matrix.json](support-matrix.json) `parity_evidence_blockers`,
  `parity_blocker_totals`, and the native per-platform aggregation in
  `scripts/platform_evidence.py`,
  [pass-maturity.md](pass-maturity.md). Exit criteria: all declared platform
  profiles reach parity evidence equivalent to Linux ELF x86-64, or the parity
  gap remains explicit.
- RB-005: The required three-decompiler maturity campaign is complete, while
  the broader all-named-analyzer release gate remains open. Run
  [`42987427831`](https://github.com/seifreed/r2morph/actions/runs/42987427831)
  merged all 16 deterministic shards and recorded comparable
  `radare2`, `angr`, and `ghidra` evidence for all 22 passes. Across 7,964
  pass rows, 2,341 transformations were applied, with zero pass errors or
  missing rows. The campaign observed all 71,676 expected analyzer slots, but
  only 55,220 runs completed (77.04%); 17 evidence blockers remain. Binary
  Ninja's module and IDA Pro's `idat` executable were unavailable, Unicorn had
  528 unsupported-instruction rows, and angr lacked three decompiler baseline
  pairs. Triton completed all 7,964 runs and Unicorn completed 7,436 (93.37%).
  Binary Ninja is deliberately on hold for this campaign because its licensed
  module is not available. These are recorded unavailable results, not analyzer
  evidence.
  The aggregate records the remaining rows in `adversarial_evidence_blockers`
  and `adversarial_evidence_blocker_totals`; those counts are retained in the
  pinned evidence report.
  Evidence map:
  [protection-adversarial-campaign-2026-11-11-4749bca3.json](protection-adversarial-campaign-2026-11-11-4749bca3.json).
  This closes only the required comparable three-decompiler criterion; it does
  not close `all_named_adversarial_analyzers`.
  A supplemental local calibration at commit `0920b7d32e0ad4c3588150baaa54c25c49d4fff4`
  measured all 22 pass names against `elf_vm_arith_x86_64` with IDA Pro 9.5 and
  Ghidra 11.4.2. Two passes applied and 20 were no-ops; both analyzers completed
  all 22 measurements, and Unicorn returned matching exit codes for all 22
  pairs. This is one fixture and does not fill the pass-by-fixture matrix.
  Binary Ninja remained unavailable because its license was unavailable on the
  host. Evidence: [protection-host-analyzer-calibration-2026-11-11-0920b7d3.json](protection-host-analyzer-calibration-2026-11-11-0920b7d3.json).
  A second local run at commit `92265ab8f9d3577a58d9fb69730ab1359feb5552`
  applies `CodeVirtualization` to ten ELF x86-64 fixtures. IDA Pro 9.5 and
  Ghidra 11.4.2 completed all ten original/protected measurements, and Unicorn
  returned matching exit codes for all ten pairs. All ten transformations
  applied without unsupported functions. The report records 60 of 90 analyzer
  runs completed; angr, Binary Ninja, and Triton were unavailable on the host.
  This adds a bounded pass-by-fixture slice; it does not resolve the remaining
  full analyzer matrix or establish general resistance. Evidence:
  [protection-ida-codevirtualization-shard-2026-11-11-92265ab8.json](protection-ida-codevirtualization-shard-2026-11-11-92265ab8.json).
  A host shard at commit `52dfc2eac82584149dcb6e4c83dd08fd03c040a6` reran
  the same ten fixtures through the available local analyzers. IDA Pro 9.5,
  Ghidra 12.2, angr, Unicorn, radare2, objdump, and the custom analyzer
  completed all 70 expected runs with zero tool errors. Binary Ninja was
  unavailable because its license could not be acquired; Triton was unavailable
  on this macOS host. All ten CodeVirtualization transformations applied with
  zero unsupported functions. This fills ten angr slots and independently
  confirms the IDA/Ghidra/Unicorn slice, but does not complete all pass/fixture
  slots. Evidence:
  [protection-host-adversarial-shard-2026-11-11-52dfc2ea.json](protection-host-adversarial-shard-2026-11-11-52dfc2ea.json)
  and [test_published_host_adversarial_shard.py](../tests/unit/test_published_host_adversarial_shard.py).
  A second deterministic shard at `b8d112a750724fb91f1666760937606af88b36b3`
  applied CodeVirtualization to 11 additional fixtures with zero unsupported
  functions or pass errors. IDA Pro 9.5, Ghidra 12.2, angr, Unicorn, radare2,
  objdump, and the custom analyzer completed all 77 available runs; Binary
  Ninja (license unavailable) and Triton (module unavailable) account for the
  remaining 22/99 slots. No analyzer tool errors occurred. This adds 11 fixture
  pairs to the available host evidence but does not close the all-pass analyzer
  matrix or the resistance criterion. Evidence:
  [protection-host-adversarial-shard-2026-11-11-b8d112a7-shard-01.json](protection-host-adversarial-shard-2026-11-11-b8d112a7-shard-01.json)
  and [test_published_host_adversarial_shard.py](../tests/unit/test_published_host_adversarial_shard.py).
  A third deterministic shard at commit `c5b590cc` applied CodeVirtualization
  to ten more ELF x86-64 fixtures without unsupported functions or pass errors.
  IDA Pro 9.5, Ghidra 12.2, angr, radare2, objdump, and the custom analyzer
  completed all ten original/protected measurements. Unicorn completed nine;
  one fixture used an unsupported instruction. The report records 69/90
  analyzer runs completed, zero tool errors, and 21 unavailable slots: ten
  Binary Ninja slots (license unavailable), ten Triton slots (module
  unavailable), and one Unicorn slot. This adds a bounded fixture slice and
  does not close the full pass/fixture matrix or resistance criterion. Evidence:
  [protection-host-adversarial-shard-2026-11-11-c5b590cc-shard-02.json](protection-host-adversarial-shard-2026-11-11-c5b590cc-shard-02.json)
  and [test_published_host_adversarial_shards_early.py](../tests/unit/test_published_host_adversarial_shards_early.py).
  A fourth host shard at commit `0208d79e` applied CodeVirtualization to ten
  additional fixtures with zero unsupported functions or pass errors. IDA Pro
  9.5, Ghidra 11.4.2, angr, radare2, objdump, and the custom analyzer completed
  all 60 runs; Unicorn completed nine of ten. Binary Ninja remained unavailable
  because its license was unavailable, Triton was not installed, and Unicorn
  did not support one fixture instruction. The report records 69/90 runs and
  zero analyzer tool errors. This adds ten fixture pairs but does not complete
  the full pass-by-fixture analyzer matrix or resistance criterion. Evidence:
  [protection-host-adversarial-shard-2026-11-11-0208d79e-shard-03.json](protection-host-adversarial-shard-2026-11-11-0208d79e-shard-03.json)
  and [test_published_host_adversarial_shards_early.py](../tests/unit/test_published_host_adversarial_shards_early.py).
  A fifth deterministic host shard measured ten additional ELF x86-64 fixtures
  at commit `ebe50ae2`. All ten CodeVirtualization passes applied with zero
  unsupported functions or pass errors. IDA Pro 9.5, Ghidra 11.4.2, angr,
  radare2, objdump, and the custom analyzer completed all 60 paired runs;
  Unicorn completed eight of ten because two fixtures use unsupported
  instructions. Binary Ninja's license and the Triton module were unavailable,
  for 68/90 completed analyzer runs and zero tool errors. This adds ten fixture
  pairs but does not close the full pass/fixture matrix or resistance criterion.
  Evidence: [protection-host-adversarial-shard-2026-11-11-ebe50ae2-shard-04.json](protection-host-adversarial-shard-2026-11-11-ebe50ae2-shard-04.json)
  and [test_published_host_adversarial_shards_early.py](../tests/unit/test_published_host_adversarial_shards_early.py).
  A sixth deterministic host shard measured ten additional ELF x86-64 fixtures
  at commit `811ab859`. All ten CodeVirtualization passes applied with zero
  unsupported functions or pass errors. IDA Pro 9.5, Ghidra 11.4.2, angr,
  Unicorn, radare2, objdump, and the custom analyzer completed all 70 expected
  runs with zero tool errors. Binary Ninja's license and the Triton module were
  unavailable, accounting for the remaining 20/90 slots. This adds ten fixture
  pairs but does not close the full pass/fixture matrix or resistance criterion.
  Evidence: [protection-host-adversarial-shard-2026-11-11-811ab859-shard-05.json](protection-host-adversarial-shard-2026-11-11-811ab859-shard-05.json)
  and [test_published_host_adversarial_shards.py](../tests/unit/test_published_host_adversarial_shards.py).
  A seventh deterministic host shard measured ten additional ELF x86-64
  fixtures at commit `50496238`. All ten CodeVirtualization passes applied
  with zero unsupported functions or pass errors. IDA Pro 9.5, Ghidra 11.4.2,
  angr, Unicorn, radare2, objdump, and the custom analyzer completed all 70
  available runs with zero tool errors. Binary Ninja's license and the Triton
  module were unavailable, accounting for 20/90 slots. This adds ten fixture
  pairs but does not complete the full pass/fixture analyzer matrix or
  resistance criterion. Evidence:
  [protection-host-adversarial-shard-2026-11-11-50496238-shard-06.json](protection-host-adversarial-shard-2026-11-11-50496238-shard-06.json)
  and [test_published_host_adversarial_shards.py](../tests/unit/test_published_host_adversarial_shards.py).
  An eighth host shard measured eleven additional ELF x86-64 fixtures at
  commit `95ada1f8`. All eleven CodeVirtualization passes applied with zero
  unsupported functions or pass errors. IDA Pro 9.5, Ghidra 11.4.2, angr,
  Unicorn, radare2, objdump, and the custom analyzer completed all 77 available
  runs with zero reported tool errors. Binary Ninja's license and the Triton
  module were unavailable, accounting for 22/99 slots. This adds eleven fixture
  pairs but does not complete the full pass/fixture analyzer matrix or
  resistance criterion. Evidence:
  [protection-host-adversarial-shard-2026-11-12-95ada1f8-shard-07.json](protection-host-adversarial-shard-2026-11-12-95ada1f8-shard-07.json)
  and [test_published_host_adversarial_shards.py](../tests/unit/test_published_host_adversarial_shards.py).
  A ninth deterministic host shard measured ten additional ELF x86-64 fixtures
  at commit `a508ec2b`. All ten CodeVirtualization passes applied with zero
  unsupported functions or pass errors. IDA Pro 9.5, Ghidra 11.4.2, angr,
  Unicorn, radare2, objdump, and the custom analyzer completed all 70 available
  runs with zero reported tool errors. Binary Ninja's license and the Triton
  module were unavailable, accounting for 20/90 slots. This adds ten fixture
  pairs but does not complete the full pass/fixture analyzer matrix or
  resistance criterion. Evidence:
  [protection-host-adversarial-shard-2026-11-12-a508ec2b-shard-08.json](protection-host-adversarial-shard-2026-11-12-a508ec2b-shard-08.json)
  and [test_published_host_adversarial_shards.py](../tests/unit/test_published_host_adversarial_shards.py).
  A tenth deterministic host shard measured ten additional ELF x86-64 fixtures
  at commit `c30d1337`. All ten CodeVirtualization passes applied with zero
  unsupported functions or pass errors. IDA Pro 9.5, Ghidra 11.4.2, angr,
  Unicorn, radare2, objdump, and the custom analyzer completed all 70 available
  runs with zero reported tool errors. Binary Ninja's license and the Triton
  module were unavailable, accounting for 20/90 slots. This adds ten fixture
  pairs but does not complete the full pass/fixture analyzer matrix or
  resistance criterion. Evidence:
  [protection-host-adversarial-shard-2026-11-12-c30d1337-shard-09.json](protection-host-adversarial-shard-2026-11-12-c30d1337-shard-09.json)
  and [test_published_host_adversarial_shards.py](../tests/unit/test_published_host_adversarial_shards.py).
  An eleventh host shard measured eleven additional ELF x86-64 fixtures at
  commit `74a3e18d`. All eleven CodeVirtualization passes applied with zero
  unsupported functions or pass errors. angr, Unicorn, radare2, objdump, and
  the custom analyzer completed all 55 available runs with zero reported tool
  errors. Binary Ninja, Ghidra, IDA Pro, and Triton were unavailable in this
  local environment, accounting for 44/99 slots; one angr decompiler baseline
  pair was also unavailable. This adds eleven fixture pairs but does not
  complete the full pass/fixture analyzer matrix or resistance criterion.
  Evidence:
  [protection-host-adversarial-shard-2026-11-12-74a3e18d-shard-10.json](protection-host-adversarial-shard-2026-11-12-74a3e18d-shard-10.json)
  and [test_published_host_adversarial_shards.py](../tests/unit/test_published_host_adversarial_shards.py).
  A supplemental IDA Pro service run analyzed the same eleven original and
  protected fixture pairs. It discovered and decompiled all 16 original and 28
  protected functions with zero errors. Decompiler output grew from 1,746
  bytes/93 lines to 8,139 bytes/308 lines. The service did not expose its
  version; this evidence is separate from the command-line campaign, which
  still records the local `idat` executable as unavailable, and does not
  measure runtime equivalence or general resistance. Evidence:
  [protection-ida-host-adversarial-shard-2026-11-12-74a3e18d-shard-10.json](protection-ida-host-adversarial-shard-2026-11-12-74a3e18d-shard-10.json).
  A twelfth host shard at commit `2867d63b` measured all 22 declared passes on
  ten ELF x86-64 fixtures. CodeVirtualization applied to all ten with zero
  unsupported functions or pass errors; 18 pass/fixture cases applied across
  five pass types, while 17 pass names had no applied transformations in this
  shard. IDA Pro 9.5, Ghidra 12.2, angr, Unicorn, radare2, objdump, and the
  custom analyzer completed all 1,540 available runs with zero tool errors.
  Binary Ninja's license and the Triton module were unavailable for 440 slots.
  This is one of sixteen deterministic shards and does not close the complete
  analyzer matrix or establish general resistance. Evidence:
  [protection-host-adversarial-shard-2026-11-12-2867d63b-shard-00.json](protection-host-adversarial-shard-2026-11-12-2867d63b-shard-00.json)
  and [test_published_host_adversarial_shard_zero.py](../tests/unit/test_published_host_adversarial_shard_zero.py).
  A thirteenth host shard at commit `0ab74d02`, run under supported Python
  3.12, measured all 22 declared passes on ten additional ELF x86-64 fixtures.
  CodeVirtualization applied to all ten without unsupported functions or pass
  errors; 19 applications occurred across six pass types, while 16 pass names
  had no application in this shard. IDA Pro 9.5, Ghidra 12.2, angr, Unicorn,
  radare2, objdump, and the custom analyzer completed 1,518 of 1,980 expected
  runs with zero tool errors or missing rows. Binary Ninja's license and the
  Triton module were unavailable for 440 rows; Unicorn could not execute one
  instruction in each of ten fixtures, accounting for 22 more unavailable
  rows. This is shard 11 of 16 and does not close the complete analyzer matrix
  or establish general resistance. Evidence:
  [protection-host-adversarial-shard-2026-11-12-0ab74d02-shard-11.json](protection-host-adversarial-shard-2026-11-12-0ab74d02-shard-11.json)
  and [test_published_host_adversarial_shard_11.py](../tests/unit/test_published_host_adversarial_shard_11.py).
  A focused current-commit shard measured CodeVirtualization on nine repository
  fixtures. All nine transformations applied with zero unsupported functions,
  partial results, or pass errors. IDA Pro 9.5, Ghidra 12.2, angr, radare2,
  objdump, and the custom analyzer completed all nine measurements; Unicorn
  completed eight and lacked one instruction, while Binary Ninja and Triton
  remained unavailable on the host. There were zero analyzer errors or missing
  rows. The runner output hash is `e6a031f61f4fc86a474c241622ad7b052ad19e53a2c6328f75a5a37700c89dae`;
  the published report is separately bound to commit `4db66d94`. This adds
  current-commit evidence for the available tools but covers one pass and nine
  fixtures only; it does not close the full analyzer matrix or resistance gap.
  Evidence: [protection-adversarial-codevirtualization-2026-11-12-4db66d94-shard-12.json](protection-adversarial-codevirtualization-2026-11-12-4db66d94-shard-12.json)
  and [test_published_codevirtualization_adversarial_shard_12.py](../tests/unit/test_published_codevirtualization_adversarial_shard_12.py).
  A follow-up shard on the same source commit applied CodeVirtualization to
  nine more fixtures. IDA Pro 9.5, Ghidra 12.2, angr, Unicorn, radare2, objdump,
  and the custom analyzer completed 63/63 available runs with zero report
  error rows. angr emitted unsupported `amd64g_dirtyhelper_IN` and
  `amd64g_dirtyhelper_OUT` diagnostics, so its completed decompiler measurements
  remain bounded and do not prove semantic equivalence. Binary Ninja's license
  was invalid and Triton was unavailable, leaving 18/81 expected runs
  unavailable. The raw report and hash-bound
  summary are
  [protection-host-adversarial-shard-2026-11-13-134af4ff-shard-13.json](protection-host-adversarial-shard-2026-11-13-134af4ff-shard-13.json)
  and
  [protection-host-adversarial-shard-2026-11-13-134af4ff-shard-13-summary.json](protection-host-adversarial-shard-2026-11-13-134af4ff-shard-13-summary.json).
  This adds one pass-by-fixture slice and does not resolve the full matrix or
  resistance gap.
  A subsequent current-main run applied all 22 declared pass names to the same
  nine fixtures: 17 applied rows, 181 no-op rows, zero omissions, and zero
  pass errors. IDA Pro, Ghidra, angr, Unicorn, radare2, objdump, and the custom
  analyzer completed all 198 rows each. Binary Ninja and Triton were
  unavailable, leaving 396/1,782 expected analyzer runs incomplete. angr also
  emitted unsupported-dirty-helper and calling-convention diagnostics. The
  hash-bound reports are
  [protection-host-adversarial-allpasses-2026-11-13-24b306ee-shard-13.json](protection-host-adversarial-allpasses-2026-11-13-24b306ee-shard-13.json)
  and
  [protection-host-adversarial-allpasses-2026-11-13-24b306ee-shard-13-summary.json](protection-host-adversarial-allpasses-2026-11-13-24b306ee-shard-13-summary.json).
  This is a single fixture shard and does not close the all-sample analyzer
  matrix or establish general resistance.
  Exit criteria: complete the declared analyzer slots, resolve the 17 reported
  evidence blockers, and retain comparable results for all 22 passes.
  A second all-pass host shard at source `2c9be637` covered 11 fixtures and
  242 pass rows: 30 applied, 212 no-op, zero omitted, and zero failed. Seven
  analyzers completed all rows; Binary Ninja was blocked by license
  availability and Triton was not installed, leaving 484/2,178 expected
  analyzer slots unavailable. angr also reported unsupported dirty helpers,
  missing calling conventions, and unhooked addresses. See the hash-bound
  [raw report](protection-host-adversarial-allpasses-2026-11-13-2c9be637-shard-14.json)
  and [summary](protection-host-adversarial-allpasses-2026-11-13-2c9be637-shard-14-summary.json).
  This additional bounded shard does not close the full matrix or general
  resistance criterion.
  A third all-pass host shard at source `5806a27d` covered 10 fixtures and 220
  pass rows: 16 applied, 204 no-op, zero omitted, and zero failed. Six
  analyzers completed every row; Unicorn missed 22 rows due an unsupported
  fixture instruction, while Binary Ninja and Triton were unavailable for all
  rows. This left 462/1,980 analyzer slots unavailable. angr diagnostics
  included unsupported dirty helpers, unhooked addresses, and missing calling
  conventions. See the hash-bound
  [raw report](protection-host-adversarial-allpasses-2026-11-13-5806a27d-shard-15.json)
  and [summary](protection-host-adversarial-allpasses-2026-11-13-5806a27d-shard-15-summary.json).
  It is bounded evidence and does not close the analyzer matrix or general
  resistance criterion.
  A 32-shard host run at source `acfc0995` measured five additional ELF
  x86-64 fixtures across all 22 passes: 12 applications, zero pass errors or
  omissions, and 110 completed IDA Pro measurements. angr, radare2, objdump,
  Unicorn, and the custom analyzer also completed all 110 rows each. Binary
  Ninja was unavailable because the local license was invalid; Ghidra and
  Triton were unavailable on the host. The run completed 660/990 analyzer
  slots with zero tool errors and no missing rows. Its generated Linux corpus
  was not included on macOS. See the hash-bound
  [raw report](protection-host-adversarial-allpasses-2026-11-13-acfc0995-shard-14-32.json)
  and [summary](protection-host-adversarial-allpasses-2026-11-13-acfc0995-shard-14-32-summary.json).
  This fills one bounded IDA slice; all-analyzer coverage and general
  resistance remain open.
  A local shard at source `61f152e2` covered six repository fixtures across all
  22 passes: 12 applications, 120 no-ops, zero pass errors or omissions, and
  1,056 completed analyzer runs. Eight analyzers completed all 132 rows each;
  Binary Ninja was unavailable because its license was invalid, leaving
  132/1,188 analyzer slots unavailable. Generated Linux fixtures were not
  included on macOS. See the hash-bound
  [raw report](protection-host-adversarial-allpasses-2026-11-13-61f152e2-shard-16-32.json)
  and [summary](protection-host-adversarial-allpasses-2026-11-13-61f152e2-shard-16-32-summary.json).

  The next current-main shard at `b012cd0a` covered five repository fixtures
  across all 22 passes (110 rows): 10 applications, 100 no-ops, no omissions,
  and no pass errors. Eight analyzers completed each row; Binary Ninja was
  unavailable for all rows because its license was unavailable. Generated
  Linux fixtures were not included, and 16 passes had no application in this
  sample. The raw report and summary are
  [protection-host-adversarial-allpasses-2026-11-13-b012cd0a-shard-17-32.json](protection-host-adversarial-allpasses-2026-11-13-b012cd0a-shard-17-32.json)
  and
  [protection-host-adversarial-allpasses-2026-11-13-b012cd0a-shard-17-32-summary.json](protection-host-adversarial-allpasses-2026-11-13-b012cd0a-shard-17-32-summary.json).
  This bounded fixture slice does not close the all-analyzer or general
  resistance criteria.
  The following current-main shard at `eb1fa600` measured six more repository
  fixtures across all 22 passes (132 rows): 15 applications, zero omissions,
  and zero pass errors. IDA Pro 9.5 completed all 132 rows; angr, Ghidra,
  radare2, objdump, the custom analyzer, and Unicorn completed 902 tool rows
  overall. Binary Ninja was unavailable because its local license was invalid,
  Triton was unavailable on macOS ARM64, and Unicorn could not emulate one
  original/protected pair across 22 pass rows. There were no tool errors or
  missing rows. The generated Linux corpus was not included. The hash-bound
  report and summary are
  [protection-host-adversarial-allpasses-2026-11-14-eb1fa600-shard-18-32.json](protection-host-adversarial-allpasses-2026-11-14-eb1fa600-shard-18-32.json)
  and
  [protection-host-adversarial-allpasses-2026-11-14-eb1fa600-shard-18-32-summary.json](protection-host-adversarial-allpasses-2026-11-14-eb1fa600-shard-18-32-summary.json).
  This adds a bounded IDA slice, but leaves the all-analyzer and resistance
  criteria open.
  This adds a local Triton slice but leaves the all-analyzer matrix and general
  resistance criterion open.
  The full GitHub campaign at [run 43347265883](https://github.com/seifreed/r2morph/actions/runs/43347265883)
  did not aggregate: shard 12 hit the six-hour job timeout, leaving 15/16
  reports. The benchmark now partitions the same declared scope into 32 jobs
  to reduce per-job work. That scheduling change was not itself evidence of
  completion.
  The follow-up at source `5f02052e` completed the 32 shards and aggregate in
  [run 43526206403](https://github.com/seifreed/r2morph/actions/runs/43526206403)
  (33/33 jobs successful). It measured 362 corpus samples across all 22 passes
  (7,964 pass rows): 2,341 applied runs, zero pass errors, omissions, or missing
  rows. Seven of nine tools completed all 7,964 rows; 55,220/71,676 expected
  analyzer runs completed overall (77.04%), with 17 evidence blockers. Binary
  Ninja and IDA Pro were unavailable for all rows; Unicorn lacked support for
  528 fixture instructions; angr had three unavailable applied baseline pairs.
  The VM smoke covered 15 fixtures and ten seeds with semantic parity, distinct
  artifacts, handler/dispatcher/opcode diversity, and divergent tamper probes.
  Its automated report remains pending human adversarial review and does not
  establish general resistance. The core runtime and adversarial benchmark
  implementation files are unchanged on current `main`; the archived aggregate,
  three VM reports, hashes, and extracted counts are in
  [protection-adversarial-run-2026-11-14-43526206403.json](protection-adversarial-run-2026-11-14-43526206403.json)
  and [the compressed raw report](protection-adversarial-run-2026-11-14-43526206403.json.gz).
  This closes the shard-completion gap only;
  analyzer coverage and general resistance remain open.
  On the same wheel, a local macOS ARM64 rerun covered ten repository ELF
  fixtures and ten seeds. Semantic parity and the automated diversity, tamper,
  and bounded recovery checks passed; progressive growth was supported on
  seven of ten fixtures. Native ELF execution was unavailable on macOS and the
  five generated Linux fixtures were not included. The raw report and wheel-
  hash-bound summary are
  [protection-vm-resistance-local-2026-11-14-84e1202f-macos.json](protection-vm-resistance-local-2026-11-14-84e1202f-macos.json)
  and
  [protection-vm-resistance-local-2026-11-14-84e1202f.json](protection-vm-resistance-local-2026-11-14-84e1202f.json).
  The tamper-probe claims in this report are retracted because native execution
  was unavailable and all 160 tampered exit codes were missing; see the
  [correction ledger](vm-resistance-metric-correction-2026-11-20.json). Human
  review remains pending and general resistance remains unproven.

## Historical resistance and review records — outside active objectives

- RB-006: The historical independent human review approved the VM resistance evidence on
  commit `a111f923df43a66826b71ab70db8a484532fbf3b`. The reviewer inspected
  VM diversification, dispatch and handler alternatives, anti-tamper and
  progressive bytecode protection, fuzz properties, failure handling, and
  bounded reporting. Evidence map:
  [human-review-signoff.json](human-review-signoff.json),
  [independent-review-packet.md](independent-review-packet.md), and
  [independent-review.json](independent-review.json). The
  [protection-handler-clustering.json](protection-handler-clustering.json) and
  [protection-bytecode-grammar.json](protection-bytecode-grammar.json)
  `adversarial_validation` fields retain the automated evidence scope; the
  [support matrix](support-matrix.json) records zero `vm_resistance_blocker_totals`.
  This historical approval applies only to its reviewed commit. It does not
  establish general resistance to professional reverse engineering. The
  project has removed published resistance results from active 1.0 objectives.
  The newer automated campaign adds 15 fixtures and ten seeds with semantic
  parity, artifact/opcode/handler/dispatcher diversity, tamper-probe divergence,
  and progressive growth on six fixtures. Its report explicitly remains
  `pending-human-adversarial-review`; see
  [protection-adversarial-campaign-2026-11-11-4749bca3.json](protection-adversarial-campaign-2026-11-11-4749bca3.json)
  and the three pinned VM reports it references. It strengthens smoke evidence
  but does not establish general resistance. No additional human review is
  planned or required by the active objectives. Exit criteria: none; retained
  as historical evidence only.
- RB-007: Independent human review records approval for commit
  `a111f923df43a66826b71ab70db8a484532fbf3b`. Later production changes make that
  approval as historical rather than current. The automated report records
  `human_signoff: not-attested`; the current release decision is
  `no-human-signoff-required` because the project removed this review from its
  objectives. Evidence map:
  [human-review-signoff.json](human-review-signoff.json),
  [independent-review.json](independent-review.json). Exit criteria: none;
  preserve the record for provenance only.
The continuous fuzzing scope has an additional reproducible local run at
[protection-fuzz-2026-09-22-d02bc5b2.json](protection-fuzz-2026-09-22-d02bc5b2.json):
20,000 target runs across 5,000 deterministic cases completed with zero
failures. This strengthens fuzzing evidence alongside the independent review;
it does not establish parity for preview or experimental targets.
The current scheduled workflow also passed 20,000 target runs on commit
`0933d50c`; its retained summary is
[protection-fuzz-2026-09-23-0933d50c.json](protection-fuzz-2026-09-23-0933d50c.json).
The latest wheel-backed rerun at commit `95cff0fb` completed 20,000 cases per
target (180,000 target runs) with seed `20261111` and zero failures. It adds
deterministic mutations of valid ELF headers, PE optional headers, and Mach-O
load commands alongside malformed bytes, assembly, VM dispatch/codegen,
relocations, and rewriting. The 413 recoverable Mach-O warnings are counted in
the report rather than emitted per input. See
[protection-fuzz-format-aware-2026-11-11-95cff0fb.json](protection-fuzz-format-aware-2026-11-11-95cff0fb.json)
and [workflow run 43067351979](https://github.com/seifreed/r2morph/actions/runs/43067351979).
This strengthens format-parser fuzz evidence; semantic equivalence, full
cross-platform fuzzing, and professional adversarial resistance remain separate
requirements.

A local source-tree rerun at `04e2f5b4` completed 20,000 cases per target
(180,000 target runs) with seed `20261112` and zero failures. Its raw output and
hash-bound summary are
[protection-fuzz-2026-11-12-04e2f5b4-output.json](protection-fuzz-2026-11-12-04e2f5b4-output.json)
and
[protection-fuzz-format-aware-2026-11-12-04e2f5b4.json](protection-fuzz-format-aware-2026-11-12-04e2f5b4.json).
This is source-tree evidence; the separate wheel-backed workflow run remains
the package-installation check. The result does not close semantic-equivalence,
cross-platform fuzz, analyzer-resistance, or parity requirements.

The follow-up wheel-backed workflow on `8d6ceb6a` passed the same nine-target
campaign, with 20,000 cases per target and zero failures. The artifact is
downloaded and hash-bound in
[protection-fuzz-wheel-2026-11-12-8d6ceb6a.json](protection-fuzz-wheel-2026-11-12-8d6ceb6a.json)
and
[protection-fuzz-wheel-2026-11-12-8d6ceb6a-output.json](protection-fuzz-wheel-2026-11-12-8d6ceb6a-output.json);
the workflow run is [43132685797](https://github.com/seifreed/r2morph/actions/runs/43132685797).
It confirms the installed package path but does not close the separate
semantic-equivalence, cross-platform fuzz, resistance, or parity criteria.

The latest installed-wheel follow-up ran the same nine-target, 20,000-case
campaign on Ubuntu, macOS ARM64, and Windows: 540,000 target runs total with
zero failures. Each runner reported 428 recoverable Mach-O parser warnings.
The reports are hash-bound in
[protection-fuzz-wheel-platform-2026-11-12-df55c7a6.json](protection-fuzz-wheel-platform-2026-11-12-df55c7a6.json)
with raw reports for each runner. This closes the declared cross-platform
fuzz execution matrix only; semantic parity, analyzer resistance, and
professional adversarial resistance remain separate open criteria.

The current-main rerun at `134af4ff` is recorded in
[protection-fuzz-wheel-platform-2026-11-13-134af4ff.json](protection-fuzz-wheel-platform-2026-11-13-134af4ff.json)
and [workflow run 43331412474](https://github.com/seifreed/r2morph/actions/runs/43331412474).
It completed the same nine targets on all three runners (540,000 runs, zero
failures). This updates evidence freshness only; it does not close any of the
three open 1.0 criteria.

Commit `03984513` adds deterministic fuzzing of the VM instruction decoder. A
local Python 3.13.11 run covered ten targets with 5,000 cases each (50,000
target runs, zero failures). Its raw output and hash-bound summary are
[protection-fuzz-vm-decoder-2026-11-14-03984513-output.json](protection-fuzz-vm-decoder-2026-11-14-03984513-output.json)
and
[protection-fuzz-vm-decoder-2026-11-14-03984513.json](protection-fuzz-vm-decoder-2026-11-14-03984513.json).
The installed-wheel campaign for the same commit then passed on Ubuntu,
macOS ARM64, and Windows in
[workflow run 43527087277](https://github.com/seifreed/r2morph/actions/runs/43527087277):
150,000 target runs across three runners, zero failures, and 103 counted
recoverable Mach-O parser warnings per runner. Its per-runner reports and
hash-bound aggregate are
[protection-fuzz-vm-decoder-platform-2026-11-14-03984513.json](protection-fuzz-vm-decoder-platform-2026-11-14-03984513.json).
This verifies wheel-backed fuzz execution on the three declared runners; it
does not establish semantic equivalence, platform parity, or general
resistance.

The continuous fuzz workflow completed on the current production-code tree in
[run 43559475263](https://github.com/seifreed/r2morph/actions/runs/43559475263),
using source commit `84e1202f09bb5265c3b8f8a4f5b21dd541901bfe`. Linux,
macOS ARM64, and Windows each built and installed the wheel and ran ten fuzz
targets for 5,000 cases per target (150,000 target runs total, zero failures).
All three reports counted 103 recoverable Mach-O parser warnings. Hash-bound
reports are listed in
[protection-fuzz-wheel-platform-2026-11-14-84e1202f.json](protection-fuzz-wheel-platform-2026-11-14-84e1202f.json).
This improves fuzz coverage evidence only; it leaves semantic parity and
adversarial resistance open.

The manually dispatched continuous-fuzz workflow then passed all three
platform jobs on source commit `350c0d79` in
[run 43631586471](https://github.com/seifreed/r2morph/actions/runs/43631586471).
Linux, macOS ARM64, and Windows each built and installed the wheel and completed
5,000 cases for all ten targets: 150,000 target runs total with zero failures.
Each runner recorded 103 recoverable Mach-O parser warnings. The report files
and their SHA-256 digests are
[bound in this summary](protection-fuzz-continuous-run-2026-11-14-43631586471.json).
The fuzzed runtime and campaign inputs are unchanged through the current main
tree; later commits only published evidence and added tests. This is fuzzing
evidence, not proof of semantic equivalence or platform parity.

A local source-tree campaign at commit `1946be26` exercised the real
`CodeVirtualization` pass on fixture `elf_vm_arith_x86_64`. One function was
fully virtualized; IDA Pro 9.5 completed both sides and reported 26 additional
decompiler lines and 939 additional bytes for the protected binary. The same
run explicitly records Binary Ninja as unavailable due to license status and
Ghidra/Triton as unavailable on the host. Its raw report and hash-bound summary
are
[protection-adversarial-local-ida-2026-11-14-1946be26.json](protection-adversarial-local-ida-2026-11-14-1946be26.json)
and
[protection-adversarial-local-ida-2026-11-14-1946be26-summary.json](protection-adversarial-local-ida-2026-11-14-1946be26-summary.json).
This is one fixture and one pass; it does not close the named-analyzer matrix
or establish general resistance.

A follow-up local source-tree run at `87af8f71` evaluated all 22 declared
passes on that fixture with IDA Pro 9.5, Ghidra 12.2, and a local build of
Triton from upstream source commit `0ff0315021c416995e169334b25eb84f818caaeb`.
Only CodeVirtualization and InstructionSubstitution applied; the other 20
passes were explicit no-ops on this input. For CodeVirtualization, IDA reported
+26 decompiler lines and +939 bytes; Ghidra reported +35 lines and +607 bytes.
Triton processed the protected image with 3,861 decoded instructions, 3,850
semantically supported instructions, 29 invalid bytes, and no exhausted
instruction budget. One function was fully virtualized with no partial or
unsupported functions. Across the 198 expected pass/analyzer rows, 176
completed without errors; Binary Ninja's API explicitly rejected the local
license for all 22 passes. The raw report and its hash-bound summary are
[protection-adversarial-local-multianalyzer-2026-11-14-87af8f71.json](protection-adversarial-local-multianalyzer-2026-11-14-87af8f71.json)
and
[protection-adversarial-local-multianalyzer-2026-11-14-87af8f71-summary.json](protection-adversarial-local-multianalyzer-2026-11-14-87af8f71-summary.json).
This is still one fixture, and 20 passes did not apply; the all-analyzer and
generalized-resistance criteria remain open.

A follow-up local source-tree campaign at commit `f1fec959` measured the same
22 passes on both `elf_vm_arith_x86_64` and `elf_x86_64`. CodeVirtualization
and InstructionSubstitution applied to both samples; the other 20 passes were
no-ops on both. All 44 IDA Pro, Ghidra, Triton, angr, radare2, objdump, Unicorn,
and custom analyzer rows completed without errors. Binary Ninja's 44 rows are
explicitly unavailable because the local license was unavailable, giving 352
completed and 44 unavailable rows out of 396. Fixture hashes, per-pass states,
analyzer coverage, and the raw-report hash are recorded in the
[summary](protection-adversarial-local-multianalyzer-two-fixture-2026-11-14-f1fec959-summary.json)
and [raw report](protection-adversarial-local-multianalyzer-two-fixture-2026-11-14-f1fec959.json).
This remains a two-fixture local calibration; 20 passes did not apply, and the
all-analyzer and generalized-resistance criteria remain open.

The adversarial workflow on source commit `334f6626` completed all 32 fixture
shards. It covered 362 samples, including 200 generated fixtures, across 22
passes: 7,964 pass rows and 71,676 expected analyzer rows. It recorded 55,220
completed analyzer rows (77.04%), 16,456 unavailable rows, and zero tool
errors. Binary Ninja and IDA Pro were unavailable for all rows in that Linux
workflow; Unicorn lacked support for an instruction in 528 rows. The
CodeVirtualization pass applied to all 362 samples and virtualized 636
functions, while 14 functions were rejected for exception/unwind or SSA
liveness capability gaps. The 44.8 MB raw report is retained compressed with
hashes in
[the run summary](protection-adversarial-run-2026-11-14-43592902305.json) and
[the report archive](protection-adversarial-corpus-2026-11-14-43592902305.json.gz).

The same workflow's VM resistance smoke preserved semantic parity across 15
fixtures and 10 seeds, observed cross-fixture and seed diversity, and had all
tested tamper probes diverge. Progressive bytecode growth was supported on 6
of 15 fixtures; normalized output still had 401 above-threshold similarities
among 2,295 seed comparisons. The hash-bound reports are
[summarized here](protection-vm-resistance-run-2026-11-14-43592902305.json).
Their evidence quality is automated smoke, and human adversarial review
remains pending.

A separate local run on source commit `8ab01d2f` applied CodeVirtualization to
one fixture. IDA Pro 9.5 and Ghidra 12.2 both completed; IDA reported +1
function, +26 decompiler lines, and +939 bytes, while Ghidra reported +2
functions, +35 lines, and +607 bytes. Binary Ninja remained unavailable
because its license was unavailable, and Triton was unavailable on macOS
ARM64. The raw report and hash-bound
[summary](protection-adversarial-local-analyzer-2026-11-14-8ab01d2f-summary.json)
are retained. This adds a current local IDA/Ghidra slice but does not close the
all-analyzer or general resistance criteria.

A local all-pass run on source commit `fadc0e63` covered shard 0/32: four
repository ELF x86-64 fixtures across all 22 passes, producing 88 pass rows
and 792 expected analyzer rows. IDA Pro 9.5 and Ghidra 12.2 completed all 88
rows; the other available local analyzers completed as well, for 616 total
completions and zero tool errors. Binary Ninja and Triton were unavailable
for all 88 rows each. Ten transformations applied, with zero pass errors;
the remaining 78 no-op rows are retained rather than counted as coverage
gaps. This is a bounded local analyzer shard and leaves both all-analyzer
coverage and general resistance open. Its compressed report and manifest are
[here](protection-adversarial-local-allpasses-shard-2026-11-14-fadc0e63.json.gz)
and [here](protection-adversarial-local-allpasses-shard-2026-11-14-fadc0e63-summary.json).

A second local shard at source commit `2237bacc` adds four distinct fixtures
across the same 22 passes. The two shards now cover eight fixtures, 176 pass
rows, and 1,584 expected analyzer rows; 1,232 completed with zero tool errors.
IDA Pro and Ghidra completed all 176 rows each. Binary Ninja and Triton remain
unavailable for 176 rows each. Eighteen transformations applied and the other
158 rows are explicit no-ops. The combined manifest binds each report to its
own source commit and fixture hashes:
[summary](protection-adversarial-local-allpasses-shards-2026-11-14-2237bacc-summary.json).
This expands bounded local coverage but leaves both release criteria open.

A third shard at source commit `654dc023` adds four more distinct fixtures.
Across 12 fixtures, the local campaign records 264 pass rows and 2,376
expected analyzer rows; 1,848 completed and 528 are unavailable because
Binary Ninja lacks a local license and Triton is unavailable on macOS ARM64.
IDA Pro and Ghidra each completed all 264 rows. Twenty-four transformations
applied, 240 rows were explicit no-ops, and no pass or adapter errors were
reported. angr emitted unsupported-dirty-helper and unhooked-address warnings
during this shard; the report preserves its completed status and the warning
is recorded as a limitation. The three-shard manifest binds reports to source
commits and fixture hashes:
[summary](protection-adversarial-local-allpasses-shards-2026-11-14-654dc023-summary.json).
This evidence remains a bounded local sample and does not close analyzer
coverage, differential correctness, or resistance criteria.

The fourth local shard at source commit `14df3fb4` covers four additional
repository fixtures across the same 22 passes, adding 88 pass rows and 792
expected analyzer slots. IDA Pro completed all 88 rows; six analyzers completed
528 rows total with zero adapter or pass errors. Binary Ninja was unavailable
because its license was unavailable, Ghidra's headless executable was not
installed, and Triton was unavailable. Eight pass rows applied and the other
80 were explicit no-ops. angr emitted unsupported-dirty-helper and
unhooked-address diagnostics, which remain a limitation. The report and
hash-bound manifest are
[here](protection-adversarial-local-allpasses-shard-2026-11-14-14df3fb4.json.gz)
and
[here](protection-adversarial-local-allpasses-shard-2026-11-14-14df3fb4-summary.json).
This bounded shard adds IDA coverage but leaves the all-analyzer criterion
open.

A follow-up run of the same deterministic shard on source commit `3af283d8`
configured both IDA Pro and Ghidra headless explicitly. Across the same four
fixtures and 22 passes, it completed 616/792 analyzer rows with zero tool or
pass errors and zero missing rows. IDA Pro and Ghidra each completed all 88
rows; Binary Ninja remained unavailable because its local license was not
available, and Triton was unavailable on macOS ARM64. Eight pass rows applied
and 80 were no-ops. angr again reported unsupported dirty helpers and an
unhooked address. The bounded, hash-bound artifact is recorded in the
[shard summary](protection-adversarial-local-allpasses-shard-2026-11-14-3af283d8-summary.json)
and its compressed report. This closes the missing Ghidra evidence for this
shard only; all-analyzer coverage and generalized resistance remain open.

The complete Linux all-pass workflow run on source commit `fadc0e63` finished
successfully with all 33 jobs, including all 32 shards and the aggregate. Across
362 samples and 22 passes, it recorded 7,964/7,964 expected pass rows and
71,676 analyzer slots: 55,220 completed (77.04%), 16,456 unavailable, and zero
missing or errored tool rows. Binary Ninja and IDA Pro were unavailable for all
pass rows, while Unicorn lacked support for an instruction in 528 rows. The
CodeVirtualization pass applied to all 362 samples and virtualized 636
functions; 14 additional functions remained unsupported for exception/unwind
or SSA liveness capability gaps. The full reports are retained in the
[hash-bound run summary](protection-adversarial-run-2026-11-14-43615553431.json),
[corpus archive](protection-adversarial-corpus-2026-11-14-43615553431.json.gz),
and [maturity archive](protection-adversarial-maturity-2026-11-14-43615553431.json.gz).
The run is bounded evidence and leaves all-analyzer coverage open.

The same run's VM resistance smoke preserved semantic parity across 15 fixtures
and 10 seeds. It observed opcode assignment, handler, dispatcher, and bytecode
grammar diversity; all tested tamper probes diverged, and progressive bytecode
growth was supported on 6 fixtures. This remains automated smoke evidence, with
human adversarial review pending. Its reports and SHA-256 digests are retained
in the [VM evidence summary](protection-vm-resistance-run-2026-11-14-43615553431.json)
and linked archives. The result does not establish generalized resistance and
the release criterion remains open.

A fresh local all-pass shard on source commit `ae2bf209` covered four repository ELF fixtures across all 22 passes. The run recorded 88/88 pass rows and 792 expected analyzer slots: 704 completed, 88 unavailable, and zero tool or pass errors. IDA Pro, Ghidra, angr, radare2, objdump, Unicorn, Triton, and the custom analyzer completed all 88 slots each. Binary Ninja was unavailable for all 88 slots because its license was not available to the process. Eight pass rows applied and 80 were explicit no-ops. Fixture hashes, tool outcomes, and the raw report digest are bound in the [summary](protection-adversarial-local-allpasses-shard-2026-11-16-ae2bf209-summary.json) and its compressed [report](protection-adversarial-local-allpasses-shard-2026-11-16-ae2bf209.json.gz). This adds current-source IDA coverage on four fixtures; it does not close all-analyzer coverage or establish generalized resistance.

## Adversarial analyzer campaign — 2026-11-16 (run 43952405619)

The `Adversarial Analysis Benchmark` workflow completed all 33 jobs on source
commit `6c60d58d186fc7725465313b79ce488dee1ee0c4`. It covered 362 samples and
22 passes, observed all 7,964 expected pass rows and all 71,676 expected analyzer
rows, and reported zero missing rows or execution errors. Of the analyzer rows,
55,220 completed (77.04%) and 16,456 were unavailable: Binary Ninja was absent
for 7,964 rows, IDA Pro's `idat` executable was absent for 7,964 rows, and
Unicorn did not support the fixture instruction in 528 rows. The workflow also
reported 17 bounded evidence blockers, including three unavailable `angr`
decompiler baseline pairs.

The hash-bound [manifest](protection-adversarial-run-2026-11-16-43952405619.json)
and [compressed raw report](protection-adversarial-run-2026-11-16-43952405619.json.gz)
are covered by a regression test. The attached VM smoke artifacts are byte for
byte identical to run `43800549091`; automated smoke remains complete, but the
human adversarial review is pending and generalized resistance is unproven.
Neither the all-named-analyzers gate nor the resistance release criterion closes.

## Current-source local IDA shards — 2026-11-17

On source commit `dedfef14f00bda1e8f90bae6759c7b55899c8b3d`, local adversarial
shards 0 and 1 covered 8 distinct repository ELF x86-64 fixtures across all
22 passes: 176/176 pass rows and 1,584/1,584 analyzer slots were present, with
zero missing rows or errors. IDA Pro 9.5 completed 176/176 rows. Overall,
1,056 analyzer rows completed and 528 were unavailable (Binary Ninja, Ghidra,
and Triton, 176 each). Generated Linux fixtures were not included because the
Darwin ARM64 host lacks their Linux x86-64 toolchain. The raw reports, fixture
hashes, and exact per-shard counts are in the
[compatibility corpus record](compatibility-corpus.md#current-source-local-ida-shards),
with regression checks in
[test_published_local_ida_adversarial_shards_dedfef14.py](../tests/unit/test_published_local_ida_adversarial_shards_dedfef14.py).
This adds bounded current-source IDA coverage; the all-analyzer, cross-platform
parity, and general resistance criteria remain open.

## Current-source local Ghidra virtualization shard — 2026-11-17

On source commit `8a612589dab88d4c928ea46ab8c525c305ef9184`, the Darwin ARM64
runner measured `CodeVirtualization` on four repository ELF x86-64 fixtures.
All four pass rows and all 36 expected analyzer rows were present. Ghidra 11.4.2
completed 4/4 rows. In total, 24/36 analyzer rows completed (66.67%), eight
were unavailable (Binary Ninja and Triton), four IDA Pro rows timed out, and no
rows were missing. No generated Linux fixtures were included. Ghidra reported
five additional functions, five additional decompiler entrypoints, 74
additional decompiler lines, and 1,059 additional decompiler bytes. These
measurements are diagnostic and do not establish generalized resistance or
cross-platform parity. See the hash-bound
[summary](protection-adversarial-local-ghidra-virtualization-2026-11-17-8a612589-summary.json),
[compressed report](protection-adversarial-local-ghidra-virtualization-2026-11-17-8a612589.json.gz),
and [regression test](../tests/unit/test_published_local_ghidra_virtualization_8a612589.py).
All-analyzer, cross-platform parity, and published resistance criteria remain
open.

## Published differential workflow corpus — 2026-11-17

Workflow [44043963389](https://github.com/seifreed/r2morph/actions/runs/44043963389)
completed on source commit `8a612589dab88d4c928ea46ab8c525c305ef9184`: 360
public Linux ELF x86-64 builds, six passes, and 19,440/19,440 differential
inputs passed. It applied 713 transformations and omitted 1,447 ineligible
rows; no static-recovery measurement failed. Optional decompiler runners were
omitted, so this does not close the analyzer gate. Five platform slices
completed 76 selected smoke cases without errors or failures; the limited
selection does not establish full cross-platform parity. See the hash-bound
[summary](protection-adversarial-workflow-evidence-2026-11-17-44043963389-summary.json),
[curated raw reports](protection-adversarial-workflow-evidence-2026-11-17-44043963389.tar.gz),
and [regression test](../tests/unit/test_published_workflow_evidence_44043963389.py).
Analyzer, parity, and published resistance criteria remain open.

## Published differential workflow corpus — 2026-11-18

Workflow [44213229027](https://github.com/seifreed/r2morph/actions/runs/44213229027)
completed all 85 jobs successfully on source commit
`1cf52005310a527b86c68b4ff713ce248f1432d7`. Its artifacts report 5,540 core
differential classifications and 7,572 extended-maturity classifications with
zero failed seeds or errors; 2,450 VM-semantic tests and 1,288 composition
tests also completed without failures. Differential fuzzing covered 1,728
cases with no failures. Cross-format smoke recorded 2,146 tests, of which 290
were skipped and are not counted as passes. These CI artifacts are bounded
evidence, not a complete compatibility or resistance proof. Binary Ninja is
unavailable because no valid license is available, so the named-analyzer gate
remains open. The current-run aggregate and limits are recorded in
[the evidence summary](differential-run-2026-11-18-44213229027-summary.json).

## Current-main validation — 2026-11-18

On source commit `0491ba06a09240eee7b36241cc4d8e4b040a7a83`, the differential
workflow completed all 85 jobs. Its 10-pass core campaign recorded 10,860
classified runs with complete evidence and zero failures or errors; the
12-pass extended campaign recorded 13,032 with the same result. The continuous
fuzz workflow completed 150,000 target runs across Ubuntu, Windows, and macOS
with zero failures. The local current-source fuzz campaign separately ran
50,000 target cases on macOS ARM64 with zero failures and 106 retained Mach-O
parser warnings.

The 33-job adversarial workflow completed 362 fixtures (200 generated), 22
passes, and all 71,676 analyzer slots. It completed 55,220 (77.04%), with
16,456 explicitly unavailable, no errors, and no missing rows. Binary Ninja
and IDA Pro were unavailable for every row; Unicorn lacked support for 528
rows. Fourteen virtualization functions were reported unsupported. These are
bounded results and do not establish generalized resistance or all-analyzer
coverage. The exact counters, workflow links, artifact hashes, and limitations
are pinned in [the current-main validation manifest](current-main-validation-2026-11-18-0491ba06.json)
and its [local fuzz manifest](continuous-fuzz-local-2026-11-18-0491ba06.json).

The main CI run for this source passed 11 jobs but ended cancelled while the
four macOS jobs were in `Run cross-platform package smoke tests`; their results
remain unverified. The separate automated independent-review workflow passed
28 checks, but recorded `human_signoff: not-attested` and
`release_decision: block-vm-milestone`. All three 1.0 blockers remain open.

The next main commit, `e8f60760fc9c132269d7a0dd11b5568d1bfc5db8`, passed 11 CI
jobs, including unit/integration tests, lint, typecheck, installed-wheel, and
Windows/Linux checks. Four macOS jobs were cancelled during cross-platform
package smoke and remain unverified. Differential workflow
[`44308008537`](https://github.com/seifreed/r2morph/actions/runs/44308008537)
ran all shards but failed its aggregate because fixtures appeared in multiple
shards for the same seed; the duplicate rows had matching input and output
hashes. The root cause was size-weighted shard assignment over generated
binaries built independently by each worker. Sharding now uses sorted unique
fixture names and balances fixture counts, independent of compiled sizes. A
new workflow run is required to verify the correction. Runtime skew between
shards remains unmeasured, so all release criteria stay open.

## Current-source local all-pass analyzer shard — 2026-11-18

On source commit `9112e77fd749b9ee24b7879012a76dda15233ee8`, a Darwin ARM64
runner measured all 22 configured mutation passes across four repository ELF
x86-64 fixtures (shard 0 of 32). All 88 pass rows and 792 expected analyzer
slots were present; 528 slots completed across angr, IDA Pro, objdump, radare2,
Unicorn, and the custom analyzer, with zero pass/analyzer errors or missing
rows. Binary Ninja, Ghidra, and Triton were unavailable for all 88 rows each.
angr emitted unsupported VEX-operation and CCall diagnostics; those rows are
accounted as completed, but their decompiler metrics have this limitation. The
Linux generated-fixture corpus was not included on the macOS host. This report
is bounded analyzer-output evidence and does not establish generalized
resistance. See the hash-bound [summary](protection-adversarial-current-main-2026-11-18-9112e77f-shard-0-summary.json),
[compressed report](protection-adversarial-current-main-2026-11-18-9112e77f-shard-0.json.gz),
and [regression tests](../tests/unit/test_published_current_main_adversarial_shard_9112e77f.py).
The analyzer and published-resistance gates remain open.

On source commit `7cb29ce109d1334577b2cf20cdb2375421a55224`, a second Darwin
ARM64 shard measured four more repository ELF x86-64 fixtures and all 22 passes.
All 88 pass rows and 792 analyzer slots were present; 528 completed across
angr, IDA Pro, objdump, radare2, Unicorn, and the custom analyzer, with zero
pass/analyzer errors or missing rows. Eight passes applied. Binary Ninja,
Ghidra, and Triton were unavailable for all 88 rows each. This partial shard
does not complete the 32-shard corpus or demonstrate generalized resistance.
See its hash-bound [summary](protection-adversarial-current-main-2026-11-18-7cb29ce1-shard-1-summary.json),
[compressed report](protection-adversarial-current-main-2026-11-18-7cb29ce1-shard-1.json.gz),
and [regression test](../tests/unit/test_published_current_main_adversarial_shard_7cb29ce1.py).
Both related release gates remain open.

## Current-main handler-template diversity measurement — 2026-11-19

On production source commit `5b7b566a0a39e4012decf2010f7b9914ada84139`, a
local run of `scripts/protection_handler_clustering.py` measured 100 seeds and
255 generated interpreter handlers per seed. All opcode assignments were
unique and no single seed had duplicate normalized handlers. Across seeds,
the report found 38 exact normalized handler matches in 19 two-handler
clusters. This generator-template measurement does not execute protected
binaries, measure analyst attack cost, or establish resistance. The raw report,
hash-bound summary, and pinned regression test are
[`protection-vm-handler-diversity-local-2026-11-19-5b7b566a-100seeds.json`](protection-vm-handler-diversity-local-2026-11-19-5b7b566a-100seeds.json),
[`summary`](protection-vm-handler-diversity-local-2026-11-19-5b7b566a-100seeds-summary.json),
and
[`test_published_vm_handler_diversity_100seeds_5b7b566a.py`](../tests/unit/test_published_vm_handler_diversity_100seeds_5b7b566a.py).
The zero-collision and published-resistance criteria remain open.

## Current-main three-platform continuous fuzz run — 2026-11-19

Continuous Fuzzing workflow
[`44613330309`](https://github.com/seifreed/r2morph/actions/runs/44613330309)
passed on source commit `b561237880a5b42bd45494424fbd291ae832dfc7`. Ubuntu,
macOS 15, and Windows each ran 5,000 deterministic inputs against the same
ten parser, assembler, VM, relocation, and binary-rewriter targets: 150,000
target runs total and zero failures. All three reports recorded 101
recoverable `macho_load_commands.warning` diagnostics. The
[hash-bound summary](continuous-fuzz-2026-11-19-44613330309-summary.json),
the three compressed reports, and the
[regression contract](../tests/unit/test_published_continuous_fuzz_44613330309.py)
pin the run and its scope. This bounded harness run does not establish
arbitrary-input semantic equivalence, full platform parity, or adversarial
resistance.

## Current-source release-contract check — 2026-11-24

On source commit `492794568cc00afd8aec11630b3979014086d514`,
`scripts/check_release_contract.py` passed for `0.4.0-alpha.3`, and all 158
release-contract/readiness tests passed on Python 3.13.17/macOS arm64 with
angr 10.0.7 and Keystone 0.9.2 available. This confirms the alpha metadata and
that the one-zero gate still blocks the open analyzer, cross-platform parity,
and published-resistance criteria. It does not validate a release build, wheel,
provenance, or publication. The result and scope limits are pinned in
[`release-contract-check-local-2026-11-24-49279456.json`](release-contract-check-local-2026-11-24-49279456.json).

## Current-source local continuous fuzz — 2026-11-24

On source commit `92ff809ca8eecf9705189bb9728539365770d32b`, a macOS ARM64
host running Python 3.13.17 completed 5,000 deterministic cases for each of
the ten continuous-fuzz targets (50,000 target runs total) with zero failures.
The parser recorded 107 recoverable `macho_load_commands.warning` diagnostics.
The run covers bounded parser, assembler, VM, relocation, and binary-rewriter
inputs; it does not establish transformed-program equivalence, exhaustive fuzz
coverage, full platform parity, or adversarial resistance. Its command,
environment, source hash, report hash, and limits are pinned in the
[summary](continuous-fuzz-local-2026-11-24-92ff809c.json), the
[raw report](continuous-fuzz-local-2026-11-24-92ff809c-report.json), and the
[regression test](../tests/unit/test_published_continuous_fuzz_local_92ff809c.py).

## Current-source three-platform continuous fuzz — 2026-11-24

Continuous Fuzzing workflow
[`45460386121`](https://github.com/seifreed/r2morph/actions/runs/45460386121)
passed on source commit `92ff809ca8eecf9705189bb9728539365770d32b`. Ubuntu,
Windows, and macOS 15 each completed 5,000 deterministic inputs for all ten
parser, assembler, VM, relocation, and binary-rewriter targets (50,000 target
runs per platform; 150,000 total), with zero failures and 103 recoverable
`macho_load_commands.warning` diagnostics per platform. The source script hash,
raw report hashes, artifact IDs and ZIP digests, and limits are pinned in the
[campaign summary](continuous-fuzz-2026-11-24-45460386121-summary.json), the
three platform reports, and the
[regression test](../tests/unit/test_published_continuous_fuzz_45460386121.py).
This bounded harness does not establish semantic equivalence for arbitrary
transformed binaries, exhaustive fuzz coverage, full platform parity, or
adversarial resistance.

## Current-source three-platform continuous fuzz — 2026-11-25

Continuous Fuzzing workflow
[`45581219724`](https://github.com/seifreed/r2morph/actions/runs/45581219724)
passed on source commit `c1d7f7299e36c994aa32fb4a73fbdda7a81996c6`. Ubuntu,
macOS 15, and Windows each built and installed the wheel, then completed 5,000
cases for each of ten parser, assembler, VM, relocation, and binary-rewriter
targets: 150,000 target runs total, with zero failures and 103 recoverable
`macho_load_commands.warning` diagnostics on each platform. The commit's CI
also passed the Hypothesis property test for overlapping relocation mappings
on Ubuntu. A follow-up workflow
[`45583595035`](https://github.com/seifreed/r2morph/actions/runs/45583595035)
on source `300194fa9a4ff5cade7e32535d9137ad7ab99ffe` then passed the same two
property test items on all three runners. Its [summary](continuous-fuzz-relocation-property-2026-11-25-45583595035-summary.json)
and [regression test](../tests/unit/test_published_relocation_property_cross_platform_45583595035.py)
pin each runner result and artifact. This adds evidence for relocation mapping
only; complete pass-by-platform parity remains open.
The source script hash, report hashes, artifact IDs and ZIP digests, seed, and
limits are pinned in the [summary](continuous-fuzz-2026-11-25-45581219724-summary.json),
three platform reports, and
[regression test](../tests/unit/test_published_continuous_fuzz_45581219724.py).
This bounded campaign does not establish arbitrary transformed-program
equivalence, exhaustive fuzz coverage, full product parity, or adversarial
resistance.

## Current-source two-seed three-platform fuzz — 2026-11-25

Two successful Continuous Fuzzing runs on source commit
`83f5bdf0eab7e6a6bba875125674a68ba9fd0489` each exercised 5,000 inputs for ten
parser, assembler, VM, relocation, and rewrite targets on Ubuntu, macOS 15, and
Windows. Across seeds `20260827` and `20261125`, the campaigns recorded 300,000
target runs and zero failures. They retained 103 and 104 recoverable
`macho_load_commands.warning` diagnostics per platform, respectively. The
[hash-bound summary](continuous-fuzz-2026-11-25-83f5bdf0-summary.json) records
workflow run IDs `45713863534` and `45713965616`, platform artifact digests,
report hashes, and scope limits; the
[regression test](../tests/unit/test_published_continuous_fuzz_83f5bdf0.py)
checks the published reports. This expands bounded fuzz evidence only; it does
not establish exhaustive fuzz coverage, arbitrary transformed-program
equivalence, full platform parity, analyzer completeness, or generalized
resistance.

## Current-source local IDA analyzer sample — 2026-11-25

On source `6756d0b636ac3a64b4a96564c2671c1182f1acd2`, the local adversarial
benchmark applied `CodeVirtualization` to `elf_vm_arith_x86_64` and measured all
nine analyzer slots. IDA Pro 9.5 completed analysis and decompilation on both
files: function count changed 1→2, pseudocode changed 4→30 lines, and neither
decompilation reported errors. `angr`, `custom`, `objdump`, radare2, and Unicorn
also completed. Binary Ninja was unavailable because no valid license is
installed; Triton and Ghidra were unavailable in this environment. The sample
uses one fixture and one pass, so it does not measure generalized resistance or
close the all-analyzer or published-resistance gates. The [manifest](protection-adversarial-current-source-ida-one-fixture-2026-11-25-summary.json),
[raw report](protection-adversarial-current-source-ida-one-fixture-2026-11-25.json),
and [regression test](../tests/unit/test_published_adversarial_current_source_ida_one_fixture_2026_11_25.py)
bind its scope, hashes, and unavailable analyzers.

### Current-source IDA MCP spot check — 2026-11-25

On source `9c9177952decf745674715563fbfa8e73a92a090`,
`CodeVirtualization` applied to one function in the same ELF fixture. Unicorn
returned exit code 45 for both original and protected binaries. IDA/Hex-Rays
through the local MCP completed analysis and decompilation for both; IDA found
one function in the original and two in the protected sample. The local CLI
benchmark still reports IDA unavailable because `idat` is not installed, so
the MCP measurements are supplemental and do not fill the complete analyzer
matrix. Ghidra 12.2 headless completed both analyses and decompilations
(1→3 functions, 12→47 decompiler lines) when configured with its Homebrew
headless executable. Binary Ninja had no valid license; Triton and angr were
unavailable. The hash-bound
[summary](protection-adversarial-current-source-ida-one-fixture-2026-11-25-9c917.json),
[raw CLI report](protection-adversarial-local-current-9c917.json.gz), and
[regression test](../tests/unit/test_published_current_source_ida_one_fixture_9c917.py)
pin the source, binary hashes, outcomes, and limits. One fixture/pass does not
establish analyzer coverage or generalized resistance.

## Blocker index

### Linux timeout integration fixture — 2026-11-18

The full Ubuntu 26.04 / Python 3.12 integration run at source `812046fe`
completed with 1,313 passed, 174 skipped, and one failure:
`test_validator_timeout_path`. Ubuntu's `/bin/sleep` is a multicall executable
that selects its applet using `argv[0]`; the test had copied it under the
different names `sleep_original` and `sleep_mutated`, so both executions failed
before reaching the timeout and emitted different applet errors. The test now
keeps the `sleep` basename in separate directories and asserts both processes
actually time out. The existing Linux CI run also had a separate VM varargs ABI
failure; the same integration test passed in the full local run. Re-run CI is
required to verify the fixture correction and determine whether the VM failure
persists. Related analyzer, VM resistance, human signoff, and stable-release
gates remain open.

## Current-main Mach-O StackStrings smoke — 2026-12-02

Exact-main CI run [`46900827109`](https://github.com/seifreed/r2morph/actions/runs/46900827109)
passed on source `289b5c36e63e26099ddf1a703077fee797a44aa4`, including the
installed-wheel smoke on the Intel macOS Python 3.13 job
([job `143529778247`](https://github.com/seifreed/r2morph/actions/runs/46900827109/job/143529778247)).
That smoke runs `test_macho_x86_64_stack_strings_preserves_native_observables`
from `tests/integration/test_macho_x86_64_native.py`. This verifies the bounded
preview case on the runner; it does not close general Mach-O parity.

## Current-main repository-only analyzer shards 0–4 — 2026-11-26

The five deterministic reports cover 27 repository ELF x86-64 fixtures across
all 22 passes. Their 594 pass rows produced 5,346 analyzer rows: 4,158
completed, 1,188 unavailable, zero errors, and no missing rows. IDA Pro 9.5 and
Ghidra 12.2 each completed all 594 rows. The unavailable rows are 594 required
Triton rows and 594 optional Binary Ninja rows. Binary Ninja availability is
not a release blocker and no license is requested. These macOS ARM64 local
shards exclude the rest of the 32-shard corpus and generated Linux ELF/C++
fixtures. The required-analyzer, cross-platform parity, and published
resistance gates remain open. The [aggregate summary](protection-adversarial-local-current-main-repository-shards-00-04-2026-11-26-summary.json),
[shard 4 report](protection-adversarial-local-current-main-repository-shard-04-2026-11-26-71549123.json.gz),
[shard 4 summary](protection-adversarial-local-current-main-repository-shard-04-2026-11-26-71549123-summary.json),
and [regression test](../tests/unit/test_published_current_main_repository_shards_00_04_20261126.py)
pin the evidence and limits.

## Current-main repository-only analyzer shard 5 — 2026-11-26

Shard 5/32 measured five repository ELF x86-64 fixtures across 22 passes. Its
110 pass rows produced 990 analyzer rows: 770 completed, 220 unavailable,
zero errors, and no missing rows. IDA Pro 9.5 and Ghidra 12.2 completed all
110 rows each. Triton was unavailable for 110 required rows. Binary Ninja was
unavailable for 110 optional rows; its status remains visible in diagnostic
counts and is excluded from adversarial blocker totals. Nine pass-fixture rows
applied a transformation. This sample does not close corpus coverage,
cross-platform parity, or generalized resistance. The [hash-bound summary](protection-adversarial-local-current-main-repository-shard-05-2026-11-26-2cf345c8-summary.json),
[compressed report](protection-adversarial-local-current-main-repository-shard-05-2026-11-26-2cf345c8.json.gz),
and [regression test](../tests/unit/test_published_current_main_repository_shards_00_05_20261126.py)
pin the measurements.

## Current-main repository-only analyzer shard 6 — 2026-11-26

Shard 6/32 measured five repository ELF x86-64 fixtures across 22 passes. Its
110 pass rows produced 990 analyzer rows: 770 completed, 220 unavailable,
zero errors, and no missing rows. IDA Pro 9.5 and Ghidra 12.2 completed all
110 rows each. Triton was unavailable for 110 required rows. Binary Ninja was
unavailable for 110 optional rows; its status remains visible in diagnostic
counts and is excluded from adversarial blocker totals. Five pass-fixture rows
applied a transformation. This sample does not close corpus coverage,
cross-platform parity, or generalized resistance. The [hash-bound summary](protection-adversarial-local-current-main-repository-shard-06-2026-11-26-06e2a344-summary.json),
[compressed report](protection-adversarial-local-current-main-repository-shard-06-2026-11-26-06e2a344.json.gz),
and [regression test](../tests/unit/test_published_current_main_repository_shards_00_06_20261126.py)
pin the measurements.

The combined [shards 0–6 summary](protection-adversarial-local-current-main-repository-shards-00-06-2026-11-26-summary.json)
contains 37 fixtures and 7,326 analyzer rows: 5,698 completed, 1,628
unavailable, zero errors, and no missing rows. Binary Ninja's 814 unavailable
rows are optional; the 814 Triton rows are required. Earlier raw reports retain
their historical blocker fields; shard 5 onward excludes optional analyzer
availability from blocker totals. The analyzer, parity, and resistance gates
remain open.

## Current-main repository-only analyzer shard 2 — 2026-11-26

The local macOS ARM64 campaign for source commit `68dd840a1ef117cae24289514976cbee4d8ef8a2`
completed deterministic shard 2/32: five repository ELF x86-64 fixtures, all
22 passes, 110 pass rows, and 990 analyzer rows. 770 rows completed; 220 were
unavailable; none errored or were missing. IDA Pro 9.5 and Ghidra 12.2 completed
110/110 each. Triton remains required and unavailable (110 rows); Binary Ninja
is optional and unavailable (110 rows). This evidence improves current-source
coverage but does not close the all-analyzer or resistance release gates. See
the [summary](protection-adversarial-local-current-main-repository-shard-02-2026-11-26-68dd840-summary.json),
[compressed report](protection-adversarial-local-current-main-repository-shard-02-2026-11-26-68dd840.json.gz),
and [regression test](../tests/unit/test_published_current_main_repository_shard_02_68dd840.py).

## Current-main repository-only analyzer shard 3 — 2026-11-26

The local macOS ARM64 campaign for source commit `9ff28e1ece39824f19b8b2dd9eca60588b517c8f`
completed deterministic shard 3/32: five additional ELF x86-64 fixtures, all
22 passes, and 990 analyzer rows. 770 completed; 220 were unavailable; none
errored or were missing. IDA Pro 9.5 and Ghidra 12.2 each completed 110/110
rows. Triton remains required and unavailable (110 rows); Binary Ninja remains
optional (110 unavailable rows). The all-analyzer, cross-platform parity, and
published resistance gates remain open. See the [summary](protection-adversarial-local-current-main-repository-shard-03-2026-11-26-9ff28e1-summary.json),
[compressed report](protection-adversarial-local-current-main-repository-shard-03-2026-11-26-9ff28e1.json.gz),
and [regression test](../tests/unit/test_published_current_main_repository_shard_03_9ff28e1.py).

The combined [shards 0–3 summary](protection-adversarial-local-current-main-repository-shards-00-03-2026-11-26-summary.json)
records 22 fixtures, 4,356 analyzer rows, 3,388 completed rows, and 968
unavailable rows. All rows are accounted for without errors or omissions; IDA
Pro and Ghidra each completed all 484 rows. Only four of 32 fixture shards are
covered and the required Triton rows remain unavailable, so this does not close
the analyzer gate.

## Current-source two-seed continuous fuzz — 2026-11-25

Continuous fuzz workflow [`45718344351`](https://github.com/seifreed/r2morph/actions/runs/45718344351)
and the second-seed run [`45725093314`](https://github.com/seifreed/r2morph/actions/runs/45725093314)
both passed on source `a1e0099574190f2a9a426750b8286e5bc24ab40d`. Each tested
5,000 deterministic inputs for ten assembly, parser, rewriter, relocation, and
VM targets on Ubuntu, macOS 15, and Windows: 300,000 total target runs with
zero failures. The reports record 103 recoverable Mach-O parser warnings for
seed `20260827` and 104 for seed `20261125`. The [hash-bound summary](continuous-fuzz-2026-11-25-a1e00995-summary.json)
and six raw reports pin their content hashes and workflow artifact digests.
This evidence covers the named fuzz targets; it does not imply exhaustive
fuzzing of all formats or implementations.

The timeout fixture now uses identical generated shell scripts instead of
copies of `/bin/sleep`. Local macOS execution showed that copying the signed
system utility is terminated immediately with signal 9, which made the Linux
multicall fix fail outside Linux. The generated fixture uses the process
adapter's shebang path and exercises the actual timeout on both systems.

CI run [`44387590551`](https://github.com/seifreed/r2morph/actions/runs/44387590551)
confirmed the timeout fix, but again failed the floating-point varargs ABI test
on the native Linux runner. The same 98-case smoke passed twice locally against
both the checkout and an installed wheel in an x86-64 emulated Linux
environment; ten additional fixture runs produced the same mutated-binary hash
and exit code 73. The regression assertion now includes both program return
codes and captured outputs so the next native run exposes the mismatch. The
cause remains open; do not treat the local emulation as native-host evidence.

### Floating-point varargs virtualized-entry failure — 2026-11-19

Commit `5519152b` changed the direct-call target decoder from `eax` to `r10d`
to preserve System V `al`. That register-level invariant is still covered by a
unit test, but it did not resolve the native Linux integration failure: run
`44425946694` on Ubuntu 26.04 / Python 3.12 returned `-11` for the mutated
floating-point varargs fixture while the original returned `73`. The fixture's
stats show that the variadic callee was virtualized and the caller was skipped,
so this failure is on the virtualized variadic-entry path, not evidence about a
virtualized outgoing native call. A GCC 15 build of equivalent C source passes
in a local x86-64 emulated Debian container across 12 `PYTHONHASHSEED` values;
this does not reproduce the native runner failure and is not sufficient to
close it.

The integration assertion attempts to run GDB after a signal termination and
captures a bounded backtrace, `RIP`/`RSP`/`RAX`, and nearby instructions, with
the generated binary path redacted. GDB in the local Docker environment is
blocked from reading registers by the container's ptrace restrictions. The
exact floating-point varargs regression subsequently passed in the full
Linux/Python 3.12 integration suite in CI run
[`45586185240`](https://github.com/seifreed/r2morph/actions/runs/45586185240),
on source `c51e6426e49f9db932025f9a458a1348c37b493e`; the job log records
`test_virtualized_elf_preserves_floating_point_varargs_register_and_stack_abi`
as passed. This closes that reproduced fixture failure. General varargs/ABI
parity and the broader release gates remain open.

The cross-platform installed-wheel smoke was reproduced on macOS ARM64 from
source `d57368bd`: all 679 selected tests passed under Python 3.12.16 in 14.18
seconds and Python 3.13.18 in 13.65 seconds. In GitHub run
[`44387590551`](https://github.com/seifreed/r2morph/actions/runs/44387590551),
the four corresponding macOS jobs have remained in that step for over 30
minutes. The smoke now requests Python thread dumps after 60 seconds and bounds
its pytest subprocess to five minutes while retaining the complete test target
list. The runner-specific hang and full GitHub matrix result remain unverified.

The published `v0.4.0-alpha.3` release pipeline completed all five jobs,
including installed-wheel tests, PyPI publication, provenance attestation, and
GitHub release creation. The release contains the wheel, source archive, SBOM,
and SHA-256 checksums. The pinned run record is
[release-pipeline-2026-09-07.json](release-pipeline-2026-09-07.json), with the
[workflow run](https://github.com/seifreed/r2morph/actions/runs/34096579308)
and [published release](https://github.com/seifreed/r2morph/releases/tag/v0.4.0-alpha.3).
This verifies the alpha release path only; `one-zero-readiness.json` continues
to block stable-major publication until every 1.0 evidence criterion is complete.

## Current-source differential and compatibility campaign — 2026-11-25

Workflow [`45602419475`](https://github.com/seifreed/r2morph/actions/runs/45602419475)
passed all 86 jobs on source `9c9177952decf745674715563fbfa8e73a92a090`.
The Linux ELF x86-64 core matrix recorded 10,860 classifications across ten
passes (3,480 applied, 7,380 omitted); the extended matrix recorded 13,032
across twelve passes (3,406 applied, 9,626 omitted). All rows had complete
evidence, with zero transformation errors or semantic failures. The campaign
also passed 2,208 composition cases, 370 compatibility samples across GCC,
Clang, C/C++, five optimization levels, PIE/stripped and static/dynamic
variants, 2,220 radare2 static-recovery measurements, and 1,005 VM/QEMU
comparisons. Six bounded platform previews passed 78 cases. The
[hash-bound manifest](differential-run-2026-11-25-45602419475.json),
[compressed reports](differential-corpus-merged-45602419475.json.gz),
[extended report](extended-maturity-merged-45602419475.json.gz),
[public corpus report](public-compatibility-merged-45602419475.json.gz),
[VM report](vm-semantic-campaign-45602419475.json.gz), and
[platform summary](platform-evidence-45602419475.json) preserve the evidence.

This establishes correctness only for the measured corpora and selected
pass/platform combinations. Omitted transformations are not successful
transformations; optional decompiler runners are absent from the public corpus
workflow; 22 decompiler maturity blockers remain. Full cross-platform parity,
all-named-analyzer coverage, and generalized VM resistance remain open.

| ID | Area | Evidence |
|---|---|---|
| RB-001 | per-pass maturity | `support-matrix.json` `pass-maturity.md` |
| RB-002 | differential evidence | `compatibility-corpus.md` `differential-corpus.yml` |
| RB-003 | VM semantics | `support-matrix.json` `independent-review-packet.md` |
| RB-004 | cross-platform parity | `support-matrix.json` `pass-maturity.md` |
| RB-005 | adversarial benchmark | `compatibility-corpus.md` `adversarial-benchmark.yml` |
| RB-006 | VM resistance (non-goal) | `protection-handler-clustering.json` `protection-bytecode-grammar.json` |
| RB-007 | human VM signoff (non-goal) | `independent-review.json` `independent-review-packet.md` |

## Completed current-source differential campaign — 2026-11-25

Workflow [`45718368428`](https://github.com/seifreed/r2morph/actions/runs/45718368428)
passed all 86 jobs on source `a1e0099574190f2a9a426750b8286e5bc24ab40d`.
Its Linux ELF x86-64 core matrix classified 10,860 rows across ten passes
(3,480 applied; 7,380 omitted); the twelve-pass extended matrix classified
13,032 rows (3,406 applied; 9,626 omitted). All 23,892 rows had complete
evidence and zero errors or semantic failures. The run also passed 46
composition cases, 370 public compatibility samples across six selected passes,
2,220 radare2 recovery measurements, and 1,005 VM/QEMU comparisons over three
seeds with no divergence. Six bounded platform slices passed 81/81 cases.

The hash-bound [manifest](differential-run-2026-11-25-45718368428.json),
[core report](differential-corpus-merged-45718368428.json.gz),
[extended report](extended-maturity-merged-45718368428.json.gz),
[public-corpus report](public-compatibility-merged-45718368428.json.gz),
[VM report](vm-semantic-campaign-merged-45718368428.json.gz),
[maturity report](maturity-evidence-merged-45718368428.json.gz),
[VM contracts](vm-semantic-contracts-merged-45718368428.json.gz),
[composition JUnit](composition-differential-45718368428.xml), and
[platform summary](platform-evidence-45718368428.json) retain the measurements.
The public workflow ran radare2; optional angr, Binary Ninja, Ghidra, IDA Pro,
and Triton runners were omitted. The maturity report retains 22 decompiler
blockers. These results do not establish full pass-by-platform parity,
availability of every named analyzer, or generalized resistance; those release
gates remain open.

## PE x86 PatternSubstitution preview — 2026-12-02

`PatternSubstitution` now accepts 32-bit x86 and has one PE x86 preview cell.
The fixture mutates an `and reg, 0` idiom, validates the PE checksum, and
preserves native execution under Wine. It passed locally on Python 3.14; the
Windows differential job now requires the case and expects 24 total results.
This bounded case does not close general PE or cross-platform parity.

## ELF x86-32 DataFlowMutation experimental cell — 2026-12-03

The working tree adds one experimental ELF x86-32 support-matrix cell. Its
assembly fixture requires a liveness-guided dead-register substitution and
Unicorn preserves the emulated exit code 42. Exact-main CI run
[`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
passed this test, whose implementation remains Unicorn-only; it is not native
execution evidence. The fixture does not establish general ELF x86-32 parity,
and the cross-platform parity release criterion remains open.

## ELF x86-32 AntiDisassembly experimental cell — 2026-12-03

The working tree adds one experimental ELF x86-32 AntiDisassembly cell. The
fixture requires an injection into unreachable executable NOP padding and
preserves exit code 42 under Unicorn locally. Exact-main CI run
[`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
passed its native Linux x86-32 test. One bounded injection does not establish
general ELF x86-32 parity, and the cross-platform parity release criterion
remains open.

## ELF x86-32 ShortJumpPatching experimental cell — 2026-12-03

The working tree adds one experimental ELF x86-32 ShortJumpPatching cell. The
fixture requires an actual `jecxz` expansion and preserves the flags and exit
code 1 under Unicorn locally. Exact-main CI run
[`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
passed its native Linux x86-32 test. The bounded case does not establish
general ELF x86-32 parity, and the cross-platform parity release criterion
remains open.

## ELF x86-32 StackStrings experimental cell — 2026-12-03

The working tree adds one experimental ELF x86-32 StackStrings cell for a
direct cdecl `push`/`call` reference. The pass calculates the ELF32 load bias
from validated `PT_LOAD` headers before matching the reference; malformed or
unreadable headers fail closed. Unicorn preserves exit code 42 locally.
Exact-main CI run
[`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
passed its native Linux x86-32 test. This bounded case does not establish
general ELF x86-32 parity.

## ELF x86-32 native smoke address normalization — 2026-12-03

Exact-main CI run [`47055367166`](https://github.com/seifreed/r2morph/actions/runs/47055367166)
passed the native DataFlowMutation, AntiDisassembly, and ShortJumpPatching
fixtures. Its integration job failed the StackStrings fixture because no
reference was matched. The pass had unconditionally added the ELF load bias; an
already-relocated radare2 address is the likely cause, but the failing log did
not record the exact section address. The follow-up handles both relative and
already-relocated addresses and adds a regression unit test. The focused local
integration passed under Unicorn with radare2 6.2.6. Exact-main CI run
[`47058630623`](https://github.com/seifreed/r2morph/actions/runs/47058630623)
passed the native Linux StackStrings fixture with radare2 6.2.2. The integration
suite finished with 1585 passed, 137 skipped, and two deselected tests. This
run passed all 19 CI jobs. This bounded case does not close cross-platform
parity.

## Mach-O ARMv7 object-only NOP insertion preview — 2026-12-05

The focused local test passed for one ARMv7 Mach-O object. Radare2 does not
discover a function from this object with `aa`, so the test defines the single
fixture function explicitly before invoking the existing NOP insertion pass.
It verifies one 4-byte code mutation, unchanged file size and Mach-O header,
and successful reopen as ARMv7 Mach-O. This is object-only experimental
evidence; it makes no executable-image or runtime claim. The macOS ARM64
differential job and platform evidence aggregator require this case. Exact-main
CI run [`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
passed the structural test; this remains object-only, with no executable-image
or runtime claim. Cross-platform parity remains open.


## Historical package/runtime contract — 2027-01-02 — 6f6cca3d

A clean Git archive of source `6f6cca3dcce24991663c466868f4759f249fb48d`
was built into an sdist and a wheel derived from that sdist. A fresh non-editable
install on macOS ARM64 27.3.1 with Python 3.12.10 imported from `site-packages`
and passed 58 selected runtime/API/state contracts without skips. The stable
`basic_usage.py` and `validation_example.py` examples, the README Python block,
both API-guide Python blocks, and CLI `mutate`, `validate`, and `report` completed.
Real empty-engine runtime checks recorded `passed` and `not_run` consistently
in returned and saved reports. Both original fixture aliases remained
byte-identical. The benign native Mach-O ARM64 fixture and basic-example output
both printed `22` and exited successfully.

Wheel SHA-256: `8f30e00fb6f884e505359a26b0cb979797205ee12dcdd3760eb32d7a1ea242dd`.
Sdist SHA-256: `438a2d143c3be5ca6582cc6b313492c8c3c4c9c48d19c9e856ee3b83ee6ed5e6`.
Publication-safe verification-manifest SHA-256: `933e49488afd53bb4c2d13d23bb6b4a287d6e7bea3d26a20ecd121407cd5c66b`.
Runtime regression-test SHA-256: `4f3f41376ad173787fc61a0c4cdcedac9b1a67733b6c3dd6b1054db91ab8de29`.
Fixture SHA-256: `98ac172ab1a3ded32988b1d30a355fcdae97b4bdb1118c3071fc60dd2c870d68`.

This is installed-package evidence for the stated macOS/Python environment and
benign fixtures. It does not establish Linux package execution, general native
platform parity, representative scale, or 1.0 readiness. The beta is prepared
locally but not published; the active scale blocker remains open.


## Historical bounded platform evidence — 2027-01-02 — 6f6cca3d

The dedicated [Platform Evidence run 53315107358](https://github.com/seifreed/r2morph/actions/runs/53315107358),
attempt 1, passed the eight declared fixture-backed native, emulated, and
object-only platform groups on source `6f6cca3dcce24991663c466868f4759f249fb48d`.
The [published summary](platform-evidence-summary-53315107358.json) records
1077 cases, with zero failures, errors, or skips. Independently rebuilding it
from all eight downloaded JUnit reports with the same source's
`scripts/platform_evidence.py` produced exactly the official aggregate.

Aggregate artifact ID: `18474235276`.
Artifact ZIP SHA-256: `d0b5de42a048c85f116eebad12c224b2dd7b6db53a08c15729b4f6995bfeb0a9`,
independently verified against GitHub's artifact digest.
Published summary SHA-256: `88edb8b55c6b378790df4c3a9477fac4985133d41b39ebb4b2a3cd7392f502c2`.
The immutable regression is
[`test_published_platform_smoke_53315107358.py`](../tests/unit/test_published_platform_smoke_53315107358.py).

This completes only `bounded-eight-group-platform-smoke` for the measured
source and later evidence-only commits. It does not establish general native
platform parity, production support, or representative scale. The separate
Platform Evidence workflow does not satisfy the full differential-campaign
requirement for release publication. The active `scale_representativeness`
blocker remains open; earlier platform summaries remain historical evidence.

The local non-slow unit suite on code-equivalent evidence-only HEAD `b80329f`
also passed 7342 tests, with 3 skipped and exit status 0, on macOS ARM64 with
Python 3.12.10. Its command was
`DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib python -W error -m pytest tests/unit -m 'not slow' --no-cov -q`.
This local result is not a claim that the full candidate CI has completed.

## Historical package/runtime contract — 2027-01-02 — 247605a1

The `0.4.0b1` wheel and sdist from source
`247605a1fbb40acf5000ea2ab60cf9ced89cb183` were prepared locally. A fresh
non-editable install on macOS ARM64 27.3.1 with Python 3.12.10 imported from
`site-packages` and passed 58 selected runtime/API/state contracts with zero
failures, errors, or skips. The stable `basic_usage.py` and
`validation_example.py` examples, the README Python block, both API-guide
Python blocks, and CLI `mutate`, `validate`, and `report` completed. Real
empty-engine runtime checks recorded `passed` and `not_run`; original fixture
aliases remained byte-identical. The original and transformed benign native
Mach-O ARM64 fixture both printed `22` and exited with code 0.

Wheel SHA-256: `c8fb05e8e957cdda3d6d5184ab83cbbe63bffc797602cbd6f3d362d7739ab110`.
Sdist SHA-256: `e1b2a5f18e2f0afd3838c53ed3a63f48793e6c766fef836658ba0525a3a1b40f`.
Publication-safe verification-manifest SHA-256: `0e2b5ff184696cbb6dda52df1b4c0b1118d0e544d60b73ca9d5acb6f9ea5bc13`.
Recheck harness SHA-256: `cdff0888db0c4e298c077085a3638084b02c8a2de39e0bae08063a41000f8952`.
Runtime regression-test SHA-256: `4f3f41376ad173787fc61a0c4cdcedac9b1a67733b6c3dd6b1054db91ab8de29`.
Fixture SHA-256: `98ac172ab1a3ded32988b1d30a355fcdae97b4bdb1118c3071fc60dd2c870d68`.

This is installed-package evidence for the stated macOS/Python environment and
benign fixture. It does not establish Linux package execution, general native
platform parity, representative scale, or 1.0 readiness. The beta is prepared
locally but not published; the active scale blocker remains open. The 7342-test
local unit result above belongs to the historical `6f6cca3d` source lineage.

## Historical bounded platform evidence — 2027-01-02 — 247605a1

The dedicated [Platform Evidence run 53319001847](https://github.com/seifreed/r2morph/actions/runs/53319001847),
attempt 1, passed the eight declared fixture-backed native, emulated, and
object-only platform groups on source `247605a1fbb40acf5000ea2ab60cf9ced89cb183`.
The [published summary](platform-evidence-summary-53319001847.json) records
1077 cases, with zero failures, errors, or skips. Independently rebuilding it
from all eight downloaded JUnit reports with the same source's
`scripts/platform_evidence.py` produced exactly the official aggregate.

Aggregate artifact ID: `18474688241` (27735 bytes).
Artifact ZIP SHA-256: `35c51345312c41d7e51327a2bc98c987859eaa31272e4c8c4cef51d8e9c38ada`,
independently verified against GitHub's artifact digest.
Published summary SHA-256: `f5965effbab327b348e6884ac7c0674549b1e335006487ba1ba39710e5677d01`.
The immutable regression is
[`test_published_platform_smoke_53319001847.py`](../tests/unit/test_published_platform_smoke_53319001847.py).

This completes only `bounded-eight-group-platform-smoke` for the measured
source and later evidence-only commits. It does not establish general native
platform parity, production support, or representative scale. The separate
Platform Evidence workflow does not satisfy the full differential-campaign
requirement for release publication. The active `scale_representativeness`
blocker remains open; earlier platform summaries remain historical evidence.
The full candidate CI and release campaigns remain pending.

## Candidate package/runtime contract — 2027-01-02 — faa2fbe9

The `0.4.0b1` wheel and sdist from source
`faa2fbe9af849ea6e5f4bcca91e9760e0bdccefb` were prepared locally. A fresh
non-editable install on macOS ARM64 27.3.1 with Python 3.12.10 imported from
`site-packages` and passed 58 selected runtime/API/state contracts with zero
failures, errors, or skips. The stable `basic_usage.py` and
`validation_example.py` examples, the README Python block, both API-guide
Python blocks, and CLI `mutate`, `validate`, and `report` completed. Real
empty-engine runtime checks recorded `passed` and `not_run`; original fixture
aliases remained byte-identical. The original and transformed benign native
Mach-O ARM64 fixture both printed `22` and exited with code 0.

Wheel SHA-256: `bd837324142d3f25eeaab8509064922839965e3c22190a15c6d7a95cd783d103`.
Sdist SHA-256: `ab13284f1c053f137c4ee8a331d7b815583710baaf29695355acb63156bcc4a0`.
Publication-safe verification-manifest SHA-256: `2824eaeda6c8a33869a6f605363dc6beab0e348538408fe2ce7f15fc84c7e23a`.
Recheck harness SHA-256: `cdff0888db0c4e298c077085a3638084b02c8a2de39e0bae08063a41000f8952`.
Runtime regression-test SHA-256: `4f3f41376ad173787fc61a0c4cdcedac9b1a67733b6c3dd6b1054db91ab8de29`.
Fixture SHA-256: `98ac172ab1a3ded32988b1d30a355fcdae97b4bdb1118c3071fc60dd2c870d68`.

This is installed-package evidence for the stated macOS/Python environment and
benign fixture. It does not establish Linux package execution, general native
platform parity, representative scale, or 1.0 readiness. The beta is prepared
locally but not published; the active scale blocker remains open. Earlier
package and local unit proofs above retain their historical source bindings.

## Candidate bounded platform evidence — 2027-01-02 — faa2fbe9

The dedicated [Platform Evidence run 53322055062](https://github.com/seifreed/r2morph/actions/runs/53322055062),
attempt 1, passed the eight declared fixture-backed native, emulated, and
object-only platform groups on source `faa2fbe9af849ea6e5f4bcca91e9760e0bdccefb`.
The [published summary](platform-evidence-summary-53322055062.json) records
1077 cases, with zero failures, errors, or skips. Independently rebuilding it
from all eight downloaded JUnit reports with the same source's
`scripts/platform_evidence.py` produced exactly the official aggregate.

Aggregate artifact ID: `18476297070` (27743 bytes).
Artifact ZIP SHA-256: `dbb9e95cb67bd18b64b62267625b6315295e08a709471255cb91941bedba057f`,
independently verified against GitHub's artifact digest.
Published summary SHA-256: `f046e36eb6d3408146779bc512aa7b9d50d46caf551a54877f7bd18c421c0fe4`.
The immutable regression is
[`test_published_platform_smoke_53322055062.py`](../tests/unit/test_published_platform_smoke_53322055062.py).

This completes only `bounded-eight-group-platform-smoke` for the measured
source and later evidence-only commits. It does not establish general native
platform parity, production support, or representative scale. The separate
Platform Evidence workflow does not satisfy the full differential-campaign
requirement for release publication. The active `scale_representativeness`
blocker remains open; earlier platform summaries remain historical evidence.

## Candidate CI unit suite — 2027-01-02 — faa2fbe9

The [Unit Tests job 165133267768](https://github.com/seifreed/r2morph/actions/runs/53321966886/job/165133267768)
in CI run `53321966886` completed successfully on source
`faa2fbe9af849ea6e5f4bcca91e9760e0bdccefb`. Its Linux/Python 3.12.16 pytest
summary was `7365 passed, 2 skipped in 454.62s (0:07:34)`, recorded at
`2027-01-02T16:22:20.5717015Z`. This is a unit-suite result against the CI
checkout; the installed-wheel check is the separate macOS proof above.

At evidence collection on 2027-01-02, the full CI run `53321966886` and release
campaigns were still pending. Publication requires successful runs of
`ci.yml`, `fuzz.yml`, `differential-corpus.yml`, `adversarial-benchmark.yml`,
and `independent-review.yml` on the final publication commit.
