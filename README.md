# r2morph

r2morph applies selected, reproducible mutations to executable files and checks
the resulting binary. It uses radare2 to analyze code and can write JSON or
SARIF reports.

> **Current package candidate:** `0.4.0-beta.1` · **Python:** 3.12–3.15 ·
> **radare2:** 6.2.6. The supported baseline is Linux ELF x86-64.
> All 22 mutation passes are Tier 1 on that baseline. Other targets are
> supported only within the evidence boundaries documented in the
> [support matrix](docs/support-matrix.json) for pass, format, and architecture support.
> The Python API reports stable passes per target using the same matrix.
The ELF AArch64 `lsl x2, x2, 1` → `add x2, x2, x2` expansion profile is bounded stable for its pinned fixture. Native Linux ARM64 run [49721369749, job 153165497920](https://github.com/seifreed/r2morph/actions/runs/49721369749/job/153165497920) passed all eight expansion cases, including boundary-value and NZCV parity, exact encodings, probability-zero identity, partial-write rollback, and validator-rejection rollback.

## Install

Install Python 3.12–3.15 and [radare2 6.2.6](https://github.com/radareorg/radare2).
Then install r2morph:

```bash
python -m pip install r2morph
```

Optional analysis dependencies are available with extras such as
`r2morph[enhanced]` and `r2morph[devirtualization]`. Availability varies by
platform; for example, angr is not installed by the enhanced extra on Windows
or Intel macOS. Mach-O section metadata also has a bounded load-command
fallback when optional LIEF is unavailable.

## Quick start

Mutate an ELF executable with the stable CLI passes and write a report:

```bash
r2morph mutate input.elf -o output.elf \
  -m nop -m substitute -m register --seed 1337 --report report.json
```

Compare original and mutated behavior when you can run both binaries in a
controlled environment:

```bash
r2morph validate input.elf output.elf --corpus fixtures/dataset/runtime_corpus.json
```

The CLI also provides `report` for filtering or converting saved JSON reports:

```bash
r2morph report report.json --format sarif -o report.sarif
```

For Python usage, see the [API guide](docs/API.md). Examples configure each
mutation pass with its own options, use `EngineRunOptions`, read the dictionary
returned by `MorphEngine.run()`, and access pass records through `get_records()`.

Runtime validation runs the original and candidate in separate temporary
directories initialized from the same `working_dir`. It compares stdout and
stderr as bytes (or normalized text when configured) and records monitored
files by existence, size, and SHA-256;
the source binaries and input directory are left untouched. Results expose
`status` (`passed`, `failed`, `not_run`, or `error`) and `checks_performed`.
The Python API requires an explicit runtime validator and original binary path
when `validation_mode="runtime"` is selected.
The validation example runs the supplied executable to compare behavior; use
runtime validation only with binaries you trust.

## Pass maturity

“Stable” applies to an individual pass on the stated target, not to every
format or architecture.
Register substitution skips x86 conditional moves because they preserve the
destination when the condition is false. It also pins register families used
implicitly by `xlat`, `cmpxchg`, and loop-control instructions.
ABI result registers stay pinned when a function exits through a tail jump.
Its live-in analysis preserves inputs used by read-modify-write instructions
(including `lock`-prefixed arithmetic) and unary multiply/divide forms, so
register renaming preserves values supplied at function entry. It follows
conditional control-flow edges so inputs read only on a branch are preserved too.
The analysis recognizes x86 move and conversion destinations, including writes
from SIMD registers, when calculating function-entry inputs.
It skips substitutions for registers used in memory operands, where renaming
the address and data roles together could change the effective address.
The support matrix records a validation level for each exact pass/format/
architecture cell. Its 22 official Linux ELF x86-64 cells are
`native-validated`; other cells are conservatively `fixture-validated`, with
native and emulation limits described in the maturity contract. No cell is
`production-supported` while the 1.0 readiness gate remains blocked.
Target-tier classification checks both format and architecture; combinations
outside the declared target set, such as PE/RISC-V, remain unsupported.
Cross-platform CI evidence contracts name the required JUnit cases, including
each required parameter variant, and reject missing cases, failures, errors, or
skips.
Stable-major releases require platform evidence from the exact candidate commit.
Release assets carry checksums bound to their package version and source commit;
CI verifies them before testing and publishing the built package.
On x86, rewrites preserve every defined status-flag effect, including
operation-dependent shift flags. A replacement may define AF when the original
logical instruction leaves it undefined.
JSON reports expose target-specific Python pass maturity under
`support_matrix.stable_passes_by_target`; `support_matrix.stable_mutations`
continues to describe the five stable CLI options. The Python API list mirrors
every `supported` pass/target cell in the [support matrix](docs/support-matrix.json),
including fixture-bounded profiles on other formats and architectures. Each pass
appears once per target in the report.
Mach-O x86-64 `InstructionSubstitution` is bounded stable only for its pinned
native fixture. Intel run
[49253936750, job 151531112042](https://github.com/seifreed/r2morph/actions/runs/49253936750/job/151531112042)
passed five exact cases for O0/O2 parity, rejected-mutation rollback,
probability-zero image identity, and partial-write rollback. The rollback case
confirms that the injected write changed bytes before the transaction restored
the full image; other instructions are not claimed.
ELF ARM32/A32 `InstructionSubstitution` and `RegisterSubstitution` are
bounded stable for two independent assembly fixture profiles. Linux runs
[49383873449, job 151993174493](https://github.com/seifreed/r2morph/actions/runs/49383873449/job/151993174493)
and [49658708301, job 152951328840](https://github.com/seifreed/r2morph/actions/runs/49658708301/job/152951328840)
passed eight exact QEMU cases each, covering execution and state parity,
probability-zero identity, partial-write rollback, and validator rejection.
Register substitution compares ABI-visible state because caller-saved registers
may change by design. Native ARM execution and other rewrite rules are not
claimed.
ELF ARM32/A32 `DeadCodeInjection` is bounded stable for two pinned static
fixtures under QEMU and Unicorn. Linux CI run
[49377295637, job 151966201994](https://github.com/seifreed/r2morph/actions/runs/49377295637/job/151966201994)
passed five independent-fixture cases for full-state and execution parity,
probability-zero identity, referenced-padding rejection, and write/validation
rollback. Native ARM execution is not claimed.
PE AArch64 `APIHashing` is bounded stable for two hash-pinned PE32+ fixtures
under Unicorn. Windows CI run
[49377295637, job 151966202723](https://github.com/seifreed/r2morph/actions/runs/49377295637/job/151966202723)
passed seven exact cases for state parity, empty-list and unsafe-cave no-ops,
partial-write rollback, and validator rollback. Native Windows ARM64 execution
is not claimed.
Mach-O x86-64 `InstructionExpansion` is bounded stable for one pinned
relocatable object under Unicorn. Linux CI run
[49377295637, job 151966201994](https://github.com/seifreed/r2morph/actions/runs/49377295637/job/151966201994)
passed six exact cases, including 192 defined-flag and branch states for the
`shl eax, 1` to `add eax, eax` rewrite. Native macOS execution and linked Mach-O
images are not claimed.
Mach-O x86-64 `RegisterSubstitution` is bounded stable for its pinned native
fixture. Intel run
[49286434414, job 151642522722](https://github.com/seifreed/r2morph/actions/runs/49286434414/job/151642522722)
passed five cases for execution parity, unsafe-candidate no-op, probability-zero
image identity, partial-write rollback, and validation-rejection rollback.
Other instruction patterns are not claimed.
PE x86 `StackStrings` is bounded stable for its pinned PE32 fixture with one
literal and a 512-byte code cave. Windows x64 WoW64 run
[49246407793, job 151507750349](https://github.com/seifreed/r2morph/actions/runs/49246407793/job/151507750349)
passed five exact cases for output parity, probability-zero identity,
partial-write rollback, and validator rejection or exception rollback. Other
PE32 layouts and runtime profiles are not claimed.
PE x86-64 `StackStrings` is bounded stable for its pinned PE32+ fixture with
one literal and a 512-byte code cave. Native Windows run
[49257254703, job 151541976265](https://github.com/seifreed/r2morph/actions/runs/49257254703/job/151541976265)
passed five exact cases for execution parity, probability-zero image identity,
partial-write rollback, and validator rejection or exception. Other PE layouts
and runtime profiles are not claimed.
PE ARMNT Thumb `APIHashing` is bounded stable only for its pinned PE32 fixture
under Linux Unicorn. [CI run 49474203480, job
152302203851](https://github.com/seifreed/r2morph/actions/runs/49474203480/job/152302203851)
passed seven exact cases for imported-call parity, unsafe-cave and no-selection
no-ops, stub and call-site rollback, and validator rejection or exception.
Native Windows ARM execution and other PE32 layouts are not claimed.
PE ARMNT Thumb ConstantUnfolding is stable only for its pinned PE32 fixture
under Unicorn. The gate checks all 16 initial NZCV states, probability-zero
image identity, unsupported candidates, partial-write rollback, and validator
rejection. Native Windows ARM execution and other Thumb forms are not claimed.
Mutation probability uses the interval `[0, probability)`: probability zero is
always a full no-op, including when the random draw is exactly zero.
Mach-O `SelfModifyingCode` restores and verifies the function and decryptor cave
when enabled runtime validation rejects a mutation or raises. i386 Mach-O
`ImportObfuscation` only accepts executable `MH_EXECUTE` files; incomplete
ARM32 import metadata is treated as unverifiable and does not authorize a rewrite.
Mach-O i386 and ARM32/A32 `ImportObfuscation` are bounded stable for their pinned
synthetic import fixtures under Linux Unicorn. [CI run 49487099525, job
152346891799](https://github.com/seifreed/r2morph/actions/runs/49487099525/job/152346891799)
passed 13 exact i386 cases; [job
152346891698](https://github.com/seifreed/r2morph/actions/runs/49487099525/job/152346891698)
passed 15 exact ARM32/A32 cases. The emulated import hooks do not test dyld
binding or native Apple ARM execution.
Mach-O `SelfModifyingCode` is bounded stable for its four pinned x86-64, i386,
AArch64, and ARM32 fixtures under Linux Unicorn. CI run
[49479993773, job 152322568216](https://github.com/seifreed/r2morph/actions/runs/49479993773/job/152322568216)
passed 85 exact cases covering runtime behavior, unsafe-input rejection,
probability-zero no-ops, validation rollback, and full-file restoration after
partial writes at each of the three mutation stages. Native macOS execution and
other image layouts are not claimed.
Windows PE AArch64 BlockReordering is supported for its pinned leaf-function
profile: direct in-range branches, register-only instructions, and no unwind
metadata. Incomplete writes are restored and verified.
ELF x86-64 full control-flow flattening accepts `.eh_frame` only when parsing
succeeds and every unwind range is disjoint from the blocks and dispatcher cave
being moved. It checks an evenly spaced sample of at most 256 candidates and
continues after rejected candidates until its configured mutation limit is met.
Unreadable metadata and any overlap are rejected without writes.
Mach-O AArch64 BlockReordering is bounded stable only for its pinned native
`MH_OBJECT` fixture; the evidence does not cover executable-image mutations.
Function outlining records each relocated chunk; if validation rejects or
raises, it restores and verifies both the cave and entry bytes.
PE AArch64 CodeMobility has a fixture-bounded Unicorn profile: zero probability
is byte-identical, and validation rejection or failure restores the cave and
entry bytes. Native Windows ARM64 execution is not claimed.
PE ARMNT Thumb FunctionOutlining is bounded stable only for its pinned PE32
fixture under Unicorn. The gate checks state parity, PC-relative rejection,
probability-zero identity, partial-write rollback, and validator rejection or
exception rollback. Native Windows ARM execution and other Thumb instructions
are not claimed.
PE ARMNT Thumb CodeMobility is bounded stable for its pinned PE32 fixture under
Unicorn. The exact gate checks state parity, probability-zero image identity,
unsafe-layout rejection, and cave/entry rollback; native Windows ARM execution
is not claimed. See the [CI evidence](https://github.com/seifreed/r2morph/actions/runs/49350606964/job/151874320560).
PE x86 CodeMobility is bounded stable only for its pinned PE32 fixture with a
512-byte NOP cave. Windows run [49232922447, job 151462598816](https://github.com/seifreed/r2morph/actions/runs/49232922447/job/151462598816)
passed three exact cases: native output parity, a byte-identical probability-zero
run, and full-image rollback after a partial entry write. Arbitrary PE32 layouts
and validator callbacks are not covered.
ELF ARM32/A32 CodeMobility is bounded stable only for the pinned static
`ET_EXEC` leaf, `add r0, r0, #7; eor r1, r1, r2; bx lr`, under Unicorn. The Linux
Python 3.12 gate [151476977814 in run 49237478186](https://github.com/seifreed/r2morph/actions/runs/49237478186/job/151476977814)
passed all 14 required cases for state parity, probability-zero identity, unsafe
loader/layout rejection, and write rollback. Native ARM execution and general
ARM32 binaries are not claimed.
ELF x86-32 CodeMobility is bounded stable only for its pinned static i386
fixture. Native Linux x86-64 job
[49258658490, job 151548884131](https://github.com/seifreed/r2morph/actions/runs/49258658490/job/151548884131)
passed three exact cases for exit-code parity, probability-zero image identity,
and full-image rollback after a partial write. Other ELF32 functions are not
covered.
ELF AArch64 CodeMobility is bounded stable for its pinned static `ET_EXEC`
terminal register-only block under Unicorn. Linux run
[49457941721, job 152249790731](https://github.com/seifreed/r2morph/actions/runs/49457941721/job/152249790731)
passed six exact cases for state parity, unsupported-image rejection,
probability-zero identity, partial-write rollback, and validator rejection or
exception rollback. The [JUnit artifact](https://github.com/seifreed/r2morph/actions/runs/49457941721/artifacts/16842391403)
has SHA-256 `3b623fc79769347cae6ac6e64e92669639ace6c83a6c056400018d84d288ec7c`.
Native AArch64 execution and general ELF layouts are not claimed.
ELF ARM32/A32 CodeVirtualization is bounded stable only for its pinned static
`ET_EXEC` `MOV r0, #imm8; BX LR` leaf under Unicorn. Linux Python 3.12 run
[49252034831, job 151524843733](https://github.com/seifreed/r2morph/actions/runs/49252034831/job/151524843733)
passed eight exact cases for state parity, probability-zero image identity,
partial-write rollback, and unsafe loader/layout rejection. Native ARM
execution and other functions are not claimed.
In the bounded AArch64 and A32 CodeVirtualization profiles, a validator
exception restores the image and removes the failed mutation record.

### Tier 1: Linux ELF x86-64

| Pass | CLI option / Python API |
|---|---|
| `nop` (NOP insertion) | `-m nop` |
| `substitute` (Instruction substitution) | `-m substitute` |
| `register` (Register substitution) | `-m register` |
| `instruction-expansion` | `-m expand` |
| `block-reordering` | `-m block` |
| `dead-code-injection` | `MorphEngine.add_mutation("dead-code-injection")` |
| `control-flow-flattening` | `MorphEngine.add_mutation("control-flow-flattening")` |
| `opaque-predicates` | `MorphEngine.add_mutation("opaque-predicates")` |
| `code-virtualization` | `MorphEngine.add_mutation("code-virtualization")` |
| `anti-disassembly` | `MorphEngine.add_mutation("anti-disassembly")` |
| `data-flow-mutation` | `MorphEngine.add_mutation("data-flow-mutation")` |
| `short-jump-patching` | `MorphEngine.add_mutation("short-jump-patching")` |
| `constant-unfolding` | `MorphEngine.add_mutation("constant-unfolding")` |
| `code-mobility` | `MorphEngine.add_mutation("code-mobility")` |
| `function-outlining` | `MorphEngine.add_mutation("function-outlining")` |
| `api-hashing` | `MorphEngine.add_mutation("api-hashing")` |
| `import-obfuscation` | `MorphEngine.add_mutation("import-obfuscation")` |
| `self-modifying-code` | `MorphEngine.add_mutation("self-modifying-code")` |
| `stack-strings` | `MorphEngine.add_mutation("stack-strings")` |
| `string-obfuscation` | `MorphEngine.add_mutation("string-obfuscation")` |
| `pattern-substitution` | `MorphEngine.add_mutation("pattern-substitution")` |
| `polymorphic-engine` | `MorphEngine.add_mutation("polymorphic-engine")` |

PE AArch64 StackStrings is bounded stable for two pinned PE32+ fixtures and
their tested literal encodings under Unicorn. CI run [49367165612, job
151930173785](https://github.com/seifreed/r2morph/actions/runs/49367165612/job/151930173785)
passed ten exact cases across both fixtures. Native Windows ARM64 execution and
other PE layouts are not claimed.

### Additional stable cells

The pinned ELF x86-32 `mov reg, 1` → `xor reg, reg; inc reg` profile is
bounded stable across all six 32-bit general-purpose registers when CF is
dead. Linux CI run [49868381517, job 153671787637](https://github.com/seifreed/r2morph/actions/runs/49868381517/job/153671787637)
passed all 118 exact native InstructionSubstitution cases without failures,
errors, or skips; 30 cases cover this rewrite, live-CF preservation,
probability-zero identity, and transaction rollback. Its JUnit SHA-256 is
`0cf3f49bbce99b95837629f76e1c510bda152dff7b8ae80725a680f109d2fad5`.

The ELF x86-64 MOV-zero → XOR/SUB profile is bounded stable for its pinned
native fixture across all 15 non-RSP general-purpose registers. Linux CI run
[49866928725](https://github.com/seifreed/r2morph/actions/runs/49866928725)
passed all 240 exact cases without failures, errors, or skips, covering four
input values per register, exact rewrite bytes, live-flag no-ops,
probability-zero identity, partial-write rollback, and validator rejection.
The JUnit SHA-256 is
`b5a97df85538455779962fda03bd4d6753e93bce7335feed43df44e846aa2402`.

Evidence note: the exact 45-case Mach-O ARM32/A32 profile steps passed in [Linux run 49448401857](https://github.com/seifreed/r2morph/actions/runs/49448401857). Other steps in that broader integration job failed, so this is cell-level evidence, not a fully green CI run.

| Target | Stable pass | Evidence boundary |
|---|---|---|
| Linux ARM64 · ELF AArch64 | `block-reordering` | Native Linux ARM64 run [49113565773](https://github.com/seifreed/r2morph/actions/runs/49113565773) passed execution parity, probability-zero image identity, partial-write rollback, and validator-rejection rollback for the tested four-block fixture. |
| Linux x86-64 · ELF AArch64 (Unicorn) | `function-outlining` | Linux Python 3.12 job [151430753480 in run 49223029544](https://github.com/seifreed/r2morph/actions/runs/49223029544/job/151430753480) passed six exact cases for a pinned static `ET_EXEC` fixture: full-state parity, loader-image rejection, full-image no-op, partial-entry rollback, and validator rejection/exception rollback. Native AArch64 execution and general ELF layouts are not claimed. |
| Linux x86-64 · ELF ARM32/A32 (Unicorn) | `code-mobility` | Linux Python 3.12 job [151476977814 in run 49237478186](https://github.com/seifreed/r2morph/actions/runs/49237478186/job/151476977814) passed 14 exact cases for the pinned static `ET_EXEC` leaf: full-state parity, probability-zero identity, loader/relocation/unwind/alignment/segment-alias rejection, and write rollback. Native ARM execution and general ELF inputs are not claimed. |
| Linux ARM64 · ELF AArch64 | `substitute` | Native Linux ARM64 run [49116723548](https://github.com/seifreed/r2morph/actions/runs/49116723548) passed execution parity, probability-zero image identity, partial-write rollback, and validator-rejection rollback for the tested static fixture. |
| Windows ARM64 · PE AArch64 | `block-reordering` | Windows ARM64 run [49175271390](https://github.com/seifreed/r2morph/actions/runs/49175271390) passed eight required cases for the pinned executable: native process-result parity, full-observable emulation across five inputs, probability-zero image identity, PC-relative data rejection, and write/validation rollback. Support is limited to the tested contiguous register-only leaf profile; other PE ARM64 layouts are unverified. |
| macOS ARM64 · Mach-O AArch64 | `block-reordering` | Apple Silicon job [151423193446 in run 49220633074](https://github.com/seifreed/r2morph/actions/runs/49220633074/job/151423193446) passed nine required cases for the pinned `MH_OBJECT` fixture: full-state emulation, native linked behavior, full-image no-op, partial-write rollback, unsafe-object rejection, and non-object rejection. Other Mach-O layouts and executable-image mutations are not claimed. |
| Windows ARM64 · PE AArch64 (Unicorn) | `control-flow-flattening` | Windows Python 3.12 job [151410503100 in run 49217164060](https://github.com/seifreed/r2morph/actions/runs/49217164060/job/151410503100) passed five exact cases for the pinned NOP-sled fixture: semantic parity, full-image probability-zero no-op, partial-write rollback, validator rejection, and validator-exception rollback. This profile is emulated only; native Windows ARM64 execution and other PE layouts are not claimed. |
| PE ARMNT Thumb · Unicorn emulation | `register` | Linux job [152082934976 in run 49410080935](https://github.com/seifreed/r2morph/actions/runs/49410080935/job/152082934976) passed five exact cases for the pinned PE32 fixture: local register rewrite, probability-zero image identity, oversized-rewrite rejection, partial-write rollback, and validator-rejection rollback. Native Windows ARM execution and other Thumb functions are not claimed. |
| PE ARMNT Thumb · Unicorn emulation | `function-outlining` | Linux job [152116245642 in run 49419559737](https://github.com/seifreed/r2morph/actions/runs/49419559737/job/152116245642) passed six exact cases on the pinned PE32 fixture: state parity, PC-relative rejection, probability-zero identity, partial-write rollback, validator rejection, and validator-exception rollback. Native Windows ARM execution and other Thumb instructions are not claimed. |
| PE ARMNT Thumb · Unicorn emulation | `constant-unfolding` | Linux job [152108199957 in run 49416426325](https://github.com/seifreed/r2morph/actions/runs/49416426325/job/152108199957) passed the exact gate: all 16 initial NZCV states, probability-zero image identity, unsupported-candidate rejection, partial-write rollback, and validator rollback on the pinned PE32 fixture. Native Windows ARM execution and other Thumb forms are not claimed. |
| PE ARMNT Thumb · Unicorn emulation | `control-flow-flattening` | Linux job [152108199957 in run 49416426325](https://github.com/seifreed/r2morph/actions/runs/49416426325/job/152108199957) passed five exact cases on the pinned PE32 fixture: emulated-state parity, exact valid-suffix rewrite with no unrelated byte changes, probability-zero identity, partial-write rollback, and validator rollback. Native Windows ARM execution and other Thumb layouts are not claimed. |
| PE ARMNT Thumb · Unicorn emulation | `data-flow-mutation` | Linux Python 3.12 job [151410502942 in run 49217164060](https://github.com/seifreed/r2morph/actions/runs/49217164060/job/151410502942) passed six required cases for the pinned PE32 fixture: leaf ABI parity, wrong-machine rejection, probability-zero image identity, partial-write rollback, and validator rejection/exception rollback. Native Windows ARM execution and other Thumb functions are not claimed. |
| PE ARMNT Thumb · Unicorn emulation | `stack-strings` | Linux Python 3.12 job [151467917878 in run 49234477144](https://github.com/seifreed/r2morph/actions/runs/49234477144/job/151467917878) passed eight required cases for two pinned literal encodings, including execution parity, unsupported encoding and layout rejection, probability-zero identity, partial-write rollback, validator rejection/exception, and stack alignment. Native Windows ARM execution and other Thumb code are not claimed. |
| Windows ARM64 · PE AArch64 (Unicorn) | `pattern-substitution` | CI run [49186259811](https://github.com/seifreed/r2morph/actions/runs/49186259811) passed four cases for the pinned zero-move fixture: full-state parity over three inputs, full-image no-op, partial-write rollback, and validation-rejection rollback. This profile is emulated only; native Windows ARM64 execution and other patterns are unverified. |
| Linux x86-64 · PE ARMNT Thumb (Unicorn) | `pattern-substitution` | CI run [49207056908](https://github.com/seifreed/r2morph/actions/runs/49207056908) passed five cases for one flag-neutral rewrite: modeled flag/result parity, rejection of a flag-setting variant, probability-zero identity, partial-write rollback, and validation-rejection rollback. Native Windows ARMNT execution and other Thumb rewrites are not claimed. |
| Linux · PE ARMNT Thumb (Unicorn) | `block-reordering` | Exact-main run [49310464513](https://github.com/seifreed/r2morph/actions/runs/49310464513) passed all eight required cases for the pinned PE32 fixture: emulated-state parity, PC-relative and wrong-machine rejection, probability-zero identity, partial-write and unrecoverable-rollback handling, and validator rejection/exception rollback. Other Thumb layouts and native Windows ARM execution are not claimed. |
| Windows x86/x86-64 · PE | `opaque-predicates` | Native Windows run [49181327523](https://github.com/seifreed/r2morph/actions/runs/49181327523) passed process parity for the pinned fixture on both architectures, plus six required cases for full-image probability-zero no-op, partial-write rollback, and validation-rejection rollback. Other PE layouts and predicate patterns are unverified. |
| Windows x86/x86-64 · PE | `pattern-substitution` | Native Windows run [49184097005](https://github.com/seifreed/r2morph/actions/runs/49184097005) passed eight required cases for output/exit parity, full-image probability-zero no-op, partial-write rollback, and validation-rejection rollback on both architectures. Support is limited to the tested compiler-generated fixtures and patterns. |
| Windows x86/x86-64 · PE | `control-flow-flattening` | Native Windows run [49195792079](https://github.com/seifreed/r2morph/actions/runs/49195792079) passed positive output parity on both architectures and six required transaction cases for probability-zero no-op, partial-write rollback, and validation rollback. Support is limited to the generated compiler fixtures and tested CFG profile. |
| macOS Intel · Mach-O x86-64 | `control-flow-flattening` | CI run [49204472563](https://github.com/seifreed/r2morph/actions/runs/49204472563) passed native output parity, probability-zero no-op, partial-write rollback, and validation-rejection rollback on the pinned fixture. |
| macOS Intel · Mach-O x86-64 | `opaque-predicates` | CI run [49204472563](https://github.com/seifreed/r2morph/actions/runs/49204472563) passed native output parity, probability-zero no-op, partial-write rollback, and validation-rejection rollback on the pinned fixture. |
| macOS Intel · Mach-O x86-64 | `short-jump-patching` | CI run [49204472563](https://github.com/seifreed/r2morph/actions/runs/49204472563) passed native flag/output parity, probability-zero no-op, partial-write rollback, and validation-rejection rollback on the pinned fixture. |
| macOS Intel · Mach-O x86-64 | `function-outlining` | CI run [49204472563](https://github.com/seifreed/r2morph/actions/runs/49204472563) passed native output parity, probability-zero no-op, partial-write rollback, and validation rejection/exception rollback on the pinned fixture. |
| macOS Intel · Mach-O x86-64 | `nop` | CI run [49268999374, job 151583787423](https://github.com/seifreed/r2morph/actions/runs/49268999374/job/151583787423) passed six native cases: execution parity, byte-identical no-op, validator rejection and exception rollback, partial-write rollback, and failed-readback rollback. Support is bounded to the tested native x86-64 Mach-O fixture. |
| macOS Intel · Mach-O x86-64 | `register-substitution` | CI run [49286434414, job 151642522722](https://github.com/seifreed/r2morph/actions/runs/49286434414/job/151642522722) passed five native cases for the pinned fixture: execution parity, unsafe-candidate no-op, probability-zero image identity, partial-write rollback, and validation-rejection rollback. Other instruction patterns are not claimed. |
| macOS Intel · Mach-O x86-64 | `dead-code-injection` | [Run 49300677128, job 151692856396](https://github.com/seifreed/r2morph/actions/runs/49300677128/job/151692856396) passed six native cases for the pinned compiler-generated NOP-padding function: execution/output parity, probability-zero no-op, unsafe-padding rejection, partial-write rollback, and validator rejection/exception rollback. Other padding layouts are not claimed. |
| macOS ARM64 · Mach-O AArch64 | `import-obfuscation` | CI run [49204472563](https://github.com/seifreed/r2morph/actions/runs/49204472563) passed one native imported-call rewrite, unsafe-cave rejection, probability-zero no-op, stub/call-site rollback, and validation rejection/exception on the pinned fixture. |
| Windows x86 · PE | `data-flow-mutation` | CI run [49204472563](https://github.com/seifreed/r2morph/actions/runs/49204472563) passed native output parity, probability-zero no-op, partial-write rollback, and validation-rejection rollback on the pinned fixture. |
| Windows x86 · PE | `function-outlining` | CI run [49204472563](https://github.com/seifreed/r2morph/actions/runs/49204472563) passed native output parity, probability-zero no-op, partial-write rollback, and validation rejection/exception rollback on the pinned fixture. |
| Windows ARM64 · PE AArch64 (Unicorn) | `data-flow-mutation` | CI run [49204472563](https://github.com/seifreed/r2morph/actions/runs/49204472563) passed four emulated fixture cases for output parity, probability-zero no-op, partial-write rollback, and validation rejection. Native Windows ARM64 execution is not claimed. |
| Windows ARM64 · PE AArch64 (Unicorn) | `code-mobility` | CI run [49207056908](https://github.com/seifreed/r2morph/actions/runs/49207056908) passed five emulated fixture cases for state parity, probability-zero no-op, partial-write rollback, and validation rejection/exception. Native Windows ARM64 execution is not claimed. |
| Windows x64 · PE x86 and x86-64 | `string-obfuscation` | Native Windows run [49189048155](https://github.com/seifreed/r2morph/actions/runs/49189048155) passed eight required cases: output parity for one unreferenced string per architecture, full-image probability-zero no-op, partial-write rollback, and validation-rejection rollback. Active strings are not rewritten; the pass does not add runtime decoding. |
| Linux x86-64 · ELF x86-32 | `block-reordering` | Native Linux gate [49108353571](https://github.com/seifreed/r2morph/actions/runs/49108353571) passed execution parity, probability-zero image identity, partial-write rollback, and validator-rejection rollback for the tested i386 fixture. |
| Linux x86-64 · ELF x86-32 | `api-hashing` | CI run [49207056908](https://github.com/seifreed/r2morph/actions/runs/49207056908) passed five required cases for a real `puts@PLT` rewrite, no-op behavior, invalid-call rejection, partial-write rollback, and native process-result parity. Limited to the tested ELF32 fixture. |
| Linux x86-64 · ELF x86-32 | `import-obfuscation` | CI run [49207056908](https://github.com/seifreed/r2morph/actions/runs/49207056908) passed five required cases for real `puts@PLT` behavior, probability-zero identity, invalid-call rejection, partial-write rollback, and native process-result parity. Limited to the tested ELF32 fixture. |
| Linux x86-64 · ELF x86-32 | `string-obfuscation` | Native Linux run [49160982139](https://github.com/seifreed/r2morph/actions/runs/49160982139) passed output/exit parity, full-image probability-zero no-op, referenced-string rejection, and partial-write rollback for one unreferenced `.rodata` string in a static i386 fixture. Other layouts, active strings, and native 32-bit hosts are not covered. |
| Linux x86-64 · ELF x86-32 (Unicorn) | `code-virtualization` | Bounded stable for fixed-image static functions containing only `MOV EAX, imm32` operations and `RET`. Linux run [49231482626, job 151456858235](https://github.com/seifreed/r2morph/actions/runs/49231482626/job/151456858235) passed 15 exact cases for the pinned fixture, unsafe loader/layout rejection, and write rollback. Native i386 execution and general ELF loader support are not claimed. |
| Linux x86-64 · ELF AArch64 (Unicorn) | `code-virtualization` | Bounded stable for the pinned static `ET_EXEC` fixture. Linux run [49231482626, job 151456858139](https://github.com/seifreed/r2morph/actions/runs/49231482626/job/151456858139) passed 17 exact cases for parity, probability-zero identity, write/validation rollback, validated text bounds, and unsupported loader/layout rejection. Native AArch64 execution and general ELF loader support are not claimed. |
| macOS Intel · Mach-O x86-64 | `block-reordering` | Native run [49133405026](https://github.com/seifreed/r2morph/actions/runs/49133405026) passed four cases for the pinned `branchy` fixture: output parity, byte-identical no-op, partial-write rollback, and validator-rejection rollback. Other Mach-O functions and control-flow profiles are not covered. |
| macOS Intel · Mach-O x86-64 | `import-obfuscation` | Native run [49162786439](https://github.com/seifreed/r2morph/actions/runs/49162786439) passed seven cases for one direct `puts` call: output parity, full-image no-op, call-site and stub rollback, and validation rejection/exception handling. Other imports and call-site layouts are not covered. |
| macOS Intel · Mach-O x86-64 | `api-hashing` | The [Intel APIHashing job in run 49215843010](https://github.com/seifreed/r2morph/actions/runs/49215843010/job/151406106345) passed five required cases for one pinned direct-import fixture: native output parity, full-image no-op, partial call-site rollback, and validator rejection/exception rollback. Other imports and call-site layouts are not covered. |
| macOS Intel · Mach-O x86-64 | `anti-disassembly` | Native run [49166773963](https://github.com/seifreed/r2morph/actions/runs/49166773963) passed six cases for the pinned code-cave fixture: output parity, probability-zero image identity, validation rejection and exception rollback, partial-write rollback, and verified failure reporting when rollback cannot be confirmed. Other anti-disassembly patterns and images are not covered. |
| macOS Intel · Mach-O i386 object (Unicorn) | `anti-disassembly` | CI run [49204472563](https://github.com/seifreed/r2morph/actions/runs/49204472563) passed four required cases for emulated observables, probability-zero image identity, partial-write rollback, and validation rejection. Linked executables and native i386 execution are not claimed. |
| macOS Intel · Mach-O x86-64 | `pattern-substitution` | Native run [49192847007](https://github.com/seifreed/r2morph/actions/runs/49192847007) passed five required cases for the pinned fixture: output and carry parity, byte-identical no-op, partial-write rollback, and validation rollback. Support is limited to the tested fixture and safe rewrites. |
| macOS Intel · Mach-O i386 object · Unicorn | `pattern-substitution` | CI run [49195792079](https://github.com/seifreed/r2morph/actions/runs/49195792079) passed four required cases for one pinned object rewrite, including five-input/flag-state parity, byte-identical no-op, partial-write rollback, and validation rollback. This does not claim native i386 execution or executable-image support. |
| macOS Intel · Mach-O i386 object · Unicorn | `control-flow-flattening` | CI run [49195792079](https://github.com/seifreed/r2morph/actions/runs/49195792079) passed four cases for the pinned object fixture: function-bounded mutation, EAX/ESP/flags parity, byte-identical no-op, and write/validation rollback. Native i386 execution and general CFF coverage are not claimed. |
| macOS Intel · Mach-O i386 object · Unicorn | `constant-unfolding` | CI run [49410080935, job 152082934779](https://github.com/seifreed/r2morph/actions/runs/49410080935/job/152082934779) passed five exact cases for one `mov ecx, 0` rewrite, including four register-state parity checks, probability-zero image identity, unsafe live-flag rejection, partial-write rollback, and validation rejection. Caller-clobbered flags and native linked execution are not claimed. |
| macOS Intel · Mach-O i386 object · Unicorn | `data-flow-mutation` | CI run [49410080935, job 152082934779](https://github.com/seifreed/r2morph/actions/runs/49410080935/job/152082934779) passed five exact cases for the pinned fixture: emulated-state parity, probability-zero identity, unsupported-interrupt rejection, partial-write rollback, and validation rejection. Other object layouts and native i386 execution are not claimed. |
| macOS Intel · Mach-O i386 object · Unicorn | `opaque-predicates` | CI run [49410080935, job 152082934779](https://github.com/seifreed/r2morph/actions/runs/49410080935/job/152082934779) passed five exact cases for the pinned code cave: state parity, probability-zero identity, missing-cave rejection, partial-write rollback, and validation rejection. Native linked execution and other cave layouts are not claimed. |
| Linux x86-64 · Mach-O ARM32/A32 object · Unicorn | `opaque-predicates` | Bounded stable for the pinned A32 object. [Linux CI run 49448401857, job 152215798727](https://github.com/seifreed/r2morph/actions/runs/49448401857/job/152215798727) passed its exact cases within the 45-case gate: modeled state parity, unsupported-entry rejection, probability-zero identity, and transaction rollback. Linked execution and other code caves are not claimed. |
| Linux x86-64 · Mach-O ARM32/A32 object · Unicorn | `control-flow-flattening` | Bounded stable for the pinned A32 object. [Linux CI run 49448401857, job 152215798727](https://github.com/seifreed/r2morph/actions/runs/49448401857/job/152215798727) passed its exact cases within the 45-case gate: state parity, non-NOP rejection, probability-zero identity, and transaction rollback. Linked execution and other CFGs are not claimed. |
| Linux x86-64 · Mach-O ARM32/A32 object · Unicorn | `data-flow-mutation` | Bounded stable for one pinned A32 leaf. [Linux CI run 49448401857, job 152215798727](https://github.com/seifreed/r2morph/actions/runs/49448401857/job/152215798727) passed its exact cases within the 45-case gate: ABI parity, unsupported-format/instruction rejection, probability-zero identity, and transaction rollback. Other functions and linked execution are not claimed. |
| Linux x86-64 · Mach-O ARM32/A32 object · Unicorn | `anti-disassembly` | Bounded stable for the pinned A32 object. [Linux CI run 49448401857, job 152215798727](https://github.com/seifreed/r2morph/actions/runs/49448401857/job/152215798727) passed its exact cases within the 45-case gate: state parity, unsupported-byte/xref/type rejection, probability-zero identity, and transaction rollback. Other layouts and linked execution are not claimed. |
| Linux x86-64 · Mach-O ARM32/A32 object · Unicorn | `pattern-substitution` | Bounded stable for one pinned A32 rewrite. [Linux CI run 49448401857, job 152215798727](https://github.com/seifreed/r2morph/actions/runs/49448401857/job/152215798727) passed its exact cases within the 45-case gate: NZCV parity, flag-setting rejection, probability-zero identity, and transaction rollback. Other patterns and native ARM execution are not claimed. |
| Linux x86-64 · Mach-O ARM32/A32 preload image · Unicorn | `stack-strings` | Bounded stable for one pinned preload image and two tested encodings. [Linux CI run 49448401857, job 152215798727](https://github.com/seifreed/r2morph/actions/runs/49448401857/job/152215798727) passed its exact cases within the 45-case gate, including unsupported encoding/layout rejection, probability-zero identity, and transaction rollback. Other layouts and native ARM execution are not claimed. |
| PE ARMNT Thumb · Unicorn emulation | `anti-disassembly` | CI run [49410080935, job 152082934976](https://github.com/seifreed/r2morph/actions/runs/49410080935/job/152082934976) passed six exact cases for the pinned PE32 fixture: emulated-state parity, non-NOP and referenced-decoy rejection, probability-zero identity, partial-write rollback, and validation rejection. Native Windows ARM execution and other Thumb layouts are not claimed. |
| Linux x86-64 · ELF x86-32 | `pattern-substitution` | Native Linux run [49123435129](https://github.com/seifreed/r2morph/actions/runs/49123435129) passed execution parity, full-image probability-zero no-op, partial-write rollback, and validation-rejection rollback for the tested fixture. |
| Linux · ELF AArch64 (Unicorn) | `pattern-substitution` | Bounded stable for the pinned zero-register rewrite. [Linux CI run 49442384077, job 152196012960](https://github.com/seifreed/r2morph/actions/runs/49442384077/job/152196012960) passed five exact cases for output parity, probability-zero identity, partial-write rollback, and validator rejection/exception rollback. Native AArch64 execution and other patterns are not claimed. |
| Linux · ELF AArch64 (Unicorn) | `stack-strings` | Bounded stable for one pinned string-reference fixture. [Linux CI run 49444375718, job 152202626805](https://github.com/seifreed/r2morph/actions/runs/49444375718/job/152202626805) passed eight exact cases: two encoding/parity paths, two unsupported-mode rejections, probability-zero identity, partial-write rollback, and validator rejection/exception rollback. Native AArch64 execution and other reference layouts are not claimed. |
| Linux x86-64 · ELF x86-32 | `data-flow-mutation` | Native Linux run [49124444147](https://github.com/seifreed/r2morph/actions/runs/49124444147) passed execution parity, full-image probability-zero no-op, partial-write rollback, and validation-rejection rollback for the tested fixture. |
| Linux x86-64 · ELF AArch64 · Unicorn emulation | `data-flow-mutation` | Run [49307893901, job 151720893405](https://github.com/seifreed/r2morph/actions/runs/49307893901/job/151720893405) passed five exact cases for the pinned `mov x9, x0; add x0, x0, #7; ret` fixture: 15 input/flag states, branch/memory rejection, full-image no-op, partial-write rollback, and validator rejection/exception rollback. Native AArch64 execution and other instruction patterns are not claimed. |
| Linux x86-64 · ELF x86-32 | `control-flow-flattening` | Native Linux run [49125265939](https://github.com/seifreed/r2morph/actions/runs/49125265939) passed execution parity, full-image probability-zero no-op, partial-write rollback, and validation-rejection rollback for the tested NOP-sled fixture. |
| ELF ARM32/A32 · Unicorn emulation | `api-hashing` | Linux run [49130369992](https://github.com/seifreed/r2morph/actions/runs/49130369992) uploaded 22 passing JUnit cases for the pinned `ET_EXEC` fixture, covering `puts`/`write` call and argument parity, unsupported PIE/relocation no-writes, and partial-write and validation rollback. The pass now verifies that each decoded A32 PLT stub targets its exact `R_ARM_JUMP_SLOT` entry and rejects mismatches before writing. No native ARM runtime or dynamic export resolution is claimed. |
| Linux x86-64 · ELF AArch64 (Unicorn) | `api-hashing` | CI run [49207056908](https://github.com/seifreed/r2morph/actions/runs/49207056908) passed 12 required cases for the pinned `ET_EXEC` PLT fixture, including parity, no-op behavior, layout/relocation rejection, partial-write rollback, validator rejection/exception, and unverifiable rollback detection. Native ARM64 execution is not claimed. |
| ELF ARM32/A32 · Unicorn emulation | `block-reordering` | Linux run [49147805561](https://github.com/seifreed/r2morph/actions/runs/49147805561) passed 11 required JUnit cases from eight test selectors, covering full-state parity, byte-identical no-op, unsafe-image rejection, write/readback rollback, unrecoverable rollback reporting, and validation rejection on the pinned static `ET_EXEC` leaf fixture. This bounded profile is supported; native ARM execution and general ELF loader coverage are not claimed. |
| ELF ARM32/A32 · Unicorn emulation | `anti-disassembly` | Linux run [49152733580](https://github.com/seifreed/r2morph/actions/runs/49152733580) passed 16 required JUnit cases for the pinned static `ET_EXEC` branch-over-RET fixture, including zero-probability identity, unsafe entry/bytes/xrefs/loader rejection, and write/validation rollback. Native ARM execution and Thumb are not claimed. |
| ELF ARM32/A32 · Unicorn emulation | `import-obfuscation` | Linux run [49152733580](https://github.com/seifreed/r2morph/actions/runs/49152733580) passed 10 required JUnit cases for a pinned `ET_EXEC` PLT-call fixture, including observed argument parity (`7`, `8`), no-op, unsafe-layout rejection, and stub/call-site rollback. Native loader resolution and native ARM execution are not claimed. |
| ELF ARM32/A32 · Unicorn emulation | `stack-strings` | Linux run [49152733580](https://github.com/seifreed/r2morph/actions/runs/49152733580) passed 17 required JUnit cases for fixed little-endian A32 literal-pool `r0`/`BL` calls, including state parity, probability-zero identity, unsafe-input rejection, and install/validation rollback. Native ARM execution is not claimed. |
| ELF ARM32/A32 · Unicorn emulation | `self-modifying-code` | Bounded stable for the pinned static `ET_EXEC` A32 fixture: Unicorn checks decryption, RW→RX page permissions, cache flush, return/register/SP/CPSR parity, plus no-op and rollback/rejection behavior. Native ARM execution and general ELF loader coverage are not claimed. |
| ELF ARM32/A32 · Unicorn emulation | `function-outlining` | Bounded stable for the pinned static `ET_EXEC` A32 fixture: checks all modeled registers, SP, LR, PC, CPSR, and stack over 80 input/flag combinations, plus probability-zero identity, unsafe-layout/xref/cave rejection, and write rollback. Native ARM execution and general ELF support are not claimed. |
| ELF ARM32/A32 · Unicorn emulation | `pattern-substitution` | Bounded stable for the pinned ELF32 ARM A32 object fixture and one zero-move rewrite. Checks all NZCV states, exact changed bytes, rejection of flag-setting variants, forced-draw probability-zero identity, and partial-write rollback. General instruction-pattern or native ARM support is not claimed. |
| Linux x86-64 · QEMU user-mode · ELF ARM32/A32 | `nop` | Bounded stable for a pinned static A32 fixture. Four required cases check QEMU execution parity, exact instruction bytes and modeled state, probability-zero and unsafe-candidate no-ops, and partial-write rollback. Native ARM execution and other NOP forms are not claimed. |
| Linux x86-64 · QEMU user-mode · ELF ARM32 | `string-obfuscation` | Bounded stable for one unreferenced `.rodata` string in a pinned static ELF fixture. Four required cases check QEMU execution parity, probability-zero image identity, referenced-string rejection, and partial-write rollback. Active strings and native ARM execution are not claimed. |
| PE ARMNT Thumb · Unicorn emulation | `nop` | Bounded stable for the pinned PE32 fixture and one self-move rewrite. Checks full modeled state over all 16 NZCV values, exact image/layout preservation, probability-zero identity, validation rejection, and partial-write rollback. Native Windows ARM execution and other Thumb rewrites are not claimed. |
| Linux x86-64 · ELF AArch64 · Unicorn emulation | `anti-disassembly` | Run [49133405026](https://github.com/seifreed/r2morph/actions/runs/49133405026) passed seven JUnit cases for the pinned branch-over-RET fixture: full-state parity over 64 input/flag states, byte-identical no-op, unsupported-byte and xref rejection, and partial-write, validator-rejection, and validator-exception rollback. Native AArch64 execution is not claimed. |
| Linux x86-64 · ELF AArch64 · Unicorn emulation | `import-obfuscation` | Run [49136138010](https://github.com/seifreed/r2morph/actions/runs/49136138010) passed all nine JUnit cases for a fixed-address `ET_EXEC` fixture: PLT-call parity, byte-identical no-op, layout/relocation rejection, and stub/call-site rollback. Unicorn intercepts the PLT; native loader resolution is not claimed. |
| Windows ARM64 · PE AArch64 | `nop` | Native Windows run [49025121094](https://github.com/seifreed/r2morph/actions/runs/49025121094) passed both hash-pinned fixtures and the write-safety cases. |
| Windows ARM64 · PE AArch64 | `register` | Native Windows ARM64 run [49045701395](https://github.com/seifreed/r2morph/actions/runs/49045701395) passed two executable fixtures, 48 caller-state/flag combinations, zero probability, call-containing function rejection, validator rollback, and partial-write rollback. The bounded profile skips functions with calls. |
| Windows ARM64 · PE AArch64 | `instruction-expansion` | Native Windows ARM64 run [49169839580](https://github.com/seifreed/r2morph/actions/runs/49169839580) passed output parity for the pinned `lsl w3, w3, 1` → `add w3, w3, w3` rewrite, probability-zero image identity, validation-rejection rollback, and partial-write rollback. Other instruction expansions are not covered. |
| Windows ARM64 · PE AArch64 | `dead-code-injection` | Native Windows ARM64 run [49169839580](https://github.com/seifreed/r2morph/actions/runs/49169839580) passed output parity for replacing one pinned NOP with `mov x11, x11`, probability-zero image identity, validation-rejection rollback, and partial-write rollback. Other padding layouts and replacements are not covered. |
| Windows x64 (WoW64) · PE x86 | `api-hashing` | Native Windows run [49045701395](https://github.com/seifreed/r2morph/actions/runs/49045701395) passed verified direct-IAT fallback execution for `GetCurrentProcessId`, full-image no-op, and partial-write rollback. Other PE x86 resolver paths remain unverified. |
| Windows x64 (WoW64) · PE x86 | `nop` | Native Windows run [49027169506](https://github.com/seifreed/r2morph/actions/runs/49027169506) passed both optimization fixtures, probability-zero, and rollback cases. |
| Windows x64 (WoW64) · PE x86 | `anti-disassembly` | Native Windows run [49050422997](https://github.com/seifreed/r2morph/actions/runs/49050422997) passed execution parity, probability-zero no-op, and validation-rejection rollback. |
| Windows x64 (WoW64) · PE x86 | `substitute` | Native Windows run [49055810266](https://github.com/seifreed/r2morph/actions/runs/49055810266) passed carry-sensitive output parity, probability-zero, validation rejection, and partial-write rollback. |
| Windows x64 (WoW64) · PE x86 | `register` | Native Windows run [49055810266](https://github.com/seifreed/r2morph/actions/runs/49055810266) passed carry-branch parity, probability-zero, validation rejection, and partial-write rollback for the tested ECX-to-EDX profile. |
| Windows x64 (WoW64) · PE x86 | `instruction-expansion` | Native Windows run [49055810266](https://github.com/seifreed/r2morph/actions/runs/49055810266) passed output parity, probability-zero, validation rejection, and partial-write rollback for `shl eax, 1` → `add eax, eax`. |
| Windows x64 · PE x86-64 | `nop` | Native Windows run [49029982170](https://github.com/seifreed/r2morph/actions/runs/49029982170) passed six execution, integrity, no-op, and rollback cases for bounded self-moves. |
| Windows x64 · PE x86-64 | `block-reordering` | Native Windows run [49058098389](https://github.com/seifreed/r2morph/actions/runs/49058098389) passed nine-input output parity, probability-zero byte no-op, partial-write rollback, and write-exception rollback. |
| Windows x64 · PE x86-64 | `constant-unfolding` | Native Windows run [49060102732](https://github.com/seifreed/r2morph/actions/runs/49060102732) passed seven-value output parity, probability-zero byte no-op, partial-write rollback, and PE integrity for a zero-immediate rewrite in one function. |
| Windows x64 (WoW64) · PE x86 | `constant-unfolding` | Native Windows run [49061089537](https://github.com/seifreed/r2morph/actions/runs/49061089537) passed seven-value output parity, probability-zero byte no-op, and partial-write rollback for a zero-immediate rewrite in one function. |
| Windows ARM64 · PE AArch64 | `constant-unfolding` | Native Windows ARM64 run [49071543735](https://github.com/seifreed/r2morph/actions/runs/49071543735) passed five-value parity, full-image no-op, partial-write rollback, and validator-rejection rollback. |
| Windows ARM64 · PE AArch64 | `string-obfuscation` | Native Windows ARM64 run [49080980533](https://github.com/seifreed/r2morph/actions/runs/49080980533) passed output parity, full-image zero-probability no-op, partial-write rollback, and validator rejection for its pinned fixture. |
| Windows ARM64 · PE AArch64 | `opaque-predicates` | Native Windows ARM64 run [49117694656](https://github.com/seifreed/r2morph/actions/runs/49117694656) passed the bounded process-parity case plus emulated full-state, zero-probability, and rollback checks for its pinned fixture. |
| Windows ARM64 · PE AArch64 | `anti-disassembly` | Native Windows ARM64 run [49117694656](https://github.com/seifreed/r2morph/actions/runs/49117694656) passed the bounded process-parity case plus emulated full-state, zero-probability, and rollback checks for its pinned fixture. |
| Windows x64 (WoW64) · PE x86 | `import-obfuscation` | Native Windows gates in run [49081934069](https://github.com/seifreed/r2morph/actions/runs/49081934069) passed output parity, full-image probability-zero no-op, and partial call-site rollback for the pinned fixture. |
| Windows x64 · PE x86-64 | `import-obfuscation` | Native Windows gates in run [49081934069](https://github.com/seifreed/r2morph/actions/runs/49081934069) passed output parity, full-image probability-zero no-op, and partial call-site rollback for the pinned fixture. |
| Windows x64 (WoW64) · PE x86 | `self-modifying-code` | Native Windows gates in run [49081934069](https://github.com/seifreed/r2morph/actions/runs/49081934069) passed result parity, zero-probability byte identity, and full-image rollback after a partial write for the fixed fixture. |
| Windows x64 · PE x86-64 | `self-modifying-code` | Native Windows gates in run [49085261933](https://github.com/seifreed/r2morph/actions/runs/49085261933) passed result parity, zero-probability byte identity, and full-image rollback after a partial write for the fixed fixture. |
| Linux x86-64 compatibility · ELF i386 | `self-modifying-code` | Native Linux compatibility-mode gate in run [49087787656](https://github.com/seifreed/r2morph/actions/runs/49087787656) passed execution parity, a probability-zero full-image no-op, and full-image rollback after a partial write for the fixed fixture. |
| Linux x86-64 compatibility · ELF i386 | `anti-disassembly` | Native Linux run [49120583269](https://github.com/seifreed/r2morph/actions/runs/49120583269) passed the pinned fixture's execution parity, probability-zero image identity, partial-write rollback, and validator-rejection rollback cases. |
| Linux x86-64 compatibility · ELF i386 | `opaque-predicates` | Native Linux run [49122160407](https://github.com/seifreed/r2morph/actions/runs/49122160407) passed the pinned fixture's execution parity, probability-zero image identity, partial-write rollback, and validator-rejection rollback cases. |
| Linux x86-64 compatibility · ELF i386 | `function-outlining` | Native Linux job [151616087901 in run 49277991511](https://github.com/seifreed/r2morph/actions/runs/49277991511/job/151616087901) passed five exact cases for the pinned fixture: execution parity, full-image probability-zero no-op, partial-write rollback, and validator rejection/exception rollback. Other ELF32 layouts and native i386 execution are not claimed. |
| Linux ARM64 · ELF AArch64 | `self-modifying-code` | Native Linux ARM64 run [49094627048](https://github.com/seifreed/r2morph/actions/runs/49094627048) passed native execution/syscall parity, probability-zero full-image identity, and full-image rollback after a partial write for the pinned static fixture. |
| Windows x64 · PE x86-64 | `dead-code-injection` | Native Windows run [49061089537](https://github.com/seifreed/r2morph/actions/runs/49061089537) passed padding replacement/output parity, probability-zero no-op, and partial-write rollback with the fixture scoped to `transform`. |
| Windows x64 · PE x86-64 | `short-jump-patching` | Native Windows run [49061941681](https://github.com/seifreed/r2morph/actions/runs/49061941681) passed live-flag parity, full-image probability-zero no-op, and partial-write rollback. |
| Windows x64 (WoW64) · PE x86 | `short-jump-patching` | Native Windows run [49061941681](https://github.com/seifreed/r2morph/actions/runs/49061941681) passed live-flag parity, full-image probability-zero no-op, and partial-write rollback. |
| Windows x64 (WoW64) · PE x86 | `block-reordering` | Native Windows run [49058746977](https://github.com/seifreed/r2morph/actions/runs/49058746977) passed nine-input output parity, probability-zero byte no-op, partial-write rollback, and write-exception rollback for the tested fixed-image profile. |
| Windows x64 (WoW64) · PE x86 | `dead-code-injection` | Native Windows run [49060102732](https://github.com/seifreed/r2morph/actions/runs/49060102732) passed padding replacement/output parity, probability-zero no-op, and partial-write rollback. |
| Windows x64 · PE x86-64 | `api-hashing` | Native Windows run [49045701395](https://github.com/seifreed/r2morph/actions/runs/49045701395) passed eight resolver and execution cases, including all five hash algorithms, a five-argument direct export, forwarder fallback, and import-thunk parity. The boundary is PE executables with verified call sites and import thunks; DLLs fail closed. |
| Windows x64 · PE x86-64 | `polymorphic-engine` | Native Windows job [151616087533 in run 49277991511](https://github.com/seifreed/r2morph/actions/runs/49277991511/job/151616087533) passed four exact cases for the substitution-only profile: execution parity, disabled-stage image identity, child rejection, and partial-write rollback. Other stage combinations are outside this verified profile. |
| Windows x64 · PE x86-64 | `substitute` | Native Windows cases in run [49045701395](https://github.com/seifreed/r2morph/actions/runs/49045701395) passed live-carry and optimized-output checks, probability-zero no-op, validation rollback, and partial-write rollback. |
| Windows x64 · PE x86-64 | `register` | Native Windows cases in run [49045701395](https://github.com/seifreed/r2morph/actions/runs/49045701395) passed live-flags and optimized-output checks, probability-zero no-op, validation rollback, and write-failure rollback. |
| Windows x64 · PE x86-64 | `instruction-expansion` | Native Windows run [49055810266](https://github.com/seifreed/r2morph/actions/runs/49055810266) passed output parity, probability-zero, validation rejection, and partial-write rollback for `shl eax, 1` → `add eax, eax`. |
| Windows ARM64 · PE AArch64 | `substitute` | Native Windows ARM64 run [49071543735](https://github.com/seifreed/r2morph/actions/runs/49071543735) passed native parity, image no-op, validator-rejection rollback, and partial-write rollback. |
| macOS ARM64 · Mach-O AArch64 | `nop` | Native Apple Silicon run [49072560878](https://github.com/seifreed/r2morph/actions/runs/49072560878) passed output parity, probability-zero no-op, partial-write rollback, and validator-rejection rollback. |
| macOS ARM64 · Mach-O AArch64 | `constant-unfolding` | Native Apple Silicon run [49072560878](https://github.com/seifreed/r2morph/actions/runs/49072560878) passed multi-input parity, probability-zero no-op, partial-write rollback, and validator-rejection rollback. |
| macOS ARM64 · Mach-O AArch64 | `anti-disassembly` | Native Apple Silicon run [49072560878](https://github.com/seifreed/r2morph/actions/runs/49072560878) passed output parity, probability-zero no-op, partial-write rollback, and validator-rejection rollback. |
| Windows x64 · PE x86-64 | `data-flow-mutation` | Native Windows cases in run [49045701395](https://github.com/seifreed/r2morph/actions/runs/49045701395) passed dead-register output parity, probability-zero no-op, and partial-write rollback. |
| Windows x64 · PE x86-64 | `code-mobility` | Native Windows cases in run [49045701395](https://github.com/seifreed/r2morph/actions/runs/49045701395) passed observable parity, probability-zero no-op, and partial-write rollback. |
| Windows x64 · PE x86-64 | `function-outlining` | Native Windows cases in run [49045701395](https://github.com/seifreed/r2morph/actions/runs/49045701395) passed observable parity, probability-zero no-op, and partial-write rollback. |
| Windows x64 · PE x86-64 | `anti-disassembly` | Native Windows run [49050422997](https://github.com/seifreed/r2morph/actions/runs/49050422997) passed execution parity, probability-zero no-op, and validation-rejection rollback. |
| Linux x86 compatibility · ELF x86 | `nop` | Native Linux x86-64 run [49029982170](https://github.com/seifreed/r2morph/actions/runs/49029982170) passed 10 i386 execution, instruction-safety, no-op, and rollback cases without QEMU. |
| Linux ARM64 · ELF AArch64 | `nop` | Native ARM64 Linux run [49029982170](https://github.com/seifreed/r2morph/actions/runs/49029982170) passed five execution, unsafe-branch, no-op, and rollback cases. |
| Linux ARM64 · ELF AArch64 | `register` | Native Linux ARM64 run [49035814109](https://github.com/seifreed/r2morph/actions/runs/49035814109) passed five register-substitution cases. Stable support is limited to leaf functions with liveness-proven substitutions; functions containing calls are skipped. |
| Linux x86 compatibility · ELF x86 | `short-jump-patching` | Native Linux x86-64 run [49064772883](https://github.com/seifreed/r2morph/actions/runs/49064772883) passed branch/flag parity, full-image probability-zero no-op, and partial-write rollback on i386. |
| Linux x86 compatibility · ELF x86 | `dead-code-injection` | Native Linux x86-64 run [49065933833](https://github.com/seifreed/r2morph/actions/runs/49065933833) passed execution parity, full-image probability-zero no-op, and partial-write rollback on i386. |
| Linux x86 compatibility · ELF x86 | `register` | Native Linux x86-64 run [49067057486](https://github.com/seifreed/r2morph/actions/runs/49067057486) passed i386 execution parity, full-image probability-zero no-op, and verified partial-write rollback. |
| Linux x86 compatibility · ELF x86 | `constant-unfolding` | Native Linux run [49070732484](https://github.com/seifreed/r2morph/actions/runs/49070732484) passed four exact cases: four input values, full-image no-op, partial-write rollback, and validator-rejection rollback. |
| Linux ARM64 · ELF AArch64 | `constant-unfolding` | Native Linux ARM64 run [49070732484](https://github.com/seifreed/r2morph/actions/runs/49070732484) passed four exact cases: five input values, full-image no-op, partial-write rollback, and validator-rejection rollback. |
| Linux · ELF ARM32/A32 | `constant-unfolding` | Bounded stable for the pinned static A32 fixture. [Linux CI run 49439242801, job 152186552079](https://github.com/seifreed/r2morph/actions/runs/49439242801/job/152186552079) passed six exact cases: emulated exit-code parity, full register/stack/PC/NZCV parity across all 16 initial flag states, probability-zero identity, and rollback after partial writes or validator rejection/exception. Other ELF ARM32 layouts and native ARM execution are not claimed. |
| Linux · ELF AArch64 (Unicorn) | `control-flow-flattening` | Bounded stable for the pinned NOP-sled CFG. [Linux CI run 49441196369, job 152191470068](https://github.com/seifreed/r2morph/actions/runs/49441196369/job/152191470068) passed five exact cases for output parity, probability-zero identity, partial-write rollback, and validator rejection/exception rollback. Native AArch64 execution and other CFGs are not claimed. |
| Windows ARM64 · PE AArch64 | `short-jump-patching` | [CI run 49289024758, job 151654427848](https://github.com/seifreed/r2morph/actions/runs/49289024758/job/151654427848) passed the required 61-case native PE ARM64 gate, including four branch inputs and the no-op/rollback checks. Support is limited to the pinned fixture and CBZ/CBNZ/TBZ/TBNZ rewrites with adjacent NOP slack. |
| Linux · PE AArch64 (Unicorn) | `function-outlining` | [Run 49289024758, job 151654428208](https://github.com/seifreed/r2morph/actions/runs/49289024758/job/151654428208) passed eight required cases for the pinned PE32+ fixture: modeled state parity, rejection of relocations/unwind/interior references, probability-zero identity, partial-write rollback, and validator rejection/exception rollback. Native Windows ARM64 execution is not claimed. |
| Linux · Mach-O AArch64 MH_OBJECT (Unicorn) | `function-outlining` | [Run 49289024758, job 151654428208](https://github.com/seifreed/r2morph/actions/runs/49289024758/job/151654428208) passed eight required cases for the pinned object fixture: modeled state parity, rejection of relocations/unwind/referenced caves, probability-zero identity, partial-write rollback, and validator rejection/exception rollback. Native Apple Silicon execution is not claimed. |
| Linux · Mach-O ARM32/A32 (Unicorn) | `code-virtualization` | Bounded stable for the pinned static, non-PIE `MOV r0, #imm8; BX LR` leaf. [Run 49299152486, job 151687063993](https://github.com/seifreed/r2morph/actions/runs/49299152486/job/151687063993) passed eight exact cases for state parity, no-op behavior, unsafe image rejection, and write/validation rollback. Native ARM execution and general Mach-O loader support are not claimed. |
| Linux · PE ARMNT Thumb (Unicorn) | `code-virtualization` | Bounded stable for the pinned fixed-base `MOVS r0, #imm8; NOP; BX LR` leaf. [Run 49300677128, job 151692856692](https://github.com/seifreed/r2morph/actions/runs/49300677128/job/151692856692) passed nine exact cases for execution parity, no-op behavior, unsafe image rejection, and write/validation rollback. Native Windows ARMNT execution and general PE loader support are not claimed. |
| Linux · ELF ARM32/A32 (Unicorn) | `short-jump-patching` | [CI run 49296482112, job 151677707328](https://github.com/seifreed/r2morph/actions/runs/49296482112/job/151677707328) passed ten exact cases for the pinned static fixture: branch/state parity, four unsafe-image rejections, no-NOP rejection, probability-zero identity, write rollback, and validator rejection/exception rollback. Native ARM32 execution and other branch forms are not claimed. |
| Linux · ELF AArch64 (Unicorn) | `short-jump-patching` | Bounded stable for the pinned static ET_EXEC fixture. [CI run 49324156568, job 151779206673](https://github.com/seifreed/r2morph/actions/runs/49324156568/job/151779206673) passed nine exact cases, including full emulated state across 80 input/flag combinations, unsafe-image rejection, probability-zero identity, partial-write rollback, and validator rejection/exception rollback. Native Linux AArch64 execution and other branch forms are not claimed. |
| Linux · PE ARMNT Thumb (Unicorn) | `instruction-expansion` | Bounded stable for the tested Thumb-2 rewrite. [CI run 49324156568, job 151779207092](https://github.com/seifreed/r2morph/actions/runs/49324156568/job/151779207092) passed 30 exact cases, including 24 input/flag combinations, unsafe control-flow rejection, probability-zero identity, partial-write rollback, and validator rejection/exception rollback. Native Windows ARM execution and other rewrites are not claimed. |
| Linux · Mach-O i386 (Unicorn) | `instruction-expansion` | Bounded stable for the pinned object fixture. CI run [49350606964, job 151874320660](https://github.com/seifreed/r2morph/actions/runs/49350606964/job/151874320660) checks 192 register/flag states, probability-zero identity, unsafe-candidate rejection, write rollback, and validator rejection/exception rollback. Native macOS i386 execution is not claimed. |
| Linux · Mach-O ARM32 (Unicorn) | `dead-code-injection` | Bounded stable for the pinned ARMv7 object fixture. CI run [49350606964, job 151874320660](https://github.com/seifreed/r2morph/actions/runs/49350606964/job/151874320660) checks full register/stack/flag state, probability-zero identity, non-NOP rejection, write rollback, and validator rejection/exception rollback. Native ARM32 execution is not claimed. |
| Linux · PE ARMNT Thumb (Unicorn) | `dead-code-injection` | Bounded stable for the pinned PE32 fixture. CI run [49350606964, job 151874320660](https://github.com/seifreed/r2morph/actions/runs/49350606964/job/151874320660) checks full register/stack/flag state across 16 NZCV combinations, probability-zero identity, unsafe-padding rejection, write rollback, and validator rejection/exception rollback. Native Windows ARM execution is not claimed. |
| Linux · PE ARMNT Thumb (Unicorn) | `short-jump-patching` | Bounded stable for the pinned fixture. CI run [49350606964, job 151874320812](https://github.com/seifreed/r2morph/actions/runs/49350606964/job/151874320812) checks full emulated state across 80 input/flag combinations, unsafe-machine/slack rejection, probability-zero identity, write rollback, and validator rejection/exception rollback. Native Windows ARM execution is not claimed. |
| Linux · Mach-O i386 (Unicorn) | `short-jump-patching` | Bounded stable for the pinned object fixture. CI run [49350606964, job 151874320812](https://github.com/seifreed/r2morph/actions/runs/49350606964/job/151874320812) checks full register/stack/flag state across 192 input/flag combinations, unsafe-slack rejection, probability-zero identity, write rollback, and validator rejection/exception rollback. Native macOS i386 execution is not claimed. |
| Linux · Mach-O i386 (Unicorn) | `code-mobility` | Bounded stable for the pinned object fixture. CI run [49350606964, job 151874320812](https://github.com/seifreed/r2morph/actions/runs/49350606964/job/151874320812) checks register/stack/flag observables, probability-zero identity, unsafe-instruction rejection, and write rollback. Native macOS i386 execution is not claimed. |
| Linux · PE ARMNT Thumb (Unicorn) | `code-mobility` | Bounded stable for the pinned PE32 fixture. CI run [49350606964, job 151874320560](https://github.com/seifreed/r2morph/actions/runs/49350606964/job/151874320560) checks state parity, probability-zero identity, unsafe-layout rejection, and cave/entry rollback. Native Windows ARM execution is not claimed. |
| Windows · PE x86 | `polymorphic-engine` | Bounded stable for the pinned native fixture with its instruction-substitution stage enabled. CI run [49350606964, job 151874320635](https://github.com/seifreed/r2morph/actions/runs/49350606964/job/151874320635) checks execution parity, disabled-stage no-op behavior, and rollback. This does not cover arbitrary stage combinations. |
| Linux · PE x86 (Unicorn) | `code-virtualization` | Bounded stable for the pinned PE32 image and tested leaf function. CI run [49350606964, job 151874320626](https://github.com/seifreed/r2morph/actions/runs/49350606964/job/151874320626) checks state parity, probability-zero identity, unsafe-image rejection, and rollback. Native Windows execution is not claimed. |
| macOS · Mach-O x86-64 | `code-virtualization` | Bounded stable for the fixed-image leaf profile. CI run [49350606964, job 151874320258](https://github.com/seifreed/r2morph/actions/runs/49350606964/job/151874320258) gates the exact emulator parity, no-op, rejection, and rollback cases. Broader function profiles are not claimed. |
| macOS Intel · Mach-O x86-64 | `data-flow-mutation` | Bounded stable for the pinned native fixture. CI run [49359590572, job 151902676390](https://github.com/seifreed/r2morph/actions/runs/49359590572/job/151902676390) passed six exact cases for native parity, probability-zero identity, unsafe-interrupt rejection, and write/validation rollback. Other functions and native macOS ARM64 are not claimed. |
| Linux · PE AArch64 and macOS · Mach-O AArch64 (Unicorn) | `code-virtualization` | Bounded stable for the pinned leaf fixtures. CI run [49350606964, job 151874320547](https://github.com/seifreed/r2morph/actions/runs/49350606964/job/151874320547) gates each target's state parity, no-op, rejection, and rollback cases. Native Windows ARM64 execution is not claimed. |
| macOS · Mach-O ARM64 (Unicorn) | `stack-strings` | Bounded stable for the pinned fixture and tested literal encoding. CI run [49350606964, job 151874320443](https://github.com/seifreed/r2morph/actions/runs/49350606964/job/151874320443) checks output parity, probability-zero identity, unsafe-reference rejection, and rollback. Native ARM64 execution is not claimed. |
| Linux · ELF ARM32/A32 (Unicorn) | `data-flow-mutation` | Bounded stable for two pinned static leaf fixtures. CI run [49350606964, job 151874320749](https://github.com/seifreed/r2morph/actions/runs/49350606964/job/151874320749) gates an independent second fixture for ABI parity, no-op identity, and rollback. Native ARM execution and broader functions are not claimed. |
| Linux · ELF ARM32/A32 (Unicorn) | `control-flow-flattening` | Bounded stable for two pinned static fixtures. CI run [49357323246, job 151894913556](https://github.com/seifreed/r2morph/actions/runs/49357323246/job/151894913556) passed six first-fixture cases; [job 151894915313](https://github.com/seifreed/r2morph/actions/runs/49357323246/job/151894915313) passed four independent-fixture cases for state parity, no-op identity, and rollback. Native ARM execution and broader CFGs are not claimed. |
| Linux · PE ARMNT Thumb (Unicorn) | `opaque-predicates` | Bounded stable for the pinned PE32 fixture. CI run [49357323246, job 151894915363](https://github.com/seifreed/r2morph/actions/runs/49357323246/job/151894915363) passed eight exact cases for state parity, unsafe-candidate rejection, probability-zero identity, and write/validation rollback. Native Windows ARM execution is not claimed. |
| Linux · PE AArch64 (Unicorn) | `stack-strings` | Bounded stable for two pinned PE32+ fixtures and their tested literal encodings. CI run [49367165612, job 151930173785](https://github.com/seifreed/r2morph/actions/runs/49367165612/job/151930173785) passed ten exact cases for output parity, probability-zero identity, unsupported-reference rejection, and rollback. Native Windows ARM64 execution and other PE layouts are not claimed. |
| Linux · ELF ARM32/A32 (QEMU + Unicorn) | `instruction-expansion` | Bounded stable for the tested `mov r2, 0` rewrites in pinned static fixtures, including `bic r2, r2, r2` and `sub r2, r2, r2`. CI run [49913128450](https://github.com/seifreed/r2morph/actions/runs/49913128450) passed four exact QEMU cases for register/NZCV and process parity, probability-zero identity, and transaction rollback. The earlier independent-fixture Unicorn gate is in [run 49362807208, job 151917961834](https://github.com/seifreed/r2morph/actions/runs/49362807208/job/151917961834). Other rewrites and native ARM hardware execution are not claimed. |
| Linux x86-64 · Mach-O i386 object (Unicorn) | `api-hashing` | Bounded stable for its pinned synthetic-import fixture. CI run [49479993773, job 152322568361](https://github.com/seifreed/r2morph/actions/runs/49479993773/job/152322568361) passed nine exact cases for import-call observables, non-call rejection, no-op behavior, write/validation rollback, and unverifiable-rollback handling. Dyld binding and native i386 execution are not claimed. |
| Linux x86-64 · Mach-O i386 object (Unicorn) | `code-virtualization` | Bounded stable for its pinned fixture. CI run [49487099525, job 152346891632](https://github.com/seifreed/r2morph/actions/runs/49487099525/job/152346891632) passed eight exact cases for state parity, no-op behavior, unsafe-image and CPU/subtype rejection, and transaction rollback. Native execution and other image layouts are not claimed. |
| Linux x86-64 · Mach-O i386 object (Unicorn) | `import-obfuscation` | Bounded stable for its pinned synthetic-import fixture. CI run [49487099525, job 152346891799](https://github.com/seifreed/r2morph/actions/runs/49487099525/job/152346891799) passed 13 exact cases for import-call behavior, unsafe-input rejection, no-op identity, and transaction rollback. Dyld binding and native i386 execution are not claimed. |
| Linux x86-64 · Mach-O ARM32/A32 object (Unicorn) | `import-obfuscation` | Bounded stable for its pinned synthetic-import fixture. CI run [49487099525, job 152346891698](https://github.com/seifreed/r2morph/actions/runs/49487099525/job/152346891698) passed 15 exact cases for import-call behavior, metadata/xref validation, unsafe-input rejection, no-op identity, and transaction rollback. Dyld binding and native Apple ARM execution are not claimed. |
| Linux x86-64 · Mach-O ARM32/A32 object (Unicorn) | `constant-unfolding` | Bounded stable for its pinned relocatable object. CI run [49479993773, job 152322568662](https://github.com/seifreed/r2morph/actions/runs/49479993773/job/152322568662) passed seven exact cases for the rewrite, no-op behavior, transaction rollback, and CPU type/subtype mismatch rejection. Linked images and native ARM execution are not claimed. |
| Linux x86-64 · PE x86-64 (Unicorn) | `code-virtualization` | Bounded stable for the pinned fixed-base register-only fixture. CI run [49479993773, job 152322568666](https://github.com/seifreed/r2morph/actions/runs/49479993773/job/152322568666) passed nine exact cases for state parity, relocation/unwind and unsafe-cave rejection, no-op behavior, partial-write rollback, and validation rollback. Native Windows execution and other PE layouts are not claimed. |
| Linux x86-64 · Mach-O ARM32/A32 object (Unicorn) | `function-outlining` | Bounded stable for its pinned relocatable object. CI run [49479993773, job 152322568809](https://github.com/seifreed/r2morph/actions/runs/49479993773/job/152322568809) passed nine exact cases for state parity, unsafe and unavailable-xref rejection, no-op behavior, and transaction rollback. Linked images and native ARM execution are not claimed. |
| Linux x86-64 · Mach-O AArch64 object (Unicorn) | `code-mobility` | Bounded stable for its pinned `MH_OBJECT` fixture. CI run [49479993773, job 152322568854](https://github.com/seifreed/r2morph/actions/runs/49479993773/job/152322568854) passed seven exact cases for state parity, unsafe-reference and unwind rejection, no-op behavior, and transaction rollback. Native ARM execution and dyld behavior are not claimed. |
| Linux x86-64 · Mach-O x86-64 object (Unicorn) | `constant-unfolding` | Bounded stable for its pinned relocatable object. CI run [49479993773, job 152322568797](https://github.com/seifreed/r2morph/actions/runs/49479993773/job/152322568797) passed nine exact cases for state parity, live-flag rejection, no-op, transaction rollback, CPU mismatch rejection, and valid `x86_64h` subtype handling. Linked images and native ARM execution are not claimed. |
| Linux x86-64 · PE ARMNT Thumb (Unicorn) | `self-modifying-code` | Bounded stable only for its pinned PE32 fixture. CI run [49479993773, job 152322568700](https://github.com/seifreed/r2morph/actions/runs/49479993773/job/152322568700) passed 31 exact cases for architectural/page-protection parity, machine rejection, no-op identity, cave/body/entry rollback, and validator failures. Native Windows ARM execution is not claimed. |

Windows PE x86 and x86-64 DeadCodeInjection are stable for the tested compiler-generated NOP-padding profile; the x86-64 test isolates `transform`. ELF x86-32 DeadCodeInjection is stable for the tested 20-byte i386 NOP-padding fixture; native Linux run `49065933833` passed execution parity, full-image probability-zero no-op, and partial-write rollback. ELF x86-32 RegisterSubstitution is stable for the tested single-register i386 fixture; native Linux run `49067057486` passed execution parity, full-image probability-zero no-op, and verified partial-write rollback. ELF x86-32 and ELF AArch64 ConstantUnfolding are stable only for the fixed functions and immediate rewrites in the native fixtures; run `49070732484` passed parity over four and five inputs respectively, full-image probability-zero no-op, partial-write rollback, and validator-rejection rollback. PE ARM64 ConstantUnfolding is stable only for the tested fixture rewrite; run `49071543735` passed five-value parity, full-image no-op, partial-write rollback, and validator-rejection rollback. PE ARM64 instruction substitution is stable only for the tested fixed fixture and rewrite; run `49071543735` passed native parity, image no-op, validator-rejection rollback, and partial-write rollback. The restore path verifies readback for every original range and raises if any range cannot be restored. PE x86 and x86-64 ConstantUnfolding are stable for a zero-immediate rewrite in one function on seven tested values. PE x86 and x86-64 ShortJumpPatching are stable for the tested flag-preserving branch rewrites; native Windows run `49061941681` passed parity, full-image no-op, and partial-write rollback cases. These bounded profiles do not establish parity for other formats or architectures.

PE x86 and x86-64 ImportObfuscation are bounded stable for their tested native Windows fixtures: run `49081934069` passed parity, full-image probability-zero no-op, and partial call-site rollback on both architectures. This does not establish general PE import-redirection support.
ELF x86-32 ShortJumpPatching is stable for the tested i386 conditional-branch
rewrite profile. Native Linux run `49064772883` passed execution and flag
parity, full-image probability-zero no-op, and partial-write rollback; this
does not establish general cross-format parity.

ELF x86-32 and AArch64 InstructionExpansion are stable for the tested shift rewrite in each fixed fixture. Native Linux run [49104576908](https://github.com/seifreed/r2morph/actions/runs/49104576908) passed execution parity, probability-zero full-image identity, partial-write rollback, and validator-rejection rollback on both architectures. Native Linux ARM64 run [49690661557, job 153065872618](https://github.com/seifreed/r2morph/actions/runs/49690661557/job/153065872618) also passed the pinned `mov x2, xzr` → `eor x2, x2, x2` profile: native result parity, probability-zero full-image identity, partial-write rollback, and validator-rejection rollback. Run [49692413067, job 153070393399](https://github.com/seifreed/r2morph/actions/runs/49692413067/job/153070393399) passed all 43 exact cases in the native ARM64 gate, including the pinned `mov x2, 0` → `eor x2, x2, x2` rewrite and its parity and transaction checks. The ARM64 `ADD/SUB #1` alias rewrites are unsupported and left unchanged because rasm2 emits invalid instructions for their negative-immediate spellings. A32 `ADD` and `SUB` immediate rewrites require NZCV to be dead before they may set flags; the exact Linux QEMU gate [49731566781](https://github.com/seifreed/r2morph/actions/runs/49731566781) checked both rewrites and rejects each when a later instruction reads NZCV. The `mov r2, 0` → `bic r2, r2, r2` rewrite is bounded stable for its pinned fixture: the independent Unicorn gate checked register/NZCV parity across its input set, probability-zero identity, and transaction rollback in [Linux CI run 49665498095, job 152975843456](https://github.com/seifreed/r2morph/actions/runs/49665498095/job/152975843456). `mov r2, r3` → `orr r2, r3, r3` is also bounded stable for its pinned fixture: [Linux CI run 49676478534, job 153016281498](https://github.com/seifreed/r2morph/actions/runs/49676478534/job/153016281498) passed the independent Unicorn state-parity and transaction-safety gate, including the exact rewrite. A32 `mov r3, r0` → `orr r3, r0, r0` is bounded stable for its pinned fixture: [Linux CI run 49712039009, job 153136923707](https://github.com/seifreed/r2morph/actions/runs/49712039009/job/153136923707) passed the 18-case A32 gate with no skips or failures, including this profile's state/NZCV parity, no-op, partial-write rollback, and validator rejection cases. ELF x86-64 `shl rdi, 1` → `add rdi, rdi` is bounded stable for its pinned fixture: Linux run [49729126643](https://github.com/seifreed/r2morph/actions/runs/49729126643) passed all four exact cases for result and defined-flag parity, probability-zero identity, partial-write rollback, and validator-rejection rollback. ELF ARM32/A32 `mov r2, 0` → `eor r2, r2, r2` is bounded stable for its pinned static fixture under QEMU: [Linux CI run 49729126705](https://github.com/seifreed/r2morph/actions/runs/49729126705) passed all four exact state/NZCV parity and transaction cases. The same fixture’s `mov r2, 0` → `sub r2, r2, r2` profile is bounded stable: [Linux CI run 49730533390](https://github.com/seifreed/r2morph/actions/runs/49730533390) passed all four register/NZCV parity, probability-zero identity, and rollback cases. ELF x86-64 `add eax, eax` → `shl eax, 1` is eligible only when status flags are dead. Native Linux run [49738246000](https://github.com/seifreed/r2morph/actions/runs/49738246000) passed all nine exact x86-64 ALU rewrite cases without skips, including live-flag rejection, output parity, probability-zero identity, and full-image rollback. ELF x86-64 `mov eax, 0` → `xor eax, eax` is bounded stable when flags are dead. Linux run [49741324736](https://github.com/seifreed/r2morph/actions/runs/49741324736) passed all 14 exact expansion cases, including the rewrite’s native result parity, live-CF rejection, probability-zero identity, and write/validation rollback. On Linux ELF x86-64, all three catalogued InstructionExpansion families have required native evidence: run [49776204744, job 153347346693](https://github.com/seifreed/r2morph/actions/runs/49776204744/job/153347346693) passed 44 exact cases without failures or skips. The JUnit artifact SHA-256 is `7b4d1dad81090c0e08e81fa39b2d71e17086a5c48b54460bd5e34550449b8760`. The reverse ELF x86-64 `shl reg, 1` → `add reg, reg` rewrite is bounded stable across ten additional general-purpose registers (RCX, RDX, RBX, RBP, RSI, R8–R11, and R15), with native output and defined-flag parity. Linux run [49773372627](https://github.com/seifreed/r2morph/actions/runs/49773372627) passed all 30 exact cases without skips; the JUnit artifact SHA-256 is `45c3cbc44c46e985635a9cc682ba291f2174d4bcd500c1221dd89dd652635fd7`. The ELF x86-64 `mov reg, 0` → `xor reg, reg` rewrite is bounded stable across all 15 destination GPRs other than RSP. Linux run [49774032266](https://github.com/seifreed/r2morph/actions/runs/49774032266) passed all 44 exact cases without skips, including value parity for the 14 additional registers; the JUnit artifact SHA-256 is `f82893cb01fb529f56fcca3c9356a56106faa67c5236526bd3406f12006a3c6a`. The ELF x86-64 `add reg, reg` → `shl reg, 1` profile is bounded stable across EAX, ECX, EDX, EBX, EBP, ESI, and EDI; ESP is excluded because it is the stack pointer. Linux CI run [49768641157](https://github.com/seifreed/r2morph/actions/runs/49768641157) passed all 20 exact cases without skips, including native result parity for all seven registers and live-CF rejection plus full-image rollback for EAX. The JUnit artifact SHA-256 is `e044d634b7cffe383ff04ce2496c8a775ba63b2e57130a7b57e3074fcd637fa4`. ELF x86-32 `add ecx, ecx` → `shl ecx, 1` is eligible only when flags are dead; the live-flags fixture remains unchanged. Linux CI run [49769560033, job 153326485411](https://github.com/seifreed/r2morph/actions/runs/49769560033/job/153326485411) passed all nine exact native cases with no failures or skips, covering execution parity, live-flag no-op behavior, probability-zero identity, partial-write rollback, and validator rejection. The JUnit artifact SHA-256 is `7b1d5b6db91e4b88e90caf35a9830e0cbb05d9b18f527c3cdf7097492e48b312`. ELF AArch64 `mov x2, 0` → `sub x2, x2, x2` is bounded stable for its pinned fixture. Native Linux ARM64 run [49704811164, job 153110710053](https://github.com/seifreed/r2morph/actions/runs/49704811164/job/153110710053) passed result/NZCV parity, probability-zero image identity, partial-write rollback, and validator-rejection rollback. ELF AArch64 DeadCodeInjection is stable only for the tested fixed NOP-padding fixture. Native Linux ARM64 run [49105479884](https://github.com/seifreed/r2morph/actions/runs/49105479884) passed output parity, probability-zero image identity, partial-write rollback, and validator-rejection rollback.
ELF ARM32/A32 InstructionExpansion is bounded stable for the tested `mov r2, 0` rewrites in two pinned static fixtures, including the exact `bic r2, r2, r2` encoding profile. Linux CI run [49362807208](https://github.com/seifreed/r2morph/actions/runs/49362807208) passed the QEMU transaction gate and four independent-fixture Unicorn cases; [run 49665498095, job 152975843456](https://github.com/seifreed/r2morph/actions/runs/49665498095/job/152975843456) passed the exact BIC parity, no-op, and rollback cases. Native ARM hardware and other rewrites are not claimed. The pinned `lsl r2, r2, 1` → `add r2, r2, r2` profile is bounded stable under Unicorn: [Linux CI run 49705431145, job 153112761151](https://github.com/seifreed/r2morph/actions/runs/49705431145/job/153112761151) passed 96 input/NZCV states, probability-zero identity, partial-write rollback, and validator-rejection rollback. Native ARM execution is not claimed.

ELF x86-32 PatternSubstitution is stable for the tested native fixture only.
Native Linux run [49123435129](https://github.com/seifreed/r2morph/actions/runs/49123435129)
passed execution parity, a full-image probability-zero no-op, partial-write
rollback, and validation-rejection rollback. This does not establish parity for
other pattern substitutions or target formats.

ELF x86-32 DataFlowMutation is stable for its tested native fixture only.
Native Linux run [49124444147](https://github.com/seifreed/r2morph/actions/runs/49124444147)
passed execution parity, a full-image probability-zero no-op, partial-write
rollback, and validation-rejection rollback. This does not establish parity for
other patterns or target formats.
ELF x86-32 ControlFlowFlattening is stable for the tested NOP-sled fixture only.
Native Linux run [49125265939](https://github.com/seifreed/r2morph/actions/runs/49125265939)
passed execution parity, a full-image probability-zero no-op, partial-write
rollback, and validation-rejection rollback. This evidence covers only the ELF
x86-32 NOP-sled fixture; see the maturity contract for the separately verified
bounded profiles on other targets.
Mach-O ARM64 CFF is bounded stable for its pinned native fixture. Apple Silicon
CI run [49453328873](https://github.com/seifreed/r2morph/actions/runs/49453328873),
job [152232000039](https://github.com/seifreed/r2morph/actions/runs/49453328873/job/152232000039),
passed five exact cases: native output parity, probability-zero image identity,
partial-write rollback, validator rejection, and validator-exception rollback.
This does not establish support for other Mach-O layouts or control-flow graphs.
Mach-O ARM64 PatternSubstitution is bounded stable for its pinned native
zero-MOV rewrite fixture. Apple Silicon CI run
[49455353498](https://github.com/seifreed/r2morph/actions/runs/49455353498),
job [152238884820](https://github.com/seifreed/r2morph/actions/runs/49455353498/job/152238884820),
passed five exact cases for full-state parity, probability-zero image identity,
partial-write rollback, and validator rejection or exception rollback. Other
patterns and layouts are not claimed.

The CLI currently exposes the five options listed above. The Python engine
accepts all 22 pass IDs through `MorphEngine.add_mutation()`. For example:

PE x86-64 API hashing is stable for the bounded executable resolver path: the
native Windows gate passed eight cases, including all five hash algorithms,
direct export resolution with five arguments, and forwarder fallback through a
verified import thunk. The separate PE x86 profile below is narrower. Other
format and architecture cells follow their individual support-matrix evidence
and remain limited to the resolver paths described for each fixture.
PE x86 API hashing is bounded stable for the verified direct-IAT fallback and
one unnamed import-thunk path. Windows run [49662200259, job 152963822739](https://github.com/seifreed/r2morph/actions/runs/49662200259/job/152963822739)
passed four exact native cases, including an unnamed `E8 rel32` call to an
`FF 25 [IAT]` thunk with runtime parity, an unconfigured-import no-op, and
partial-write rollback. The resolver checks executable section bounds and raw
instruction bytes. The existing Windows PE x86 gate now exercises bounded
`E8 → E9 rel32 → FF 25 [IAT]` and up to two `E9 rel32` hops before the validated
`FF 25 [IAT]` leaf, with parity, no-op, bounds, hop-limit, and rollback checks.
The PE x86 direct-IAT resolver is bounded stable through up to two `E9 rel32` thunks to a validated `FF 25 [IAT]` leaf. Windows CI run [49714220450, job 153142010225](https://github.com/seifreed/r2morph/actions/runs/49714220450/job/153142010225) passed its four-case JUnit gate with native parity, no-op, bounds, hop-limit, and rollback checks; no cases were skipped. Direct hash resolution is also bounded stable for the pinned non-forwarded `kernel32!GetCurrentProcessId` fixture: Windows CI run [49721747735, job 153166852058](https://github.com/seifreed/r2morph/actions/runs/49721747735/job/153166852058) passed all seven required JUnit cases, including resolution with a poisoned IAT, full-image no-op, and partial-write rollback. The forwarded-export IAT fallback and custom DLL direct-export-by-hash paths are bounded stable for their pinned PE x86 fixtures: runs [49729126631](https://github.com/seifreed/r2morph/actions/runs/49729126631) and [49729126881](https://github.com/seifreed/r2morph/actions/runs/49729126681) passed four exact cases each, including native behavior, unchanged-input handling, and rollback. The custom DLL export resolver also passed all five hash algorithms against a poisoned IAT in [Windows CI run 49731566768](https://github.com/seifreed/r2morph/actions/runs/49731566768). The exact Windows gate checks that colliding export hashes fall back to the verified original IAT. Windows CI run [49736494336](https://github.com/seifreed/r2morph/actions/runs/49736494336) passed all 10 exact cases, including ROR13 collision fallback and transaction checks. The exact Windows gate covers hash collisions across all five algorithms. Windows CI run [49739215299](https://github.com/seifreed/r2morph/actions/runs/49739215299) passed all 14 exact cases, including collision fallback for CRC32, DJB2, FNV-1a, ROR13, and ROR7. These verified paths are bounded stable for their pinned PE x86 fixtures. Unrecognized call thunks and exports that fail verification are skipped; this evidence does not claim general support for other PE resolver shapes.
PE x86 and x86-64 self-modifying code are bounded stable for their tested fixed-image fixtures: native Windows runs `49081934069` and `49085261933` passed result parity, probability-zero byte identity, and full-image rollback after a partial write.
The ELF AArch64 code-cave search ignores zero-sized section and mapping-symbol records, which describe metadata rather than occupied instructions.
Mach-O i386 and ARM32 NOP insertion are stable for the tested object-code fixtures: 13 tests pass for byte/layout preservation, safe-form handling, emulated state, probability-zero behavior, validator rollback, and partial writes. This does not claim support for executable Mach-O images.
Mach-O ARM64 instruction substitution, dead-code injection, instruction expansion, register substitution, and data-flow mutation are bounded stable for their tested native fixture profiles. Apple Silicon run `49098708031` passed execution parity, probability-zero full-image identity, partial-write rollback, and validator-rejection rollback for each profile; this does not establish support for other instruction patterns or arbitrary pass combinations.

```python
from r2morph import MorphEngine

with MorphEngine() as engine:
    engine.add_mutation("stack-strings")
```

Pass maturity is tracked for each exact pass/format/architecture combination.
The Python support report mirrors those target-specific cells from the support matrix.
All 264 declared cells are stable within their documented runtime, safety, and
compatibility evidence profiles. Linux ELF x86-64 remains the only official
platform target; bounded cell support does not claim general cross-platform
parity or unrestricted input compatibility.

The pass maturity contract records bounded eligibility and safety conditions,
including branch-flag parity, unreferenced `.rodata.*` strings, API hashing
that preserves variadic calls, stack-safe padding, safe branch targets,
live-register checks, and rollback after failed writes. Multi-entry exception
rewrites roll back as a batch if any landing-pad installation fails. The
[pass maturity contract](docs/pass-maturity.md)
records write verification, rollback behavior, required native checks, and
the limits for each target. Recent changes validate padding and scan
instructions and bounded static pointers before string rewrites. Dead-code
injection also skips padding when a branch targets its interior and verifies
the original bytes still match the disassembly. StackStrings keeps SysV stack
alignment in its supported ELF x86-64 tail-jump bridge.
PE StringObfuscation scans pointer-bearing PE sections while excluding
relocation, debug, import/export, resource, and unwind metadata, which can
contain pointer-shaped values without referencing application strings.
ELF ARM32/A32 StackStrings is bounded stable only for fixed, relocation-free
little-endian literal-pool calls in its pinned `ET_EXEC` fixture. Its Linux
gate checks emulated state parity, probability-zero byte identity, unsupported
loader and callee rejection, and full-image rollback after install or
validation failures. Native ARM execution is not claimed.
ELF x86-32 StackStrings is bounded stable for its fixed, little-endian i386
`ET_EXEC` fixture. [CI run 49474203480, job 152302203860](https://github.com/seifreed/r2morph/actions/runs/49474203480/job/152302203860)
passed six exact Linux i386-compatibility cases for output parity,
probability-zero identity, multiple-reference rejection, and write or
validation rollback. Other ELF32 string references and PIEs are not claimed.
Mach-O ARM64 BlockReordering remains limited to relocation-free object files.
It now verifies the function write and restores the original bytes after a
partial write; native linked behavior is checked by its Apple Silicon gate.
Mach-O ARM64 String Obfuscation has native checks for preserved process output,
probability-zero image identity, partial-write rollback, and validation-rejection
rollback. It changes only strings whose references are not found; active strings
are not decoded at runtime. A probability setting of zero always skips string
mutation, including when the random draw is exactly zero.
32-bit Mach-O i386 and ARM32/A32 string mutation is bounded stable for one
pinned relocatable object per architecture. [Linux run 49425239020, job
152138591651](https://github.com/seifreed/r2morph/actions/runs/49425239020/job/152138591651)
passed ten exact cases for unreferenced string data, probability-zero identity,
and rollback after partial writes or validator failures. Linked images and
native 32-bit execution are not covered.
ARM64 Mach-O API Hashing verifies the trampoline and every patched call site,
and restores the complete mutation if any write or structural validation fails.
Recent native gates now validate bounded ConstantUnfolding profiles on ELF
x86-32/AArch64, PE ARM64, and Mach-O ARM64, plus NOP, AntiDisassembly,
APIHashing, and StringObfuscation on Mach-O ARM64. Apple Silicon run
[49076963994](https://github.com/seifreed/r2morph/actions/runs/49076963994)
passed all 13 required Mach-O ARM64 cases with no failures or skips. Each
stable profile is limited to its tested fixture and cases in the support
matrix; Mach-O x86-64 AntiDisassembly is bounded stable for its pinned code-cave
fixture after six native Intel cases passed, including output parity, no-op,
validation and partial-write rollback, and unverified-rollback failure reporting.
Dead-code injection's native Linux cases confirm that its flag-neutral
self-move replacements preserve process output even when padding follows a
flag-setting instruction.
Data-flow mutation treats x86 software interrupts as ABI boundaries, so it
does not rewrite preceding register values whose state may be observed there.
Anti-disassembly skips its semantic-padding fallback if function disassembly is
unavailable, since the pass cannot rule out branches into overwritten bytes.
Opaque predicates also skip ELF x86-64 rewrites when any overwritten interior
byte has an incoming reference or reference data is unavailable.
Function outlining on ELF x86-64 checks every overwritten interior byte for
incoming references and skips chunks over 64 bytes or with unavailable xrefs.
It also rejects ELF x86-64 inputs other than `ET_EXEC`; relocatable objects and
PIE images are left unchanged until relocation handling is supported.
Code mobility and function outlining also require raw instruction bytes before
accepting a relocation; a decoded instruction without bytes is not considered
safe to move.
Code mobility on ELF x86-64 skips a block if another instruction targets an
overwritten interior instruction; incomplete disassembly or unavailable
reference data also makes the pass leave that block unchanged.
Linux-native regression cases now exercise partial-write rollback for both
relocation passes, live-flag and call-boundary behavior for data-flow mutation,
and validation-rejection rollback for opaque predicates, string obfuscation,
and stack strings. Data-flow, opaque-predicate, string-obfuscation, and the
relocation rollback cases passed in Linux CI; the complete compatibility-corpus
gate remains required for promotion.
Import obfuscation rejects code caves when reference metadata is missing. Its
PE ARMNT Thumb profile is supported for the pinned PE32 fixture: Linux CI run
[49474203480, job 152302203959](https://github.com/seifreed/r2morph/actions/runs/49474203480/job/152302203959)
passed ten exact Unicorn cases for call parity, guarded-cave rejection,
probability-zero identity, rollback, machine validation, and malformed
disassembly. The cave is guarded up to 512 bytes, but only the stub and call-site
bytes are written. ELF x86-64 mutation records preserve the actual original
cave bytes. Linux CI run [49520211593, job 152458133025](https://github.com/seifreed/r2morph/actions/runs/49520211593/job/152458133025)
passed the native APIHashing and ImportObfuscation parity and rollback gates;
the [26-case JUnit artifact](https://github.com/seifreed/r2morph/actions/runs/49520211593/artifacts/16869763347)
has SHA-256 `3181a29830b4cdb6cbcbee6b720f84ad9510fabf655a41d2f07739c4f0b83714`.
Short-jump patching expands into neighboring NOP bytes only when reference
metadata proves the consumed bytes have no incoming branches; scans are capped
at 64 bytes. The polymorphic engine now treats an unregistered configured
transition as a failure and rolls back earlier stages.
ELF x86-64 self-modifying code restores the decrypted text page to RX and
traps if either protection change fails; its native Linux check verifies the
resulting page permissions after decryption.
ELF x86-32 self-modifying code is bounded stable for its tested fixed-image
fixture: native Linux x86-64 run `49087787656` passed execution parity, a
probability-zero full-image no-op, and full-image rollback after a partial write.
ELF x86-32 instruction substitution has a bounded `test ecx, ecx` →
`or ecx, ecx` profile. Its native Linux x86-64 gate checks result and
CF/PF/ZF/SF/OF parity for zero, one, the sign-bit boundary, and all-one inputs,
plus probability-zero identity and full-image rollback after partial writes or
validation rejection. Linux run [49658708301, job 152951327441](https://github.com/seifreed/r2morph/actions/runs/49658708301/job/152951327441)
passed 11 exact cases on native Linux x86-64 with i386 execution compatibility,
including parity for the `test`/`or` rewrite and a second bounded profile,
`mov eax, 0` → `xor eax, eax` or `sub eax, eax`, with boundary inputs,
probability-zero identity, partial-write rollback, and validator-rejection
rollback. These profiles do not establish support for the full x86-32
substitution catalog.
Linux run [49682243708, job 153034363568](https://github.com/seifreed/r2morph/actions/runs/49682243708/job/153034363568)
passed all 16 exact native cases, adding `add eax, 1` → `inc eax` when CF is
dead. The gate checks results for 0, `INT_MAX`, and `UINT_MAX`; rejects the
rewrite when CF is live; checks probability-zero image identity; and restores
the full image after a write failure or validator rejection. Linux CI run [49683205221, job 153037846078](https://github.com/seifreed/r2morph/actions/runs/49683205221/job/153037846078)
passed 21 exact native cases, adding `sub eax, 1` → `dec eax` when CF is dead. The gate checks result parity for 0, `INT_MIN`, and 1, rejects the rewrite when CF is live, checks probability-zero identity, and restores the full image after write failure or validator rejection. Linux CI run [49687626472, job 153053508164](https://github.com/seifreed/r2morph/actions/runs/49687626472/job/153053508164) passed 34 exact native cases, adding three bounded profiles: `mov eax, 1` → `xor eax, eax; inc eax` with flags dead and live-CF rejection; `mov ebx, ebx` → `xchg ebx, ebx` with live-CF preservation; and `xor ebx, ebx` → `sub ebx, ebx` with flags dead. The gate also checks probability-zero identity and full-image rollback after write failure or validator rejection for each new profile. The ELF x86-32 self-move equivalence is bounded stable for `mov reg, reg` → `xchg reg, reg` across EAX, EBX, ECX, EDX, ESI, and EDI. Native Linux run [49787671598, job 153386844256](https://github.com/seifreed/r2morph/actions/runs/49787671598/job/153386844256) passed all 114 exact cases, including four values and four EFLAGS states per register, exact instruction-site bytes, probability-zero identity, partial-write rollback, and validator-rejection rollback. EAX uses the one-byte `90` encoding padded to the original two-byte site. The validated JUnit artifact SHA-256 is `eb0ebdf232c77bb437f3eb7013908d74fd577d9f5ae88893039f7b07480904f2`. The XOR/SUB zero equivalence is bounded stable for its pinned native fixture across all six 32-bit general-purpose registers. Linux run [49756920755, job 153281924675](https://github.com/seifreed/r2morph/actions/runs/49756920755/job/153281924675) passed all 43 exact native cases with no failures, errors, or skips; the [JUnit artifact](https://github.com/seifreed/r2morph/actions/runs/49756920755/artifacts/16979907066) has SHA-256 `26adb6c9ebee2a6aa5e16883941188f5b53ad3985cf21b406cd501bdc7959b13`. The workflow was cancelled after this required job succeeded when a newer commit superseded it. ELF x86-64 `TEST reg, reg` → `OR reg, reg` is now bounded stable across all 15 non-RSP GPRs for the tested values and flags. Linux CI run [49854814212](https://github.com/seifreed/r2morph/actions/runs/49854814212) passed all 285 exact cases with no failures, errors, or skips, covering four operand values, four EFLAGS states, exact bytes, probability-zero identity, partial-write rollback, and validator rollback. The JUnit SHA-256 is `10840667193c2d70afbea3b1f2008d9c89e15116714115082e10786130628675`. The pinned ELF x86-64 NOP rewrite is `66 90` → `xchg rax, rax` (`48 90`), with full-RAX and status-flag parity. Native Linux run [49940558517](https://github.com/seifreed/r2morph/actions/runs/49940558517) passed all seven exact cases, including four initial flag states, probability-zero image identity, partial-write rollback, and validator rejection. The unsafe `xchg eax, eax` alternative is excluded in 64-bit mode. Other equivalence encodings remain unverified and outside the stable contract. The ELF x86-64 XOR/SUB-zero rule is bounded stable for all 15 non-RSP GPRs in the pinned fixture. The MOV-zero-to-XOR profile in `zero_register_64bit` is bounded stable for all 15 non-RSP GPRs in the pinned native fixture. Linux CI run [49861661731, job 153647824060](https://github.com/seifreed/r2morph/actions/runs/49861661731/job/153647824060) passed all 120 exact cases without failures, errors, or skips, covering four input values per register, exact rewrite bytes, live-flag no-ops, probability-zero identity, partial-write rollback, and validator rejection. The JUnit SHA-256 is `2f05e507c609c84f80acb9cb539eb76e3a4576689a7057525ccc3325d85a8121`. Linux CI run [49858542388, job 153636739891](https://github.com/seifreed/r2morph/actions/runs/49858542388/job/153636739891) passed all 105 exact cases with no failures, errors, or skips, covering four input values per register, defined-flag parity, probability-zero identity, partial-write rollback, and validator rejection. The JUnit SHA-256 is `70b98218faa70d30d8b21d944a19d3a31ad6081f04460fb81be282d1f4f00626`. The immediate-one ADD/SUB rules now cover all 15 non-RSP GPRs in the pinned native profile: Linux CI run [49856882661, job 153630890204](https://github.com/seifreed/r2morph/actions/runs/49856882661/job/153630890204) passed all 240 exact cases with no failures, errors, or skips; the JUnit SHA-256 is `a1b5d0c6798951b0cd4515a87ef45d1d4602d70ef03320d496cff518bbbb6b62`. The ELF x86-64 `mov rbx, rbx` → `xchg rbx, rbx` profile is bounded stable for its pinned fixture: Linux CI run [49776204821, job 153347347872](https://github.com/seifreed/r2morph/actions/runs/49776204821/job/153347347872) passed seven exact cases with four EFLAGS states, exact bytes, no-op identity, and transaction rollback. Its JUnit artifact SHA-256 is `82fa199be21ae9c5b56ee45dccb10deb40c3a937f194d5359399716ee4ac2256`. The ELF x86-64 self-move equivalence is bounded stable for `mov reg, reg` → `xchg reg, reg` with RAX, RBX, RCX, and RDX. The Linux native gate now covers all 15 non-RSP GPRs. Run [49844835994](https://github.com/seifreed/r2morph/actions/runs/49844835994) passed 105 exact cases with no failures, errors, or skips: four EFLAGS states per register, exact instruction bytes, probability-zero identity, partial-write rollback, and validator rollback. The JUnit SHA-256 is `77cfab511aab3778b406abbe89a848694127ef15c534adf85fbc4b279d20961b`. Linux CI run [49781187446, job 153364560624](https://github.com/seifreed/r2morph/actions/runs/49781187446/job/153364560624) passed all 28 exact cases without skips or failures, covering four EFLAGS states, exact instruction-site bytes, probability-zero image identity, partial-write rollback, and validator rollback for each register. RAX assembles as `48 90` and is padded with one NOP to preserve the original three-byte site. The validated JUnit artifact SHA-256 is `2d356531db5a85336fbb4f4b359d62879770d769fd6fac97bc24c6ecaacf7161`. ELF x86-64 `add reg, 1` → `inc reg` and `sub reg, 1` → `dec reg` are bounded stable for all 15 non-RSP GPRs in the pinned fixture when CF is dead. Linux CI run [49856882661, job 153630890204](https://github.com/seifreed/r2morph/actions/runs/49856882661/job/153630890204) passed all 240 exact cases with no failures, errors, or skips: each rewrite covers four boundary values per register; both live-CF checks preserve the complete image; probability-zero identity and rollback after partial writes and validation rejection cover every register. The JUnit SHA-256 is `a1b5d0c6798951b0cd4515a87ef45d1d4602d70ef03320d496cff518bbbb6b62`. The `and ecx, ecx` → `test ecx, ecx` and `or ecx, ecx` → `test ecx, ecx` ELF x86-32 profiles are bounded stable for their pinned fixture: Linux CI run [49714220450, job 153142009420](https://github.com/seifreed/r2morph/actions/runs/49714220450/job/153142009420) passed 42 native InstructionSubstitution cases with no skips or failures, including parity, probability-zero identity, partial-write rollback, and validator rejection for both rewrites. The bounded `or ecx, ecx` → `and ecx, ecx` profile is stable for its pinned native fixture: [Linux CI run 49710647894, job 153130096715](https://github.com/seifreed/r2morph/actions/runs/49710647894/job/153130096715) passed all 23 cases for four initial flag states, five boundary values, probability-zero identity, partial-write rollback, and validator rejection.
The pinned ELF x86-32 `or reg, reg` → `and reg, reg` profile is bounded stable
for EAX, EBX, ECX, EDX, ESI, and EDI. Native Linux run
[49794913248, job 153411740149](https://github.com/seifreed/r2morph/actions/runs/49794913248/job/153411740149)
passed all 138 exact cases with no failures, errors, or skips: four EFLAGS
states and five boundary values per register, plus probability-zero identity
and transaction rollback. The [JUnit artifact](https://github.com/seifreed/r2morph/actions/runs/49794913248/artifacts/16998875741)
has SHA-256 `567ab70c3ab221cf082791ddf82cc33c2dbaffa2bf496d58786b6da2ba45b884`.
The same 138 cases passed through the real mutation pass with Unicorn observable
checks locally.

The ELF x86-32 `add reg, 1` → `inc reg` and `sub reg, 1` → `dec reg` native
profiles are bounded stable for all six 32-bit general-purpose registers when
CF is dead. Linux CI run [49814647888, job 153480570717](https://github.com/seifreed/r2morph/actions/runs/49814647888/job/153480570717)
passed all 108 native InstructionSubstitution cases without failures, errors,
or skips. Sixty cases cover ADD→INC and SUB→DEC across the six registers,
including live-CF rejection, probability-zero identity, and transaction
rollback. The [JUnit artifact](https://github.com/seifreed/r2morph/actions/runs/49814647888/artifacts/17007752327)
has SHA-256 `c3168426de313345d003cc40d67bc36bbefe664d321c46a3dc79f5a0209ee3de`.

ELF AArch64 self-modifying code is bounded stable for its pinned static
ET_EXEC fixture: native Linux ARM64 run `49094627048` passed execution/syscall
parity, probability-zero image identity, and full-image rollback after a partial
write. The profile requires single-threaded initialization and excludes PIE or
dynamically linked images.
Pattern substitution has bounded Linux x86-64 native cases for MOV-to-LEA,
AND-to-SUB flag preservation, ADD-to-LEA output parity, MOV-zero-to-XOR, and
SUB-to-DEC. A further `ADD reg, 1` → `INC reg` profile is allowed only when
flags are dead; its gate checks native result parity, live-flag rejection, and
write and validation rollback. Linux CI run [49526427961, job 152479049242](https://github.com/seifreed/r2morph/actions/runs/49526427961/job/152479049242)
passed 14 exact cases, including parity across those fixtures, live-flag
preservation, and full-image rollback after partial writes and validation
rejection. This stable profile is limited to the tested ELF x86-64 rules;
Linux CI run [49656724287, job 152944020488](https://github.com/seifreed/r2morph/actions/runs/49656724287/job/152944020488)
passed 25 exact cases, including `SHL`/`SAL` by 2 or 4 → `IMUL` and
`ADD reg, 1` → `INC` when flags are dead, plus live-flag rejection, safe no-ops,
and full-image rollback after partial writes and validation rejection. A later
Linux CI run [49675420397, job 153010397739](https://github.com/seifreed/r2morph/actions/runs/49675420397/job/153010397739)
also passed the bounded `SUB eax, 1` → `DEC eax` profile when CF is dead. The
gate checks the exact rewrite, full-image no-op when CF is live, and rollback
after partial writes and validation rejection. The `AND eax, 0` → `SUB eax, eax`
profile is bounded stable: Linux CI run [49695562654, job 153079801752](https://github.com/seifreed/r2morph/actions/runs/49695562654/job/153079801752)
passed the 28-case native gate, including its result/status-flag parity and
full-image rollback after partial write and validator rejection. When flags are
dead, `INC` → `ADD` and `DEC` → `SUB` may consume contiguous one-byte NOP padding
only when the bytes are verified and no incoming branch references target the
padding (normal fallthrough is allowed); failed writes and validation restore
the full span. Linux CI run [49843296593](https://github.com/seifreed/r2morph/actions/runs/49843296593)
passed all 181 exact cases with no failures, errors, or skips, including native
exit parity for both rewrites and rollback of the extended span after partial
writes and validation rejection. The JUnit SHA-256 is
`57e312c624d55ac4bd3e7e23d93df91055196ad9aef6ff8c9303004ed6e686ea`.
The registered PatternSubstitution pools have bounded stable profiles on Linux
ELF x86-64 for the tested forms: `and_reg_0`, `inc_reg`, `dec_reg`, `shl_reg`,
`add_small`, `sub_small`, `junk_enhanced`, `mov_reg_value`, and `set_reg_to_0`.
Run [49863444812](https://github.com/seifreed/r2morph/actions/runs/49863444812)
passed all 181 exact native cases with no failures, errors, or skips. Its JUnit
SHA-256 is `ab1a0b5c1962ced9c14774f2b3e24bf7b295f6653d831b3224cd06726ecc0791`.
These profiles cover only their pinned instruction forms and preconditions;
they do not establish general parity for other targets or encodings. The pinned native `junk_enhanced` profile emits valid `xor eax, eax; nop` and `nop; xor eax, eax` sequences instead of arbitrary raw bytes. Linux CI run [49775140383, job 153343681508](https://github.com/seifreed/r2morph/actions/runs/49775140383/job/153343681508) passed all 177 exact cases without failures or skips, covering native output parity, probability-zero identity, partial-write rollback, and validation rollback for both sequences. The JUnit artifact SHA-256 is `d8f296a7403a6853f0c9d5d0dece1c66c33498b82624daa64d84568d9caeba70`. The `add_small` matcher now accepts signed immediates from −8 through −1. Native Linux run [49742611344](https://github.com/seifreed/r2morph/actions/runs/49742611344) passed all 167 exact PatternSubstitution cases, including −1/−8 result and encoding parity, live-CF rejection, probability-zero identity, and write/validation rollback. The exact ELF x86-64 `mov ebx, 0` → `xor ebx, ebx` profile is bounded stable when carry is dead: Linux run [49729126660](https://github.com/seifreed/r2morph/actions/runs/49729126660) passed 28 exact cases for value/flag parity, live-CF rejection, probability-zero identity, partial-write rollback, and validator rejection. The exact ELF x86-64 `mov eax, 0` → `xor eax, eax` profile is bounded stable for its pinned fixture. Linux CI run [49718840665, job 153157166743](https://github.com/seifreed/r2morph/actions/runs/49718840665/job/153157166743) passed all 86 PatternSubstitution cases, including exact `31 c0 90 90 90` bytes, native parity, live-CF rejection, probability-zero identity, and partial-write and validator rollback for this profile. The pinned ELF x86-64 zeroing profile is bounded stable for all 15 general-purpose destination registers other than RSP: Linux CI run [49735033915](https://github.com/seifreed/r2morph/actions/runs/49735033915) passed 75 exact cases for `mov reg, 0` → `xor reg, reg`, native result parity, live-CF rejection, exact encodings, probability-zero identity, and transaction rollback. The complete 161-case gate passed without skips. The exact `mov eax, ecx` → `lea eax, [rcx]` ELF x86-64 profile is bounded stable for its two-byte, relocation-free encoding. Native Linux run [49706258953, job 153115542461](https://github.com/seifreed/r2morph/actions/runs/49706258953/job/153115542461) passed 23 cases for value/flag parity, probability-zero identity, partial-write rollback, and validator rejection. `ADD rax, 7` → `LEA rax, [rax + 7]` is now bounded stable:
Linux CI run [49696493346, job 153082939030](https://github.com/seifreed/r2morph/actions/runs/49696493346/job/153082939030)
passed 30 exact native cases, including output parity and full-image rollback
after partial write and validator rejection for this rewrite. The exact ELF x86-64 `mov ebx, edx` → `lea ebx, [rdx]` profile is bounded stable for its pinned fixture: [Linux CI run 49711146164, job 153131723213](https://github.com/seifreed/r2morph/actions/runs/49711146164/job/153131723213) passed all 77 required native PatternSubstitution cases, including the two-byte `89 d3` encoding guard, 20 value/flag pairs, probability-zero identity, and write/validation rollback for this profile.
The `add rcx, 3` → `lea rcx, [rcx + 3]` ELF x86-64 profile is bounded stable for its pinned fixture. Linux CI run [49713974816, job 153141070879](https://github.com/seifreed/r2morph/actions/runs/49713974816/job/153141070879) passed all 81 PatternSubstitution cases, including native result parity, probability-zero identity, partial-write rollback, and validator rejection for this profile. The exact ELF x86-64 `mov rax, rbx` → `lea rax, [rbx]` profile is bounded stable: Linux run [49727809942](https://github.com/seifreed/r2morph/actions/runs/49727809942) passed all 23 exact cases for register/flag parity, exact encodings, probability-zero identity, partial-write rollback, and validator rejection.
Flag-changing replacements such as ADD-to-LEA require flags to be proven dead;
when flags may be read, only modeled flag-compatible replacements are allowed.
Small signed ADD/SUB chain generators use INC/DEC in the direction of the
immediate; flag-liveness checks still decide whether the resulting sequence is
safe to apply. Linux CI run [49767485618](https://github.com/seifreed/r2morph/actions/runs/49767485618)
passed all 169 exact PatternSubstitution cases, including native parity for
`add edi, -1` → `dec edi` and `sub edi, -1` → `inc edi`. The JUnit evidence
artifact SHA-256 is `738172b330101081e6c2725ce02640fbf428c3ee69d73b7ec3469f300be1f4fb`.
Junk generation stops after bounded retries when no encodable gadget fits, so
it can return a shorter block instead of hanging. See the contract for scope
and limits. API hashing
resolves PE x86 and x86-64 executable exports by hash through the PEB, with
Unicorn fixtures. When no import jump thunk is found, x86/x64 can use an
original direct IAT call only after its encoded operand is checked against the
import slot; the runtime resolver then dereferences that verified slot. PE x86
call rewriting also clears any matching HIGHLOW relocation so ASLR does not
alter the new relative-call displacement.
Regression tests also simulate rebasing and partial-write rollback for the
relocation entry and rewritten call bytes.
PE ARMNT Thumb resolves direct exports from the requested loader DLL, with
Unicorn fixtures across all five hash algorithms. ARMNT requires a verified
original import thunk and a branch-over `.text` NOP cave; forwarded or
unresolved exports fall back through that thunk. PE DLL behavior for x86/x64,
native Windows execution of the direct-IAT fallback, and the other
target-specific resolver implementations remain open.
Its forwarded-import fallback uses the loaded image base and verified thunk RVA,
so it does not depend on the preferred PE image base.
PE x86-64 cave selection is restricted to up to 64 KiB of NOPs in executable
`.text`, guarded by a verified rel32 branch to `ret`, with no interior xrefs.
CI now includes a native Windows execution check for this resolver.
ELF x86-64 API hashing now dispatches call sites by hash to existing PLT entries
and preserves SysV call arguments, including `AL` for variadic calls. The loader
still resolves those imports by name; this pass does not hide imported names or
resolve exports independently. Linux CI run [49520211593, job 152458133025](https://github.com/seifreed/r2morph/actions/runs/49520211593/job/152458133025)
passed native variadic-call parity and dispatcher rollback cases for its pinned
fixture; other import and PLT layouts remain outside this evidence.
ELF ARM32/A32 APIHashing is bounded to a pinned static `ET_EXEC` fixture under
Unicorn. The same Linux job passed its [26-case APIHashing JUnit evidence](https://github.com/seifreed/r2morph/actions/runs/49520211593/artifacts/16868794456)
(SHA-256 `bc1627f1524a164825967210081a697480dcc10d0c20fa492970e26297dc92fd`)
for call parity, metadata and address validation, no-op behavior, and
transaction rollback. Native ARM execution and dynamic API resolution are not
claimed.
Full control-flow flattening now rewrites only a closed, memory-free ELF
x86-64 leaf-function profile. Native integration cases now compare output and
defined branch flags and verify rollback after validation rejection. Both
passed in a pinned Debian 13.8 x86-64 container with Radare2 6.2.6; the full
compatibility-corpus gate is still required before promotion.
ELF x86-32 currently has a narrower CFF smoke: it replaces an unreferenced
NOP run of at most 64 bytes with flag-preserving identity instructions, only
when interior xrefs are available and absent, and checks a dependent
conditional branch at native runtime. This does not claim dispatcher-based
flattening support for x86-32. The x86-32 polymorphic-engine smoke also selects
a deterministic instruction-substitution stage and checks native exit parity.
The Linux x86-32 evidence job requires native compatibility execution for
the DataFlowMutation, BlockReordering, and AntiDisassembly fixtures.
BlockReordering and AntiDisassembly have exact gates for execution parity,
probability-zero image identity, partial-write rollback, and validator-rejection
rollback. AntiDisassembly is stable only for its tested code-cave fixture.
ELF x86-32 OpaquePredicates is supported only for its tested cave fixture.
Other x86-32 pass cells are supported only within the profiles and evidence
listed in the support matrix. ELF x86-32 PolymorphicEngine is supported for its
pinned native fixture and tested substitution stage; other fixtures and stage
combinations are outside that profile.
ELF x86-64 block reordering now has an exact Linux native gate: the positive
case requires a real block move and compares process output across nine inputs,
while the zero-probability case must leave the image byte-identical. ELF AArch64
block reordering is also covered by a required native Linux ARM64 gate for
execution parity, zero-probability no-op, partial-write recovery, and validation
rejection; its support remains limited to the documented static ET_EXEC profile.
ELF x86-32 NOP checks now cover MOV, LEA, and XCHG self-operations, optimized
compiler output, unsafe subregister rejection, disassembly failure, and
validation rollback. They also verify probability-zero no-op and recovery from
a partial write. The required Linux native gate passed all 10 cases in [run
49914124959, job 153838560907](https://github.com/seifreed/r2morph/actions/runs/49914124959/job/153838560907).
Code virtualization now has a Linux ELF x86-64 PIE integration case that
checks a real application function is virtualized, PLT thunks are skipped, and
native output and exit status stay unchanged. That focused case passed in [run
48980841946, Integration Tests job 150653339234](https://github.com/seifreed/r2morph/actions/runs/48980841946/job/150653339234);
the containing job failed on other cases, so the overall integration gate
remained open.
The pinned ELF AArch64 Unicorn fixture also checks probability-zero identity
and complete rollback, including removal of the pending mutation record, when
validation raises. A required Linux Python 3.12 gate checks all 17 exact
fixture cases, including loader rejection and rollback. The support cell is
limited to this fixture profile; native AArch64 execution and general ELF
layouts remain unverified.

### Other formats and architectures

All declared target cells are supported within their documented evidence boundaries. Other non-official cells are
supported only within their documented fixture and evidence boundaries; some
evidence is structural or emulated and does not establish support for every
binary or native runtime parity. Check the exact pass/format/architecture cell in the
[support matrix](docs/support-matrix.json) and the measured cases in the
[compatibility corpus](docs/compatibility-corpus.md).
ELF ARM32/A32 OpaquePredicates is bounded stable for its pinned static
executable fixture under Unicorn. Linux run
[49453329131](https://github.com/seifreed/r2morph/actions/runs/49453329131),
job [152232395403](https://github.com/seifreed/r2morph/actions/runs/49453329131/job/152232395403),
passed eight exact cases: full-state parity over 64 input/flag combinations,
unsupported-candidate and loader rejection, probability-zero identity,
partial-write rollback, and validator rejection or exception rollback. Native
ARM execution and other predicate shapes are not claimed.
ELF AArch64 StringObfuscation is bounded stable for its pinned static fixture.
Linux ARM64 run [49446213138, job 152210328457](https://github.com/seifreed/r2morph/actions/runs/49446213138/job/152210328457)
passed execution parity, write-scope, probability-zero, partial-write, and
validator rejection/exception rollback checks. Active strings and other ELF
layouts are not covered.
Mach-O x86-64 StringObfuscation is bounded stable for its pinned fixture.
Native Intel run [49450008306, job 152220837629](https://github.com/seifreed/r2morph/actions/runs/49450008306/job/152220837629)
passed five exact cases for execution parity, probability-zero identity,
partial-write rollback, and validator rejection/exception rollback. Other
Mach-O layouts are not covered.

The eight bounded profiles tracked by the Linux CI gates are recorded as
supported in the [support matrix](docs/support-matrix.json), each within its
documented fixture and input limits. Independent ELF ARM32/A32 gates in run
[49387833463](https://github.com/seifreed/r2morph/actions/runs/49387833463)
passed for [`ControlFlowFlattening`](https://github.com/seifreed/r2morph/actions/runs/49387833463/job/152007179410),
[`DataFlowMutation`](https://github.com/seifreed/r2morph/actions/runs/49387833463/job/152007180564),
[`InstructionExpansion`](https://github.com/seifreed/r2morph/actions/runs/49387833463/job/152007180111),
and [`Substitution`/`RegisterSubstitution`](https://github.com/seifreed/r2morph/actions/runs/49387833463/job/152007180766).
The earlier
[49383873449, job 151993174493](https://github.com/seifreed/r2morph/actions/runs/49383873449/job/151993174493)
passed eight exact QEMU cases for the substitution profiles, covering state
and execution parity, probability-zero identity, partial-write rollback, and
validator rejection. Run
[49383873449, job 151993174528](https://github.com/seifreed/r2morph/actions/runs/49383873449/job/151993174528)
passed six Mach-O ARM32 `InstructionExpansion` cases covering all 16 NZCV
states, bounded changed bytes, probability-zero identity, unsafe-candidate
rejection, partial-write rollback, and validation rejection and exception
rollback. Native ARM hardware, linked Mach-O images, and arbitrary instruction
patterns are not claimed. See the matrix and pass-maturity table for the exact
scope of each supported cell.

Mach-O ARM32 `InstructionSubstitution` is bounded stable only for one pinned
ARMv7 object and its same-width `mov r2, r2` to `bic r2, r2, #0` rewrite. Linux
CI run [49393052625, job 152023264770](https://github.com/seifreed/r2morph/actions/runs/49393052625/job/152023264770)
passed five exact cases covering all 16 NZCV states, probability-zero identity,
partial-write rollback, and validator rejection and exception rollback. Other
instruction patterns, linked images, and native ARM execution are not claimed.

Mach-O ARM32 `RegisterSubstitution` is bounded stable for one pinned object and
the `mov r2, r2` to `mov r1, r1` rewrite. Linux CI run
[49397040521, job 152039955286](https://github.com/seifreed/r2morph/actions/runs/49397040521/job/152039955286)
passed five exact cases checking all 16 NZCV states, probability-zero identity,
partial-write rollback, and validator rejection and exception rollback. Other
register patterns, linked images, and native ARM execution are not claimed.

PE ARMNT Thumb `InstructionSubstitution` is bounded stable for its pinned PE32
Thumb NOP rewrite under Unicorn. Mach-O i386 `RegisterSubstitution` is bounded
stable for one pinned `mov ecx, ecx` to `mov edx, edx` object rewrite, and
`DeadCodeInjection` for one pinned two-byte NOP-to-self-MOV padding rewrite.
Linux CI run [49401234744, job 152051586720](https://github.com/seifreed/r2morph/actions/runs/49401234744/job/152051586720)
passed five exact cases for each profile, including parity, no-op or unsafe-input
handling, and rollback. These results do not establish native Windows ARMNT or
macOS i386 process execution, other rewrites, or arbitrary object layouts.

Mach-O i386 `InstructionSubstitution` is bounded stable for one pinned
`mov eax, eax` to `nop; nop` object rewrite. Mach-O i386 `BlockReordering` is
bounded stable for one four-block leaf object, and Mach-O ARM32/A32
`BlockReordering` for one pinned four-block A32 leaf. Linux CI run
[49404034238, job 152061846333](https://github.com/seifreed/r2morph/actions/runs/49404034238/job/152061846333)
passed the exact five-, four-, and six-case gates, respectively. ARM32 writes
are read back and restored after a partial write. These emulator/object
profiles do not claim native macOS or ARM process execution or other CFGs.

PE ARMNT Thumb `RegisterSubstitution`, `ControlFlowFlattening`, and
`AntiDisassembly` are supported for their pinned Thumb fixtures. The tests do
not establish native Windows ARM execution or general PE ARMNT support.

PE ARMNT Thumb `StringObfuscation` is bounded stable for one pinned PE32 fixture
under Unicorn. [Linux run 49425239020, job
152138591651](https://github.com/seifreed/r2morph/actions/runs/49425239020/job/152138591651)
passed five exact cases for unreferenced-string mutation scope, probability-zero
identity, and rollback after partial writes or validator failures. Native
Windows ARM execution and other PE ARMNT layouts are not covered.

ELF AArch64 OpaquePredicates is bounded stable for its pinned branch-over-RET
fixture under Unicorn. Linux run [49240614689](https://github.com/seifreed/r2morph/actions/runs/49240614689)
passed six exact cases for modeled-state parity, unsafe-sequence and interior-xref
rejection, probability-zero identity, validator rollback, and partial-write
rollback. Native AArch64 execution and general ELF layouts are not claimed.
Mach-O ARM64 OpaquePredicates is bounded stable for its pinned object fixture
under Unicorn. Linux run
[49460858615, job 152259577407](https://github.com/seifreed/r2morph/actions/runs/49460858615/job/152259577407)
passed six exact cases for state parity, unsafe-entry rejection,
probability-zero identity, partial-write rollback, and validator rejection or
exception. The [JUnit artifact](https://github.com/seifreed/r2morph/actions/runs/49460858615/artifacts/16842119959)
has SHA-256 `fdd446b8391d1adb01e8d50be3619e6e6fe01179c195bb0841e8556d1be58970`.
Native AArch64 execution and other Mach-O layouts are not claimed.
Mach-O ARM64 ShortJumpPatching is bounded stable for its pinned object profile
under Unicorn. [CI run 49474203480, job 152302203731](https://github.com/seifreed/r2morph/actions/runs/49474203480/job/152302203731)
passed six exact cases for branch-state parity, probability-zero identity,
no-NOP-slack rejection, and full-image rollback after partial writes or
validator failures. Native Apple Silicon execution and other Mach-O layouts
are not claimed.
Mach-O ARM32 Thumb ShortJumpPatching is bounded stable for its pinned
one-symbol, CBZ-plus-NOP object under Unicorn. [CI run 49474203480, job
152302203782](https://github.com/seifreed/r2morph/actions/runs/49474203480/job/152302203782)
passed 12 exact cases covering Thumb entry validation, unsafe slack and
relocation rejection, CPU-header mismatch, probability-zero identity, and
full-image rollback. Native ARM execution and other branch layouts are not
claimed.
PE AArch64 ImportObfuscation is bounded stable for its pinned PE32+ fixture
under Linux Unicorn. CI run
[49479993773, job 152322568065](https://github.com/seifreed/r2morph/actions/runs/49479993773/job/152322568065)
passed ten exact cases. The profile rejects PE machine mismatches and malformed
cave disassembly before writing, and the gate covers the direct-call fixture,
guarded-cave rejection, probability-zero identity, and full-image rollback
after writes or validator failures. Native Windows ARM64 execution is not
claimed.
PE ARMNT Thumb ImportObfuscation is bounded stable for its pinned PE32 fixture
under Unicorn. [CI run 49474203480, job 152302203959](https://github.com/seifreed/r2morph/actions/runs/49474203480/job/152302203959)
passed ten exact cases for call parity, guarded-cave rejection, probability-zero
identity, write and validation rollback, machine validation, and malformed
disassembly. Native Windows ARM execution is not claimed.
PolymorphicEngine target cells are supported only within their verified
fixture and enabled-stage profiles. Linux CI run
[49499546289](https://github.com/seifreed/r2morph/actions/runs/49499546289)
passed the exact gates for ELF x86-32, ARM32/A32, and AArch64; PE ARM64 and
ARMNT Thumb; and Mach-O i386, x86-64, ARM32, and ARM64. The ELF AArch64 gate
builds its fixture with Clang and LLD. These gates check observable parity,
disabled-stage no-op behavior, and rollback on failure. They do not establish
support for arbitrary stage combinations or native execution on every target.
Substitution profiles run with a pinned child probability in evidence tests;
validator exceptions propagate after restoring the current instruction so the
engine can roll back the complete file.
ELF ARM32/A32 APIHashing is bounded stable for its pinned static fixture under
Unicorn. Linux run [49520211593, job 152458133025](https://github.com/seifreed/r2morph/actions/runs/49520211593/job/152458133025)
passed 26 exact cases for call parity, metadata/address validation, no-op
behavior, and transaction rollback. Its [JUnit artifact](https://github.com/seifreed/r2morph/actions/runs/49520211593/artifacts/16868794456)
has SHA-256 `bc1627f1524a164825967210081a697480dcc10d0c20fa492970e26297dc92fd`.
Clang builds the fixture and Unicorn models the PLT; native loader resolution
and ARM execution are not claimed.
Mach-O i386 `APIHashing` is bounded stable only for its pinned synthetic-import
fixture under Linux Unicorn. CI run
[49479993773, job 152322568361](https://github.com/seifreed/r2morph/actions/runs/49479993773/job/152322568361)
passed nine exact cases for import-call observables, non-call-reference
rejection, no-op behavior, partial-write and validation rollback, and failure
when rollback cannot be verified. The fixture does not prove dyld binding or
native i386 execution. Mach-O ARM32/A32 `APIHashing` is bounded
stable only for its pinned synthetic import-metadata fixture under Unicorn. [CI run 49474203480, job
152302204089](https://github.com/seifreed/r2morph/actions/runs/49474203480/job/152302204089)
passed 13 exact cases for call parity, metadata/address validation, no-op and
unsafe-cave behavior, and transaction rollback. This does not prove dyld
binding or native ARM execution.
PE AArch64 SelfModifyingCode is bounded stable for its pinned PE32+ fixture
under Unicorn. [CI run 49474203480, job 152302203949](https://github.com/seifreed/r2morph/actions/runs/49474203480/job/152302203949)
passed ten exact cases for preferred and rebased execution, probability-zero
identity, unsafe-address rejection, write rollback, and validator rollback.
Native Windows ARM64 is not claimed.
PE ARMNT Thumb SelfModifyingCode is bounded stable only for its pinned PE32
fixture under Linux Unicorn. CI run
[49479993773, job 152322568700](https://github.com/seifreed/r2morph/actions/runs/49479993773/job/152322568700)
passed 31 exact cases for register, stack, CPSR, and page-protection parity,
machine rejection, probability-zero identity, partial rollback at the
cave/body/entry, and validator rejection or exception. `VirtualProtect` is
emulated; native Windows ARM execution is not claimed.
Mach-O ARM32/A32 CodeMobility is bounded stable for its pinned object fixture
under Unicorn. [CI run 49474203480, job 152302204129](https://github.com/seifreed/r2morph/actions/runs/49474203480/job/152302204129)
passed eight exact cases for state parity, unsafe-layout rejection,
probability-zero identity, partial-write rollback, and validator rollback.
Mach-O AArch64 CodeMobility is bounded stable for its pinned `MH_OBJECT` fixture
under Unicorn. CI run
[49479993773, job 152322568854](https://github.com/seifreed/r2morph/actions/runs/49479993773/job/152322568854)
passed seven exact cases for state parity, unsafe-reference and unwind-section
rejection, probability-zero identity, and transaction rollback. Native ARM and
dyld behavior are not claimed.
Mach-O x86-64 CodeMobility is bounded stable for its pinned native Intel macOS
fixture. [CI run 49474203242, job 152301703890](https://github.com/seifreed/r2morph/actions/runs/49474203242/job/152301703890)
passed its native gate for execution parity, probability-zero identity,
partial-write rollback, and validator rejection or exception. Local Rosetta
evidence is not used as Intel CI evidence.
PE x86-64 CodeVirtualization is bounded stable only for its pinned fixed-base
register-only fixture under Unicorn. CI run
[49945074991, job 153942895983](https://github.com/seifreed/r2morph/actions/runs/49945074991/job/153942895983)
passed nine exact cases for state parity, relocation/unwind and unsafe-cave
rejection, probability-zero identity, partial-write rollback, and validator
rollback. Native Windows execution and other PE layouts are not claimed.
Mach-O x86-64 CodeVirtualization is bounded stable only for its pinned
fixed-image fixture under Unicorn. Its CI gate requires all 11 exact cases for
ABI state parity, unsupported-image and cave-reference rejection,
probability-zero identity, write rollback, and validator rejection or exception.
The latest run [49945074991, job 153942894154](https://github.com/seifreed/r2morph/actions/runs/49945074991/job/153942894154)
passed the full gate. Native macOS execution and other image layouts are not
claimed.
Mach-O i386 `CodeVirtualization` is bounded stable only for its pinned fixture
under Linux Unicorn. [CI run 49487099525, job
152346891632](https://github.com/seifreed/r2morph/actions/runs/49487099525/job/152346891632)
passed eight exact cases for ABI-state parity, no-op behavior, PIE and mismatched
CPU/subtype rejection without writes, partial-write rollback, and validation
rollback. Native execution and other image layouts are not claimed.
Mach-O ARM32/A32 ShortJumpPatching now verifies the on-disk CPU type and subtype
before trusting disassembler metadata. Its 12-case gate is fixture-emulated;
native Apple ARM execution is not claimed. Mach-O ARM32/A32 FunctionOutlining
is bounded stable only for its pinned relocatable object under Linux Unicorn.
CI run
[49479993773, job 152322568809](https://github.com/seifreed/r2morph/actions/runs/49479993773/job/152322568809)
passed nine exact cases for state parity, unsafe and unavailable-xref rejection,
probability-zero identity, and transaction rollback. Linked images and native
ARM execution are not claimed.
Mach-O i386 FunctionOutlining is bounded stable for its pinned relocatable
object under Unicorn. [CI run 49474203480, job 152302204154](https://github.com/seifreed/r2morph/actions/runs/49474203480/job/152302204154)
passed its exact gate for state parity, reference rejection, probability-zero
identity, and rollback. Mach-O ARM32/A32 ConstantUnfolding is bounded stable
only for its pinned relocatable object under Linux Unicorn. CI run
[49479993773, job 152322568662](https://github.com/seifreed/r2morph/actions/runs/49479993773/job/152322568662)
passed seven exact cases for the rewrite, probability-zero identity,
partial-write and validation rollback, and CPU-type/subtype mismatch rejection.
Mach-O x86-64 ConstantUnfolding is bounded stable only for its pinned
relocatable object under Linux Unicorn. CI run
[49479993773, job 152322568797](https://github.com/seifreed/r2morph/actions/runs/49479993773/job/152322568797)
passed nine exact cases for state parity, live-flag rejection, no-op behavior,
transaction rollback, CPU type/subtype mismatch rejection, and acceptance of
the valid `x86_64h` subtype. Both Mach-O profiles verify on-disk CPU headers
against disassembler metadata. These use pinned relocatable objects and
emulation; they do not establish linked-image or native ARM execution support.
Mach-O i386 StackStrings is bounded stable for its pinned object fixture under
Unicorn. [CI run 49474203480, job 152302204223](https://github.com/seifreed/r2morph/actions/runs/49474203480/job/152302204223)
passed six exact cases for output parity, unsupported-reference rejection,
probability-zero identity, and transaction rollback. Its target check requires
a little-endian i386 object header. Mach-O x86-64 StackStrings is bounded stable
for its pinned native Intel fixture; [CI run 49474203242, job 152301704218](https://github.com/seifreed/r2morph/actions/runs/49474203242/job/152301704218)
passed its native gate. Local Rosetta results are not used as Intel evidence.
ELF x86-32 StackStrings likewise requires a fixed little-endian i386 executable
rather than a PIE.
PE AArch64 control-flow flattening is bounded stable only for its pinned
NOP-sled fixture under Unicorn. Its Windows Python 3.12 gate passed semantic
parity, probability-zero identity, partial-write rollback, validator rejection,
and validator-exception rollback; native Windows ARM64 execution and other PE
layouts are not claimed.
PE ARMNT Thumb DataFlowMutation is bounded stable only for its pinned PE32
fixture under Unicorn. Its Linux Python 3.12 gate passed six required cases for
supported-leaf ABI parity, wrong-machine rejection, probability-zero identity,
partial-write rollback, and validator rejection/exception rollback. Validator
exceptions retain their cause and are re-raised after rollback. Native Windows
ARMNT execution and other Thumb functions are not claimed.
PE ARMNT Thumb StackStrings is bounded stable only for its two tested literal
encodings under Unicorn. The Linux Python 3.12 gate [151467917878 in run
49234477144](https://github.com/seifreed/r2morph/actions/runs/49234477144/job/151467917878)
passed eight required cases covering execution parity, unsupported encoding
and layout rejection, probability-zero identity, partial-write rollback,
validator rejection/exception, and stack alignment. Native Windows ARM
execution and other Thumb code are not claimed.
PE AArch64 BlockReordering is supported only for its pinned contiguous leaf
fixture and tested instruction profile. Its base-relocation safety check reads
the PE directory directly, so it does not require optional LIEF; malformed or
unmappable relocation data is rejected. The Windows ARM64 gate is recorded in
the stable-cells table above; broader PE ARM64 layouts remain unverified.
Mach-O x86-64 ImportObfuscation is bounded stable only for its pinned direct
`puts` fixture. Native macOS Intel run [49162786439](https://github.com/seifreed/r2morph/actions/runs/49162786439)
passed seven cases, including call-site and stub rollback and validation
failure handling. Broader import patterns remain unverified.
Mach-O x86-64 APIHashing is bounded stable only for its pinned direct-import
fixture; the [Intel APIHashing job in run 49215843010](https://github.com/seifreed/r2morph/actions/runs/49215843010/job/151406106345)
passed five exact cases. Other imports and call-site layouts remain unverified.
Mach-O x86-64 NOP insertion is bounded stable for its tested native fixture;
its Intel gate checks native parity, byte-identical no-op behavior,
partial-write and failed-readback rollback, and full-image rollback after
validator rejection and exceptions. Other NOP profiles remain unverified.
ELF ARM32/A32 AntiDisassembly, ImportObfuscation, and StackStrings are bounded
stable only for their pinned static `ET_EXEC` fixtures under Unicorn. Their
exact Linux gate results are listed above; no native ARM runtime, dynamic
loader resolution, general ELF coverage, or ARM32 Thumb support is implied.
ELF ARM32/A32 BlockReordering is supported only for the tested static
`ET_EXEC` leaf-function profile. Its required Linux gate checks full emulated
state, unsafe-image rejection, no-op behavior, write/readback rollback, and
validation rejection. Its behavior is tested with Unicorn, not a native ARM
loader; broader ELF inputs are not covered.
ELF ARM32/A32 SelfModifyingCode is bounded stable only for its pinned static
`ET_EXEC` A32 fixture. The Unicorn gate checks all 16 NZCV states, exact
RW-then-RX page transitions, cache flush, output and preserved state, plus
probability-zero identity, transactional rollback, and rejection of dynamic,
relocatable, non-EABI-v5, execute-only, or unsafe-initialization inputs. It
does not claim native ARM execution or general ELF loader coverage.
ELF ARM32/A32 FunctionOutlining is bounded stable only for its pinned static
`ET_EXEC` fixture. The Unicorn gate compares modeled registers, SP, LR, PC,
CPSR, and stack across 80 input/flag cases; it also checks a forced-draw
probability-zero no-op, non-`ET_EXEC`/loader/relocation/unwind/page-alias
rejection, incoming references, declared cave symbols, and partial-write
rollback. Native ARM execution and general ELF support are not claimed.
ELF AArch64 FunctionOutlining is bounded stable only for its pinned static
`ET_EXEC` Unicorn fixture; native AArch64 execution and general ELF layouts are
not claimed.
ELF ARM32/A32 PatternSubstitution is bounded stable only for the pinned
relocatable object fixture's `mov r4, #0` to flag-neutral `eor r4, r4, r4`
rewrite. Unicorn checks all NZCV states; the gate also verifies exact changed
bytes, rejects the flag-setting form, forces a zero-draw probability-zero
no-op, and restores a partial write. This does not claim support for other
patterns or native ARM execution.
PE AArch64 NOP insertion is stable for its bounded, verified instruction
rewrites: the native Windows ARM64 gate passed two hash-pinned fixtures,
zero-probability cases, unsupported-branch checks, write/readback failures,
and validation rollback in run [49025121094](https://github.com/seifreed/r2morph/actions/runs/49025121094).
ELF AArch64 NOP checks now cover multiple instruction layouts, unsafe branches,
zero probability, partial writes, and validation rollback. Linux ARM64 CI must
run these cases before their support status changes.
Mach-O i386 NOP is restricted to relocatable object files. Mach-O ARM32 NOP is
restricted to little-endian ARMv7 relocatable objects. Both profiles check
object layout, emulated state, zero-probability no-ops, rejection without
writes, and rollback; they do not support linked executable images. The macOS
Intel gate now requires all 17 exact object-profile cases before these bounded
profiles are promoted.
PE x86 NOP checks now compare optimized and unoptimized fixtures, exact write
locations, and execution results; unsafe subregisters and callee-saved
registers stay unchanged. Zero-probability and validation-rollback cases are
included in the native Windows gate.
PE AArch64 register substitution now checks 48 caller-state/flag combinations,
zero-probability behavior, call-containing functions, and validator rollback;
the native Windows ARM64 run [49045701395](https://github.com/seifreed/r2morph/actions/runs/49045701395) passed these checks and two executable fixtures. Stable support skips functions containing calls.
PE x86-64 instruction substitution now checks live carry, optimized output,
zero-probability no-op, validation rollback, and partial-write rollback; all four
native Windows cases passed in run [49055810266](https://github.com/seifreed/r2morph/actions/runs/49055810266). The width-safe x86-64 NOP-equivalent selection also passed all four cases on native Windows in [run 49940939469, job 153928670344](https://github.com/seifreed/r2morph/actions/runs/49940939469/job/153928670344).
Failed or partial writes restore and verify the original instruction bytes;
focused transaction tests also cover write rejection, write exceptions, and an
unverifiable rollback.
PE x86 instruction substitution is now supported for the covered carry-safe
replacement profile. Native Windows run [49055810266](https://github.com/seifreed/r2morph/actions/runs/49055810266)
passed output parity, zero-probability, validation-rejection, and partial-write
rollback cases.
When a rollback reloads a binary, it now repeats the caller's selected analysis
level instead of silently upgrading it to the full `aaa` analysis.
PE x86-64 register substitution now has bounded native cases for optimized
output with live carry, zero-probability no-op, validation rollback, and
partial-write rollback. Its dedicated native Windows JUnit gate passed in run
[49055810266](https://github.com/seifreed/r2morph/actions/runs/49055810266).
PE x86 register substitution is now supported for the covered liveness-safe
ECX-to-EDX profile. The same Windows run passed carry-branch parity,
zero-probability, validation-rejection, and partial-write rollback cases.
PE x86 and x86-64 instruction expansion are supported for the tested
`shl eax, 1` to `add eax, eax` rewrite. Native Windows run [49055810266](https://github.com/seifreed/r2morph/actions/runs/49055810266)
passed output parity, zero-probability, validation-rejection, and partial-write
rollback cases on both architectures.
PE ARM64 instruction substitution honors zero probability and restores the
original instruction after a failed or partial write. Its native Windows ARM64
gate also checks validator rejection and whole-image rollback before its
support status changes.
ELF AArch64 register substitution is stable for its bounded leaf-function
profile. The native ARM64 gate passed carry and wraparound inputs,
zero-probability, validation-rejection, and partial-write rollback cases in run
[49035814109](https://github.com/seifreed/r2morph/actions/runs/49035814109).
Functions containing calls are skipped because interprocedural ABI liveness is
not established; this does not claim general AArch64 parity.
Conditional-select rewrites update only register fields to preserve condition
bits when the assembler emits a different condition. Native Linux ARM64 carry
and wraparound fixtures pass after this correction; the evidence remains
limited to the tested leaf-function patterns.
PE x86-64 block reordering restores and verifies the complete original
function bytes when a write is rejected or raises after a partial write. The
bounded native Windows profile passed output parity and both rollback cases in
run [49058098389](https://github.com/seifreed/r2morph/actions/runs/49058098389).
The 32-bit PE x86 profile passed its native Windows WoW64 gate in CI run
[49523592385, job 152469424091](https://github.com/seifreed/r2morph/actions/runs/49523592385/job/152469424091): four exact cases cover native output parity,
probability-zero byte identity, partial-write rollback, and write-exception
rollback.

## Validation and optional tools

- **Structural validation** checks binary structure.
- **Runtime validation** compares observable behavior when the binary can run
  in the selected environment.
- **VM semantic campaign** runs original and mutated ELF fixtures with bounded
  execution timeouts; the CLI defaults to 5 seconds, CI uses 30 seconds, and
  campaign reports record the timeout used.
- **Symbolic validation** uses optional angr for a bounded, advisory check; it
  is not a proof of equivalence.
- **CFG checks** run as internal mutation checks. They are not a separate,
  general-purpose validation mode.
- **Frida instrumentation** and devirtualization helpers are optional analysis
  components. CFO simplification and binary rewriting are incomplete.

## More information

The scale workflow can build a pinned Linux x86-64 corpus from eight upstream
projects, then archive the binaries, manifest, and report. It covers C, C++,
Rust, and Go with and without symbols, below and above 50 MiB. It measures each
binary/pass pair on an independent runner and merges the shards with their
runner metadata. Each repeat has a 60-minute limit; failed measurements mark
the job failed while preserving its report for diagnosis. Representative
measurements are still pending and block 1.0 readiness. A previous successful
scale run can be selected by run ID to reuse its pinned corpus instead of
rebuilding it; the workflow rechecks binary hashes and profile metadata before
measuring the current source. Rust corpus builds use at most two Cargo jobs to
limit peak resource use. The builder creates
stripped copies from source-built binaries and
verifies the symbol and size profiles before measurement, including projects
whose build defaults strip their symbol table. Check the manifest's license
field before redistributing a corpus artifact; its FFmpeg binary includes GPL
codec libraries. A pass can be omitted for an individual binary when it finds
no eligible function; readiness requires each representative pass to apply at
least once across the corpus.
Godot uses `debug_symbols=yes`; its symbol copy removes DWARF but retains
`.symtab`. FFmpeg uses an optimized `-O1` build and statically links x264,
x265, VPX, AOM, OpenJPEG, and WebP to cover its codec build profile without
padding the executable.
Scale manifests can supply `runtime_args` for non-interactive binaries; values
are passed directly to both original and transformed executions.
Reports omit absolute repository and binary paths on both POSIX and Windows hosts.
Register substitution bounds analysis to 256 eligible functions, evenly sampled
across larger function lists, so large binaries are not skipped wholesale.
It skips RIP-relative memory operands because reassembling them from the
function start could change their effective address.
ELF x86-64 CFF samples up to eight candidates per requested transformation,
with a hard cap of 256 attempts, to find eligible functions without scanning
the full candidate list during CFG rewriting.
The differential campaign reports pass applicability separately from semantic
failures; bounded profiles are also checked by dedicated fixtures.
Its Linux x86-64 performance corpus builds one native CFF dispatcher fixture
because the broad application corpus has no eligible CFF function.

- [Support matrix](docs/support-matrix.json)
- [Pass maturity and evidence](docs/pass-maturity.md)
- [Scale benchmark method](docs/scale-benchmark.md) (records and checks runner environment)
- [Compatibility corpus](docs/compatibility-corpus.md)
- [JSON report schema](r2morph/reporting/report_schema.json)
- [Changelog](CHANGELOG.md)

## License

MIT. See [LICENSE](LICENSE).
