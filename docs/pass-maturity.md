# Pass Maturity Contract

The release contract is per-pass and per-target. All 22 passes are Tier 1 on
the official Linux ELF x86-64 target, where native tests, runtime validation,
and the compatibility corpus provide evidence. Other target cells retain their
own preview or experimental status until their evidence supports promotion.
Preview PE, Mach-O, ARM, and AArch64 evidence does not imply parity with the
official Linux ELF x86-64 target.
Published resistance results are outside the active 1.0 objectives; historical
measurements remain informational, do not establish general resistance to
professional reverse engineering, and do not require new human review.

`target_cells` is the canonical support contract for each pass. Each entry
names one exact format and architecture pair and its `support_status`
(`supported`, `preview`, or `experimental`). The legacy `formats` and
`architectures` lists are projections of those cells; they must not be
cross-multiplied to infer additional combinations. Evidence is tracked
separately: a declared target without evidence remains unevidenced, and a pair
without a `target_cells` entry makes no support claim.
Probability gates use one half-open selection rule: a draw is selected only
when it is strictly below the configured probability. Probability zero is
therefore a no-op even if the random draw is exactly zero.

The compatibility corpus selection currently covers `BlockReordering`,
`CodeVirtualization`, `ConstantUnfolding`, `ControlFlowFlattening`,
`DataFlowMutation`, `DeadCodeInjection`, `InstructionExpansion`, `InstructionSubstitution`,
`NopInsertion`, `PatternSubstitution`, and `RegisterSubstitution`.

The continuous composition smoke exercises six directional pairs among
`NopInsertion`, `InstructionSubstitution`, and `ConstantUnfolding`, both orders
of `NopInsertion` with each of the eleven extended maturity passes, and fourteen
applied core-pass compositions on dedicated fixtures. It also checks both
`DataFlowMutation`/`NopInsertion` orders. The workflow requires all 44
directional pairs and all 47 real-fixture test cases. `StackStrings`
now has a native regression for its supported ELF x86-64 direct-call and optimized tail-jump rewrites;
references without a safe shape, unsupported encodings, and unavailable caves
remain explicit no-op cases.
The pass-ordering and runtime-preservation checks live in
`tests/integration/test_polymorphic_engine_real.py`. This closes the declared
two-pass order matrix; arbitrary pass-order combinations remain outside the
contract until they have equivalent real-fixture coverage.

| Pass | Status | Target | Current limitation | Evidence |
|---|---|---|---|---|
| NOP insertion | Tier 1 | Linux ELF x86-64; Linux ELF x86-32 and AArch64 bounded stable; Windows PE x86, x86-64 and ARM64 bounded stable; bounded stable Mach-O ARM64; bounded stable ELF ARM32/A32 and PE ARMNT Thumb; Mach-O x86-64 experimental; bounded stable Mach-O i386 and ARM32 object profiles | ELF x86-32 NOP is stable for the tested i386 instruction forms: native Linux run `49029982170` passed 10 execution, unsupported-form, optimized-output, probability-zero, and rollback cases on x86-64 with native i386 compatibility, without QEMU. ELF AArch64 NOP is stable within its tested layouts: native ARM64 Linux run `49029982170` passed execution, unsafe-branch, zero-probability, partial-write, and validator-rollback cases. The bounded PE ARM64 NOP cell passed two hash-pinned native fixtures plus zero-probability, unsupported-branch, partial-write, readback, and validation-rollback cases in run `49025121094`; this does not establish general PE parity. PE x86 and x86-64 NOP are limited to the safe instruction forms and optimized profiles covered by their native runs. Native Apple Silicon run `49072560878` passed four Mach-O ARM64 cases for output parity, probability-zero no-op, partial-write rollback, and validation-rejection rollback; support is stable only for the tested fixture profile. Mach-O i386 NOP is restricted to relocatable object files; Mach-O ARM32 NOP is restricted to little-endian ARMv7 relocatable objects. Both bounded profiles cover semantic state, object-layout preservation, unsupported executable rejection without writes, zero probability, validator rejection and exceptions, partial-write rollback, and write-readback failure. Neither profile claims linked executable-image support; the macOS Intel gate requires all 17 exact cases. ELF ARM32/A32 NOP is bounded stable only for its pinned static A32 fixture under QEMU user-mode: the required gate checks execution parity, exact instruction bytes and modeled state, probability-zero and unsafe-candidate no-ops, and partial-write rollback; native ARM execution and other NOP forms are not claimed. PE ARMNT Thumb NOP is bounded stable only for its hash-pinned PE32 fixture: Unicorn checks the rewrite over all 16 NZCV values, and the gate requires full-image no-op, validation rejection, and partial-write rollback; native Windows ARM execution and other Thumb rewrites are not claimed. | `tests/product_smoke`, `tests/integration`, `tests/integration/test_nop_insertion_pe_real.py`, `tests/integration/test_pe_arm64_nop_insertion.py`, `tests/integration/test_pe_x86_64_nop_native.py`, `tests/integration/test_elf_arm64_native.py`, `tests/integration/test_elf_x86_32_native.py`, `tests/integration/test_macho_arm32_nop_insertion.py`, `tests/integration/test_macho_x86_nop_insertion.py`, `tests/integration/test_mutation_nop_insertion_arm64.py`, `tests/integration/test_mutations_x86_compiled_binary.py`, `.github/workflows/ci.yml`
| Instruction substitution | Tier 1 | Linux ELF x86-64; bounded stable Linux ELF x86-32 and Windows PE x86, x86-64, and AArch64; bounded stable Mach-O ARM64 for its compiled control-flow fixture and Mach-O x86-64 for its pinned carry-preservation fixture; ELF ARM32, PE ARMNT Thumb, and Mach-O i386/ARM32 experimental; bounded stable ELF AArch64 | Rule coverage is ISA-specific. Native Linux x86-64 run `49091213026` passed ELF x86-32 execution parity, probability-zero full-image identity, and partial-write rollback for the tested i386 fixture; broader substitution rules remain experimental. Native Linux ARM64 run `49116723548` passed execution parity, probability-zero image identity, partial-write rollback, and validator-rejection rollback for the tested static fixture; this bounded profile does not establish support for other substitution rules. Native Windows run `49055810266` passed four PE x86 cases covering carry-dependent output parity, zero probability, validation rejection, and partial-write rollback; the bounded profile protects the tested live-carry operation. The same run passed four PE x86-64 cases covering live carry, optimized output, zero probability, validation rollback, and partial-write rollback. Native Windows ARM64 run `49071543735` passed output parity, probability-zero image preservation, validator-rejection rollback, and partial-write rollback for the tested fixture substitution; support is stable only for that bounded profile. Apple Silicon run `49098708031` passed native compiled-control-flow parity, probability-zero full-image identity, partial-write rollback, and validator-rejection rollback for the Mach-O ARM64 fixture. Native macOS Intel run `49192847007` passed five Mach-O x86-64 cases for output/carry parity, full-image no-op, partial-write rollback, and validation rollback on the pinned fixture. These bounded cells do not imply parity for other PE rules or ISAs | `tests/product_smoke`, `tests/integration`, `tests/integration/test_mutation_nop_insertion_arm64.py`, `tests/integration/test_nop_insertion_pe_real.py`, `tests/integration/test_pe_x86_64_instruction_substitution.py`, `tests/integration/test_pe_x86_instruction_substitution.py`, `tests/integration/test_elf_arm32_native.py`, `tests/integration/test_elf_arm64_native.py`, `tests/integration/test_elf_x86_32_native.py`, `tests/integration/test_mutations_x86_compiled_binary.py`, `.github/workflows/ci.yml` |
| Register substitution | Tier 1 | Linux ELF x86-64 and bounded-stable Linux ELF AArch64; bounded stable Windows PE x86 ECX-to-EDX and x86-64 substitution, plus a bounded stable PE ARM64 leaf-function profile; ELF ARM32; bounded stable ELF x86-32 for the tested single-register fixture; bounded stable Mach-O ARM64 for its tested register rewrite; PE ARMNT Thumb, and Mach-O x86-64/i386/ARM32 experimental | Requires proven liveness and ABI preservation. ELF AArch64 is bounded to leaf functions with liveness-proven substitutions; functions containing `bl`, `blr`, or `blx` are skipped because interprocedural ABI liveness is not established. Native Linux ARM64 run `49035814109` passed five dedicated cases covering carry and wraparound inputs, probability zero, validation rejection, and partial-write rollback. PE ARM64 compares caller-visible state over 48 caller-state/flag combinations and checks zero probability, call-containing functions, and validator rollback; native Windows run `49045701395` passed seven dedicated cases. PE x86 and x86-64 native Windows cases passed in run `49055810266`, including live carry/branch parity, probability zero, validation rejection, and failed/partial-write rollback. Native Linux run `49067057486` passed ELF x86-32 execution parity, full-image probability-zero no-op, and partial-write rollback for the tested single-register fixture. Apple Silicon run `49098708031` passed native execution parity, probability-zero full-image identity, partial-write rollback, and validator-rejection rollback for the Mach-O ARM64 tested register rewrite. Restore checks readback for every original range and raises `MutationRollbackError` if any range differs. Other preview evidence remains instruction- or fixture-bounded | `tests/product_smoke`, `tests/integration`, `tests/unit/test_register_substitution_transaction.py`, `tests/integration/test_elf_x86_32_native.py`, `tests/integration/test_pe_x86_64_register_substitution.py`, `tests/integration/test_pe_x86_register_substitution.py`, `tests/integration/test_nop_insertion_pe_real.py`, `tests/integration/test_pe_arm64_register_substitution.py`, `tests/integration/test_mutation_register_substitution_arm64.py`, `tests/integration/test_elf_arm32_native.py`, `tests/integration/test_elf_arm64_native.py`, `tests/integration/test_elf_x86_32_native.py`, `tests/integration/test_mutations_x86_compiled_binary.py`, `.github/workflows/ci.yml` |
| Instruction expansion | Tier 1 | Linux ELF x86-64; bounded stable Windows PE x86 and x86-64 for `shl eax, 1` → `add eax, eax`; bounded stable Windows PE ARM64 for `lsl w3, w3, 1` → `add w3, w3, w3`; bounded stable Mach-O ARM64 for the tested shift rewrite; bounded stable ELF x86-32 and AArch64 shift rewrites; ELF ARM32 and Mach-O x86-64 experimental | Native Windows run `49055810266` passed PE x86 and x86-64 output parity, zero-probability, validation-rejection, and partial-write rollback cases for the bounded EAX shift rewrite. Windows ARM64 run `49169839580` passed native output parity for the pinned four-byte LSL-to-ADD rewrite, full-image probability-zero no-op, validator-rejection rollback, and partial-write rollback. Apple Silicon run `49098708031` passed Mach-O ARM64 output parity for the tested shift rewrite, probability-zero full-image identity, partial-write rollback, and validator-rejection rollback. Native Linux run `49104576908` passed the required four-case gates for ELF x86-32 and AArch64: execution parity, probability-zero full-image identity, partial-write rollback, and validator-rejection rollback. Support is limited to the tested shift rewrite in each fixed fixture. Other evidence remains instruction- or fixture-bounded and does not imply target parity; unsupported instruction families fail closed | `tests/product_smoke/test_stable_mutations.py`, `tests/unit/test_instruction_expansion_helpers_contract.py`, `tests/integration/test_mutation_instruction_expansion_unsupported.py`, `tests/integration/test_pe_x86_instruction_expansion.py`, `tests/integration/test_pe_x86_64_instruction_expansion.py`, `tests/integration/test_pe_arm64_instruction_expansion.py`, `tests/integration/test_nop_insertion_pe_real.py`, `tests/integration/test_pe_arm64_opaque_predicates.py`, `.github/workflows/ci.yml`, `docs/compatibility-corpus.md` |
| Dead-code injection | Tier 1 | Linux ELF x86-64; bounded stable Windows PE ARM64 for one pinned NOP-to-self-MOV padding rewrite; bounded stable Windows PE x86/x86-64 and Mach-O ARM64 for the tested compiler-generated NOP-padding profile; other cells remain preview or experimental | Windows ARM64 run `49169839580` passed native output parity for replacing the fixture's single four-byte NOP with `mov x11, x11`, probability-zero full-image no-op, validator-rejection rollback, and partial-write rollback. The profile does not cover arbitrary NOP padding, other replacement instructions, or other PE ARM64 layouts. Mach-O ARM64 only replaces eligible fixed-fixture NOP padding with state-preserving instructions; Apple Silicon run `49098708031` passed native output parity, probability-zero full-image identity, partial-write rollback, and validator-rejection rollback. This does not establish support for arbitrary padding, other instruction patterns, or other Mach-O architectures | `tests/integration/test_macho_arm64_dead_code.py`, `tests/integration/test_pe_arm64_dead_code_injection.py`, `.github/workflows/ci.yml` |
| Short jump patching | Tier 1 | ELF x86-64; bounded stable Linux ELF x86-32 and Windows PE x86/x86-64; bounded stable macOS Intel Mach-O x86-64 for its pinned native fixture; other declared target combinations remain preview or experimental | Native Windows run `49061941681` passed live-flag parity, full-image zero-probability no-op, and partial-write rollback for both PE x86 and x86-64. Native Linux x86-64 run `49064772883` passed ELF x86-32 branch/flag parity, full-image no-op, and partial-write rollback under native i386 compatibility. Stability remains bounded to each tested branch rewrite profile and does not imply general cross-format parity The pinned native profile passed its exact transactional CI gate in run [49204472563](https://github.com/seifreed/r2morph/actions/runs/49204472563). | `tests/integration/test_nop_insertion_pe_real.py`, `tests/integration/test_short_jump_patching_pe_native.py`, `tests/integration/test_elf_x86_32_native.py`, `.github/workflows/ci.yml` |
| Block reordering | Tier 1 | Linux ELF x86-64; bounded stable Linux ELF x86-32 for the tested i386 fixture and ELF AArch64 for its tested four-block fixture; bounded stable ELF ARM32/A32 for the tested static ET_EXEC leaf profile; bounded stable Windows PE x86 and x86-64; Mach-O i386/AArch64/ARM32 A32, bounded stable PE AArch64 for its pinned Windows ARM64 executable/leaf fixture; bounded stable Mach-O x86-64; PE ARMNT Thumb experimental | Native Linux gate `49108353571` passed ELF x86-32 execution parity, probability-zero image identity, partial-write rollback, and validator-rejection rollback for the tested i386 fixture; broader native corpus coverage is not implied. Native Linux ARM64 run `49113565773` passed ELF AArch64 execution parity, probability-zero image identity, partial-write rollback, and validator-rejection rollback for the tested four-block fixture. The bounded profile is limited to static `ET_EXEC` images with relocation-free leaf functions; broader corpus inputs remain unverified. Linux run `49147805561` passed 11 required JUnit cases from eight ELF ARM32/A32 test selectors for emulated full-state parity, byte-identical no-op, unsafe-image rejection, partial-write/exception/readback rollback, explicit unrecoverable rollback reporting, and validation rejection. ARM32 evidence is Unicorn-emulated, not native execution, and support is limited to the pinned static `ET_EXEC` leaf profile. ELF x86-64 has a dedicated required Linux native gate: the positive case requires a real block move and compares process outcomes for nine inputs; the zero-probability case preserves the complete image byte-for-byte. Windows PE x86-64 run `49058098389` passed nine-input output parity, probability-zero byte no-op, partial-write rollback, and write-exception rollback. Native Windows x86-on-x64 run `49058746977` passed PE x86 nine-input output parity, probability-zero byte no-op, partial-write rollback, and write-exception rollback. Windows ARM64 run `49175271390` passed all 61 JUnit cases, including eight required PE AArch64 BlockReordering selectors for native process-result parity, five-input full-observable emulation, probability-zero image identity, PC-relative data rejection, and transactional rollback. Mach-O x86-64 is bounded stable only for its native `branchy` fixture: Intel run `49133405026` passed four exact cases for output parity, byte-identical probability-zero no-op, partial-write rollback, and validator-rejection rollback; other Mach-O functions and control-flow profiles remain unverified. These Windows stable cells are bounded to their fixed-image profiles and tested branch-heavy fixtures. The reorder writer snapshots the complete function and verifies restoration on rejected or exceptional writes; unverifiable rollback raises instead of returning a successful result. ELF AArch64 accepts only static, little-endian `ET_EXEC` leaf functions with internal direct branches, no relocations/unwind metadata, and file-backed executable `.text`; Unicorn checks full GPR, SP, PC, NZCV, FP, and vector state, and the native Linux ARM64 gate requires execution parity, image identity at zero probability, partial-write recovery, and validator-rejection rollback. ELF ARM32/A32 accepts only the validated static ET_EXEC fixture profile, rejects unsafe relocation/unwind/load layouts, and compares full state for 25 input/flag pairs. Mach-O ARM32 accepts only closed A32 CFGs of 3–50 blocks, limited to register-only instructions and internal branches; it rejects relocations, unwind, and external xrefs and compares GPR, SP, LR, PC, CPSR, and memory over 25 input/flag pairs under Unicorn. Mach-O AArch64 accepts only `MH_OBJECT` leaf functions with internal direct branches and no relocation, unwind metadata, or outside xrefs; the fixture selects the exported symbol because radare2 omits this object from `aflj`, while CFG/xrefs use radare2. Unicorn compares full general/vector, FP, flags, stack, PC, and memory state; the pinned object is also linked with a driver and executed natively on Apple Silicon. Partial or rejected writes verify restoration of the complete function byte range; this does not establish support for arbitrary executable Mach-O inputs | `tests/product_smoke/test_stable_mutations.py`, `tests/unit/test_block_reordering_edge_cases.py`, `tests/integration/test_block_reordering_apply_real.py`, `tests/integration/test_block_reordering_elf_x86_64_native.py::test_elf_x86_64_block_reordering_preserves_native_branch_outcomes`, `tests/integration/test_block_reordering_elf_x86_64_native.py::test_elf_x86_64_block_reordering_probability_zero_is_byte_noop`, `tests/integration/test_block_reordering_relocation_real.py`, `tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_block_reordering_preserves_execution`, `tests/integration/test_block_reordering_elf_aarch64.py`, `tests/integration/test_elf_arm32_native.py`, `tests/integration/test_mutations_x86_compiled_binary.py::test_x86_block_reordering_preserves_native_exit_code`, `tests/integration/test_macho_x86_block_reordering.py`, `tests/integration/test_block_reordering_macho_aarch64.py`, `tests/integration/test_block_reordering_pe_real.py`, `.github/workflows/ci.yml`, `docs/compatibility-corpus.md` |
| Dead code injection | Tier 1 | ELF x86-64; bounded stable Linux ELF x86-32 and Windows PE x86/x86-64; ELF ARM remains preview; bounded stable ELF AArch64 and bounded experimental Mach-O ARM64/x86-64 | ELF x86-32 is bounded to the tested 20-byte i386 NOP-padding fixture: native Linux x86-64 run `49065933833` passed execution parity, full-image probability-zero no-op, and partial-write rollback. Configuration rejects invalid injection counts, probabilities, padding sizes, and complexity values; zero probability is a guaranteed no-op. NOP candidates require valid positive-size instructions at contiguous addresses and no branch targets in the padding interior; interior xrefs are checked byte-by-byte for runs up to 64 bytes, and unavailable metadata or longer runs fail closed. The pass retains decoded bytes and mutates a run only when its current bytes still match; absent decoded bytes, mismatches, and unreadable preflight bytes fail closed. ELF x86-64 verifies writes and restores partial writes, validation rejection, and validator exceptions without a session checkpoint. The named native ELF x86-64 gate requires flag-dead and flag-live padding replacements with output parity. Native Windows run `49061089537` passed PE x86-64 NOP-padding replacement/output parity, probability-zero byte no-op, and partial-write rollback after the test was scoped to the `transform` function. Native Windows x86-on-x64 run `49060102732` passed PE x86 padding replacement/output parity, probability-zero byte no-op, and partial-write rollback. ELF AArch64 is stable only for the fixed NOP-padding fixture: native Linux ARM64 run `49105479884` passed output parity, probability-zero full-image identity, partial-write rollback, and validator-rejection rollback. All stable cells are bounded to their tested NOP-padding profiles. Replacements use only NOPs and flag-neutral same-register moves, so live status flags do not block an otherwise safe padding rewrite; INT3/UD2 and arbitrary unreachable blocks are excluded. This bounded transformation does not establish broad analyzer resistance | `README.md`, `tests/unit/test_dead_code_injection_contract.py`, `tests/unit/test_dead_code_injection_transaction.py`, `tests/integration/test_dead_code_injection_elf_x86_64.py`, `tests/integration/test_dead_code_injection_flag_safe_real.py`, `tests/integration/test_elf_x86_32_native.py`, `tests/integration/test_elf_arm32_native.py`, `tests/integration/test_elf_arm64_native.py`, `tests/integration/test_macho_arm64_dead_code.py`, `tests/integration/test_macho_x86_64_dead_code.py`, `tests/integration/test_nop_insertion_pe_real.py`, `tests/integration/test_protection_maturity_baseline.py`, `docs/compatibility-corpus.md` |
| Control-flow flattening | Tier 1 | Closed, memory-free leaf CFGs in ELF x86-64; bounded stable ELF x86-32 for its tested NOP-sled fixture; remaining ELF AArch64/ARM32 A32, PE ARMNT Thumb, and Mach-O ARM32 A32 bounded previews; bounded stable Mach-O x86-64 for its pinned native fixture; bounded stable Windows PE x86/x86-64 compiler-fixture profiles and Mach-O i386 object-emulation profile | The ELF x86-64 Full CFF backend copies eligible blocks into an executable cave, dispatches by state, preserves EFLAGS at dispatcher transitions and incoming `r11`, and uses verified transactional cave/entry writes with rollback after failed writes or validation. It rejects memory operands, calls, syscalls, unsupported CFG edges, interior external references, unwind metadata, stack-pointer use, unsupported register/implicit-memory instructions, ENDBR64 entries, and relocations intersecting moved bytes; unavailable relocation metadata fails closed. The dispatcher apply/parity and validation-rollback cases passed on pinned Debian 13.8 x86-64 with Radare2 6.2.6. A separate live-red-zone fixture is rejected without writes. Native Linux x86-64 run `49125265939` passed ELF x86-32 execution parity, probability-zero image identity, partial-write rollback, and validation-rejection rollback for its single NOP-sled fixture; other CFF profiles remain experimental. Native Windows run `49195792079` passed native output parity on PE x86 and x86-64 plus six exact transaction cases for probability-zero no-op, partial-write rollback, and validation rollback. Native macOS Intel run `49195792079` passed four Mach-O i386 CFF cases for the pinned object: emulated function-state parity, full-image no-op, partial-write rollback, and validation rollback. The full compatibility corpus remains open; other target scopes remain fixture-bounded The pinned native profile passed its exact transactional CI gate in run [49204472563](https://github.com/seifreed/r2morph/actions/runs/49204472563). | `tests/unit/test_full_cff_patching_contract.py`, `tests/unit/test_full_cff_x86_64_dispatcher.py`, `tests/integration/test_control_flow_flattening_elf_x86_64_dispatcher_native.py`, `tests/integration/test_control_flow_flattening_elf_x86_64_redzone.py`, `tests/unit/test_control_flow_flattening_predicates.py`, `tests/unit/test_control_flow_flattening_strategies_contract.py`, `tests/integration/test_control_flow_flattening_flag_safe_real.py`, `tests/integration/test_elf_x86_32_native.py`, `tests/integration/test_control_flow_flattening_elf_arm64.py`, `tests/integration/test_control_flow_flattening_elf_arm32_a32.py`, `tests/integration/test_macho_x86_control_flow_flattening.py`, `tests/integration/test_nop_insertion_pe_real.py`, `tests/integration/test_control_flow_flattening_pe_armnt_thumb.py`, `tests/integration/test_control_flow_flattening_macho_arm32_a32.py`, `.github/workflows/ci.yml`, `.github/workflows/differential-corpus.yml`, `docs/compatibility-corpus.md` |
| Opaque predicates | Tier 1 | ELF x86-64 and bounded stable ELF i386; bounded AArch64 and ARM32/A32 emulation; bounded stable Windows PE ARM64; bounded stable Windows PE x86/x86-64 for pinned native fixtures; PE ARMNT Thumb; bounded stable Mach-O x86-64 for its pinned native fixture | Predicate writes across x86, ARM32, Thumb, and AArch64 now preflight original ranges, verify exact readback, and restore the whole batch when any write fails. Validation now checks every provisional predicate record; rejection or exceptions restore the full write journal and discard all provisional records without requiring a session checkpoint. An unverifiable restore raises `MutationRollbackError`. Mach-O ARM32/A32 rejects NOP sequences with references into rewritten instruction interiors. Analyzes at most 64 evenly sampled functions per binary; ELF x86-64 rejects NOP padding when a direct branch enters its interior. ELF x86-64 also checks every byte in the relocated prefix for incoming references before overwriting it, and fails closed if xref metadata is unavailable; the native test verifies unchanged bytes when an interior target exists. ELF x86-64 has a native case that mutates one `sym.target` function and preserves both branch outcomes, plus a no-write check when no executable cave is available. ELF AArch64 `ET_EXEC` only transforms relocation-free six-NOP sequences at a CFG block entry with no interior xrefs; Unicorn compares GPR, SP, PC, and NZCV. ELF32 ARM/A32 rewrites one verified NOP sequence and compares all GPR/CPSR state for 64 input/flag cases. x86-32 selects a liveness-dead scratch register. The bounded PE ARM64 fixture passed native process-result parity and its full-state, zero-probability, and rollback checks in Windows ARM64 run `49117694656`; this does not establish parity for other predicate patterns or PE targets. Windows PE x86 and x86-64 OpaquePredicates are bounded stable only for the pinned generated fixtures: native Windows run `49181327523` passed both process-parity smoke cases and six required transactional JUnit cases covering full-image probability-zero no-op, partial-write rollback, and validation-rejection rollback. Other PE layouts and predicate patterns remain unverified. The pinned native profile passed its exact transactional CI gate in run [49204472563](https://github.com/seifreed/r2morph/actions/runs/49204472563). | `README.md`, `tests/unit/test_opaque_predicates_transaction.py`, `tests/unit/test_mutation_opaque_predicates_helpers.py`, `tests/integration/test_opaque_predicates_elf_x86_64.py`, `tests/integration/test_elf_x86_32_native.py`, `tests/integration/test_opaque_predicates_elf_arm64.py`, `tests/integration/test_opaque_predicates_elf_arm32_a32.py`, `tests/integration/test_nop_insertion_pe_real.py`, `tests/integration/test_macho_x86_64_native.py`, `tests/integration/test_macho_arm32_opaque_predicates.py`, `tests/integration/test_pe_armnt_thumb_opaque_predicates.py`, `.github/workflows/ci.yml`, `.github/workflows/differential-corpus.yml` |
| Code virtualization | Tier 1 | General ELF x86-64; bounded ELF32 i386, PE32+/Mach-O x86-64, PE32/Mach-O i386, ELF ARM32/A32, PE ARMNT Thumb, PE32+ ARM64/Mach-O arm64, and Mach-O ARM32/A32 previews | ELF64 inline, replacement, and fragmented blob writes now journal original ranges, verify payload/program-header readbacks, and restore/truncate the image on failure; entry trampolines, overwritten bodies, validation rejection, and validator exceptions share the same verified transaction. PE/Mach-O writes retain their prior format-specific rollback paths and gain no new guarantees from this change. x64 previews virtualize a bounded register subset. ELF32 i386 accepts only fixed-image static functions made of `MOV EAX, imm32` operations and `RET`, and rejects dynamic loaders, relocations, malformed `p_align`, and exact and page-rounded `PT_LOAD` aliases of `.text`. ELF ARM32/A32 accepts only a complete static ET_EXEC `MOV r0,#imm8; BX LR` leaf and rejects unsafe loader, relocation, unwind, and text-alias layouts; Unicorn checks equivalence and write rollback. Mach-O ARM32/A32 uses a segment-bias-adjusted bytecode pointer and resolves its tested entry from the analyzed candidate, with Unicorn checking the resolved function rather than a fixture-fixed address. Other bounded profiles remain limited to the documented functions, caves, loader constraints, and no-incoming-reference checks. Multi-entry exception rewrites prevalidate all landing pads and roll back the batch if a later installation fails; without a session checkpoint, the multi-entry path fails closed. Execution evidence for the previews is under Unicorn; general cross-platform or native ARM execution is not claimed | `README.md`, `docs/compatibility-corpus.md`, `tests/unit/test_code_virtualization_inject.py`, `tests/unit/test_code_virtualization_landing_pad_transaction.py`, `tests/integration/test_code_virtualization_real.py`, `tests/integration/test_code_virtualization_pie_real.py`, `tests/integration/test_code_virtualization_redzone_real.py`, `tests/integration/test_code_virtualization_generic_isa_real.py`, `tests/integration/test_code_virtualization_internal_icall_real.py`, `tests/integration/test_code_virtualization_x86_32_backend.py`, `tests/integration/test_code_virtualization_pe_x64_preview.py`, `tests/integration/test_code_virtualization_macho_x64_preview.py`, `tests/integration/test_code_virtualization_pe_armnt_thumb.py`, `tests/integration/test_code_virtualization_aarch64_targets.py`, `tests/integration/test_code_virtualization_macho_arm32_a32.py`, `tests/integration/test_code_virtualization_elf_arm32_a32.py`, `.github/workflows/differential-corpus.yml` |
| Anti-disassembly | Tier 1 | ELF x86-64; bounded stable ELF i386 and AArch64 (Unicorn fixture); bounded stable ELF ARM32 A32 emulation for its pinned static `ET_EXEC` fixture under Unicorn; bounded stable Windows PE ARM64, x86, and x86-64; bounded stable Mach-O ARM64 and x86-64; PE ARMNT Thumb and Mach-O i386 preview; Mach-O ARM32/A32 experimental | ELF x86-64 verifies cave writes and restores on partial-write or validator rejection, including without a session checkpoint; Linux evidence requires successful native mutation and rejection when a branch enters the cave interior. ELF i386 is bounded stable for its pinned code-cave fixture: native Linux x86-64 compatibility run `49120583269` passed execution parity, full-image probability-zero no-op, partial-write rollback, and validator-rejection rollback; this does not establish support for other anti-disassembly patterns or ELF profiles. ELF AArch64 is bounded stable only for its pinned branch-over-RET fixture under Unicorn: Linux run `49133405026` passed seven exact cases for architectural-state parity over 64 input/flag states, full-image probability-zero no-op, unsupported-byte and xref rejection, partial-write rollback, validator rejection, and validator-exception rollback. This does not claim native AArch64 execution. ELF i386 Opaque Predicates is bounded stable for its pinned code-cave fixture: native Linux x86-64 compatibility run `49122160407` passed execution parity, full-image probability-zero no-op, partial-write rollback, and validator-rejection rollback; this does not establish support for other predicate patterns or ELF profiles. The semantic NOP-padding fallback fails closed if function enumeration or disassembly is unavailable. Native Windows run `49050422997` passed three exact cases per PE x86 and x86-64 profile: native output parity, probability-zero no-op, and validation-rejection rollback. The bounded PE ARM64 fixture passed native process-result parity and its full-state, zero-probability, and rollback checks in Windows ARM64 run `49117694656`; this does not establish parity for other anti-disassembly patterns or PE targets. Mach-O ARM64 has four native checks for observable parity, probability-zero no-op, validator rollback, and partial-write rollback; Apple Silicon run `49072560878` passed all four without skips. Mach-O x86-64 is bounded stable only for its pinned code-cave fixture: Intel run `49166773963` passed six native cases for output parity, probability-zero image identity, validation rejection and exception rollback, partial-write rollback, and fatal reporting of an unverifiable restore. Other patterns and Mach-O images remain unverified. ELF ARM32/A32 AntiDisassembly is bounded stable only for its pinned static `ET_EXEC` branch-over-RET fixture under Unicorn: Linux run `49152733580` passed 16 exact cases for architectural-state parity, zero-probability identity, unsafe-input rejection, and transactional rollback. Native ARM execution and Thumb are not claimed. Other target coverage remains fixture-bounded or emulated; no broad cross-ISA parity is claimed | `README.md`, `tests/unit/test_anti_disassembly_transaction.py`, `tests/unit/test_anti_disassembly_snippet_hex.py`, `tests/integration/test_anti_disassembly_elf_x86_64.py`, `tests/integration/test_elf_x86_32_native.py`, `tests/integration/test_anti_disassembly_elf_arm64.py`, `tests/integration/test_anti_disassembly_elf_arm32_a32.py`, `tests/integration/test_anti_disassembly_pe_armnt_thumb.py`, `tests/integration/test_anti_disassembly_macho_arm32_a32.py`, `tests/integration/test_macho_x86_64_native.py`, `tests/integration/test_macho_arm64_anti_disassembly_native.py`, `.github/workflows/ci.yml`, `tests/integration/test_nop_insertion_pe_real.py`, `tests/integration/test_anti_disassembly_pe_arm64.py`, `.github/workflows/differential-corpus.yml`
| Data-flow mutation | Tier 1 | ELF x86-64; ELF x86-32 bounded stable for its tested native fixture; ELF ARM32/A32 bounded emulation; bounded stable Windows PE x86 and x86-64; bounded stable PE AArch64 for its Unicorn fixture; bounded stable Mach-O ARM64 for its tested rewrite; Mach-O x86-64 experimental | Narrow liveness-guided dead-register substitutions. ELF x86-32 native Linux run `49124444147` passed process parity, full-image probability-zero no-op, partial-write rollback, and validation-rejection rollback for its tested i386 fixture; this does not establish parity for other patterns or formats. Writes verify replacement plus NOP fill, and restore the original instruction on readback mismatch or validator exception without a session checkpoint; an unverifiable restore raises `MutationRollbackError`. x86 software interrupts (`int`, `int1`, `int3`, `into`, `iret`) are external ABI boundaries; functions containing one produce no substitution candidates. ELF ARM32 accepts only complete little-endian A32 MOV-only leaf functions ending in `BX LR`; branches, memory operations, and uncertain modes are rejected. The ARM64 route is limited to branch-free leaf functions and Darwin caller-saved registers. Native Windows run `49045701395` passed three PE x86-64 cases for dead-register output parity, probability-zero no-op, and partial-write rollback; this does not imply broad PE or ISA parity. Apple Silicon run `49098708031` passed native output parity, probability-zero full-image identity, partial-write rollback, and validator-rejection rollback for the Mach-O ARM64 fixture PE x86 run [49204472563](https://github.com/seifreed/r2morph/actions/runs/49204472563) passed native observables and four exact transaction cases; PE AArch64 in the same run passed four Unicorn cases for the fixture only, with native Windows ARM64 execution not claimed. | `README.md`, `tests/unit/test_data_flow_mutation_call_args.py`, `tests/unit/test_data_flow_mutation_transaction.py`, `tests/integration/test_pe_x86_64_data_flow_mutation.py`, `tests/integration/test_data_flow_mutation_elf_x86_64.py`, `tests/integration/test_elf_x86_32_native.py`, `tests/integration/test_data_flow_mutation_elf_arm32_a32.py`, `tests/integration/test_macho_x86_64_native.py`, `tests/integration/test_macho_arm64_data_flow_mutation.py` |
| Short-jump patching | Tier 1 | ELF x86-64/x86 and ARM32/A32/AArch64 bounded emulation; PE x86/x86-64 preview; Mach-O x86/x86-64 and AArch64 bounded preview | x86 patch writes and padding are read back; failed writes or validation restore and verify the full original span. `LOOP`/`LOOPE`/`LOOPNE` select RCX or ECX from address-size prefixes and reject unsupported 16-bit forms. PE x86 and x86-64 now have local Wine cases for live-flag parity, probability-zero image preservation, and partial-write rollback; the exact Windows JUnit gate is pending. ELF x86-64 native tests cover branch outcomes, flags, and unsupported conditions, but still require Linux x86-64 execution. Mach-O AArch64 widens only four conditional branch encodings with verified targets, no relocations, and adjacent NOP slack; full state is compared under Unicorn. ELF AArch64 accepts only the verified static ET_EXEC branch fixture and compares full state under Unicorn; ELF ARM32/A32 widens only a verified in-range conditional branch when its literal pool is safe; it rejects unsafe loader metadata, relocation/unwind layouts, and non-NOP slack, and Unicorn checks full state and rollback. ELF x86-32 evidence is one Unicorn-emulated `jecxz` fixture | `README.md`, `tests/unit/test_short_jump_patching_transaction.py`, `tests/integration/test_short_jump_patching_elf_x86_64.py`, `tests/integration/test_elf_x86_32_native.py`, `tests/integration/test_short_jump_patching_pe_native.py`, `tests/integration/test_nop_insertion_pe_real.py`, `tests/integration/test_macho_arm64_short_jump_patching.py`, `tests/integration/test_short_jump_patching_elf_aarch64.py`, `tests/integration/test_short_jump_patching_elf_arm32_a32.py` |
| Constant unfolding | Tier 1 | ELF x86-64; bounded stable ELF x86-32 and AArch64; Windows PE x86/x86-64 and AArch64 bounded stable; bounded stable Mach-O ARM64; ELF ARM32 and other Mach-O targets experimental | Writes reject incomplete assembly, verify replacement and NOP padding bytes, and restore the original span on write, validation, or readback failure without a session checkpoint; an unverifiable restore raises `MutationRollbackError`. AArch64 one constants use the width-matched `wzr`/`xzr`. Native Linux x86 compatibility run `49070732484` passed four exact ELF x86-32 cases over four values and rollback/no-op checks; support is stable only for the fixed i386 fixture function. Native Linux ARM64 run `49070732484` passed the same four-case contract for the fixed AArch64 transform fixture over five values. Apple Silicon run `49072560878` passed four Mach-O ARM64 cases over multiple inputs, probability-zero no-op, validator rollback, and partial-write rollback; support is limited to the tested fixture rewrite. Native Windows ARM64 run `49071543735` passed five-value parity, probability-zero no-op, partial-write rollback, and validator rollback; this profile is limited to its tested fixture. PE x86 and x86-64 remain bounded to a zero-immediate rewrite in one function. Broader analyzer-effectiveness evidence remains incomplete, so other targets remain preview/experimental | `README.md`, `tests/unit/test_constant_unfolding_transaction.py`, `tests/integration/test_constant_unfolding_elf_x86_64_add_sub.py`, `tests/integration/test_protection_maturity_baseline.py`, `tests/integration/test_nop_insertion_pe_real.py`, `tests/integration/test_pe_x86_64_constant_unfolding.py`, `tests/integration/test_pe_x86_constant_unfolding.py`, `tests/integration/test_mutation_nop_insertion_arm64.py`, `tests/integration/test_elf_arm32_native.py`, `tests/integration/test_elf_arm64_native.py`, `tests/integration/test_elf_x86_32_native.py`, `tests/integration/test_elf_x86_32_constant_unfolding_native_evidence.py`, `tests/integration/test_macho_arm64_constant_unfolding_native.py`, `tests/integration/test_elf_aarch64_constant_unfolding_native.py`, `tests/integration/test_pe_arm64_constant_unfolding_native.py`, `.github/workflows/ci.yml`, `fixtures/dataset/elf_constant_unfold_x86_64.S`, `docs/compatibility-corpus.md`
| Code mobility | Tier 1 | ELF x86-64; ELF x86-32 and AArch64 bounded previews; bounded stable Windows PE x86-64 and PE AArch64 under Unicorn; PE x86 preview; PE ARMNT Thumb emulation preview; Mach-O i386 object/emulation experimental and x86-64 bounded preview; Mach-O AArch64 object/emulation and ARM32 A32 object/emulation previews | Generic x86 writes verify both the code cave and entry branch and roll back partial installs. ARM/PE/Mach-O cave and entry writes now preflight all original ranges, reject overlaps or stale snapshots, verify each write, and roll back in reverse order without relying on a session checkpoint; an unverifiable restore raises `MutationRollbackError`. ELF x86-64 checks every interior instruction boundary for incoming references before overwriting it; incomplete disassembly, unreadable xrefs, and blocks over 4096 bytes fail closed. Native Linux parity and unchanged results for PIE and `ET_REL` are required for its named profile. Native Windows run `49045701395` passed three PE x86-64 cases for observable parity, probability-zero no-op, and partial-write rollback. PE AArch64 is bounded stable only for its pinned PE32+ fixture under Unicorn: run [49207056908](https://github.com/seifreed/r2morph/actions/runs/49207056908) passed five required cases for state parity, probability-zero image identity, partial-write rollback, and validation rejection/exception; native Windows ARM64 execution is not claimed. This is bounded to those tested PE profiles and does not establish general format parity | `README.md`, `tests/unit/test_code_mobility_transaction.py`, `tests/integration/test_code_mobility_elf_x86_64.py`, `tests/integration/test_code_mobility_elf_arm32_a32.py`, `tests/integration/test_code_mobility_elf_arm64.py`, `tests/integration/test_code_mobility_pe_armnt_thumb.py`, `tests/integration/test_code_mobility_pe_arm64.py`, `tests/integration/test_code_mobility_macho_arm32.py`, `tests/integration/test_code_mobility_macho_arm64.py`, `tests/integration/test_elf_x86_32_native.py`, `tests/integration/test_macho_x86_code_mobility.py`, `tests/integration/test_nop_insertion_pe_real.py`, `tests/integration/test_pe_x86_64_code_mobility.py` |
| Function outlining | Tier 1 | ELF x86-64; bounded stable ELF ARM32/A32; ELF x86-32 and AArch64 bounded previews; bounded stable Windows PE x86 and x86-64 for pinned native fixtures; ARMNT Thumb emulation preview; Mach-O i386 object/emulation experimental, bounded stable Mach-O x86-64 for its pinned native fixture, AArch64 object/emulation and ARM32 A32 emulation previews | Architecture-specific ELF ARM32/AArch64, Mach-O ARM32/AArch64, and PE ARM64/ARMNT cave and entry writes now preflight original bytes, verify every write, and roll back partial writes or exceptions; unverifiable rollback raises `MutationRollbackError`. Mach-O ARM32 moves only terminal register-only A32 blocks into unreferenced `__text` caves in relocation-free little-endian `MH_OBJECT` files; Unicorn checks GPR, SP, LR, CPSR, PC, and stack over 64 inputs. PE ARMNT moves only Thumb `MOVS` immediate instructions in relocation-free images without unwind metadata, using short branches and unreferenced zero caves; Unicorn checks GPR, SP, LR, PC, and stack over 64 inputs/flags. ARM64 Mach-O requires `MH_OBJECT`, no relocations/unwind, register-only blocks, zero caves in `__text`, and no interior references; Unicorn checks full architectural state across 112 inputs/flags. ELF AArch64 requires static ET_EXEC, no dynamic/relocation/unwind metadata, and a unique executable text mapping without page aliases; Unicorn compares full state across 96 input/flag cases and injected partial writes restore entry/cave bytes. ELF ARM32/A32 is bounded stable only for its pinned static ET_EXEC fixture: Unicorn compares GPR, SP, LR, PC, CPSR, and stack across 80 input/flag cases; the gate also verifies a forced-draw probability-zero no-op, non-ET_EXEC/loader/relocation/unwind/page-alias and incoming-xref rejection, cave-symbol preservation, and rollback after partial entry writes. Native ARM execution and general ELF loader support are not claimed. ELF x86-64 checks every byte in each overwritten chunk for incoming references, fails closed when xrefs are unavailable, and skips chunks over 64 bytes; its named Linux gate checks native observable parity and that `ET_REL` is unchanged. Native Windows run `49045701395` passed three PE x86-64 cases for observable parity, probability-zero no-op, and partial-write rollback; the bounded cell does not establish general PE parity. Architecture paths use eligibility checks plus existing emulation/native evidence and do not have a separate semantic-validator callback. ABI and exception edges remain incomplete; bounded fixtures do not establish general parity The pinned native profile passed its exact transactional CI gate in run [49204472563](https://github.com/seifreed/r2morph/actions/runs/49204472563). Windows PE x86 run [49204472563](https://github.com/seifreed/r2morph/actions/runs/49204472563) passed native output parity, probability-zero identity, partial-write rollback, and validation rejection/exception rollback on the pinned fixture. | `README.md`, `tests/unit/test_function_outlining_transaction.py`, `tests/unit/test_function_outlining_relocation.py`, `tests/unit/test_function_outlining_arch_transaction.py`, `tests/integration/test_function_outlining_elf_x86_64.py`, `tests/integration/test_function_outlining_elf_arm32.py`, `tests/integration/test_function_outlining_elf_aarch64.py`, `tests/integration/test_function_outlining_elf_arm32.py`, `tests/integration/test_function_outlining_macho_arm32.py`, `tests/integration/test_function_outlining_macho_arm64.py`, `tests/integration/test_function_outlining_pe_armnt_thumb.py`, `tests/integration/test_function_outlining_pe_arm64.py`, `tests/integration/test_elf_x86_32_native.py`, `tests/integration/test_macho_x86_function_outlining.py`, `tests/integration/test_nop_insertion_pe_real.py`, `tests/integration/test_pe_x86_64_function_outlining.py` |
| API hashing | Tier 1 | ELF x86-64; PE x86-64 bounded native executable resolver; bounded stable ELF x86-32 real-PLT/trampoline fixture; bounded stable ELF AArch64 fixed-address `ET_EXEC` under Unicorn; bounded stable ELF ARM32/A32 hash dispatch under Unicorn for the pinned ET_EXEC fixture, with each A32 PLT stub checked against its exact `R_ARM_JUMP_SLOT`; bounded stable Mach-O ARM64 resolver fixture; Mach-O i386 synthetic-metadata emulation, x86-64, and ARM32 A32 hash-dispatch fixture; PE x86 bounded stable direct-IAT fallback with other resolver paths in preview; PE ARMNT Thumb PEB/export resolver emulation preview | ELF x86-64 uses callsite-specific hash stubs and a shared runtime hash-to-existing-PLT dispatcher; it preserves `AL` for SysV variadic calls but does not hide imported names or perform independent export resolution. Unicorn tests cover two imported APIs and SysV argument-register preservation. A native `printf` probe checks a real mutation and original/mutated exit, stdout, and stderr; its Linux run remains required for promotion. PE x86-64 executables resolve a unique direct export by module and API hash from the PEB loader list, preserving call arguments; forwarded exports and unresolved/ambiguous results tail-call through the verified original import thunk using runtime image base plus thunk RVA, or through a directly called IAT slot only when the original RIP-relative call operand is verified against that slot. PE DLLs fail closed. Native Windows tests cover five hash algorithms, direct export resolution with five arguments, forwarder fallback, import-thunk parity, and write-safety paths; support is bounded to verified PE executable call sites and thunks. PE x86 APIHashing is stable only for its verified direct-IAT fallback path: exact-head Windows run `49045701395` passed the `GetCurrentProcessId` runtime case, a full-image no-op, and partial-write rollback. Other PE x86 resolver paths remain experimental. PE ARMNT Thumb resolves a direct export by the configured API hash within the requested loader module; it requires a verified original import thunk, a known DLL name, and a branch-over executable `.text` NOP cave of up to 512 bytes. Forwarded or unresolved exports tail-branch through the original thunk. Unicorn tests cover five hash algorithms, duplicate export names across DLLs, forwarder and missing-hash fallback, argument parity, and mutation-path cave installation; native Windows execution is not yet verified. PE ARMNT Thumb and other non-PE-x86-64 resolver targets remain experimental. ARM64 trampolines and call-site writes now require exact readback and roll back together on partial writes; validator rejection also restores the whole dispatch. Mach-O ARM64 is bounded stable for its tested malloc/free resolver fixture: native run `49076963994` passed output parity, empty-list no-op, partial call-site and trampoline rollback, and validator-rejection rollback. This does not claim general resolver support. ELF x86-32 APIHashing is bounded stable only for its tested ELF32 fixture: Linux x86-64 run [49207056908](https://github.com/seifreed/r2morph/actions/runs/49207056908) passed five cases covering a real `puts@PLT` rewrite under Unicorn, empty API selection, invalid-call rejection, partial-write rollback, and native process-result parity. General API resolution is not claimed. ELF AArch64 APIHashing is bounded stable only for its pinned fixed-address `ET_EXEC` fixture under Unicorn: Linux run [49207056908](https://github.com/seifreed/r2morph/actions/runs/49207056908) passed 12 cases covering PLT parity, no-op behavior, layout/relocation rejection, partial-write rollback, validator rejection/exception, and unverifiable rollback detection. Native ARM64 execution is not claimed. ELF ARM32/A32 is bounded stable only for its pinned ET_EXEC fixture under Unicorn: Linux run `49130369992` passed 22 JUnit cases covering puts/write call and argument parity, unsupported PIE and relocation no-write rejection, partial-write rollback or abort, validator rejection/exception rollback, and verified mutation records. It makes no native ARM runtime or dynamic API-resolution claim. ELF/Mach-O ARM32 A32 dispatch through known hash records and verify/restore cave and callsite writes; they do not dynamically discover import names. Mach-O i386 uses synthetic import metadata and Unicorn models the lazy pointer target; it does not demonstrate dyld binding or native execution. ELF x86-32 discovers a real `puts@PLT` import; ELF AArch64 intercepts at PLT under Unicorn rather than resolving dynamically. Other target cells remain bounded and do not establish general parity | `README.md`, `tests/unit/test_api_hashing_transaction.py`, `tests/unit/test_api_hashing_elf_x64_dispatch.py`, `tests/unit/test_api_hashing_arm32_transaction.py`, `tests/unit/test_api_hashing_dynamic_resolver.py`, `tests/unit/test_api_hashing_armnt_dynamic_resolver.py`, `tests/unit/test_api_hashing_armnt_integration.py`, `tests/integration/test_api_hashing_elf_x86_64.py`, `tests/integration/test_api_hashing_elf_arm32_a32.py`, `tests/integration/test_api_hashing_macho_arm32_a32.py`, `tests/integration/test_api_hashing_macho_i386.py`, `tests/integration/test_api_hashing_elf_aarch64.py`, `tests/integration/test_api_hashing_pe_x64_resolver_paths.py`, `tests/integration/test_macho_arm64_api_hashing.py`, integration fixtures |
| Import obfuscation | Tier 1 | bounded stable ELF x86-32 for one real PLT call; bounded stable Mach-O x86-64 for one direct `puts` call and Mach-O ARM64 for one imported-call rewrite; bounded stable ELF AArch64 `ET_EXEC` PLT redirection under Unicorn; bounded stable ELF ARM32/A32 PLT-call redirection under Unicorn for the pinned fixed-address fixture; PE x86/x86-64 bounded stable fixtures; PE AArch64 and ARMNT Thumb emulation, and Mach-O i386 and ARM32 A32 synthetic-metadata emulation previews | Mach-O x86-64 ImportObfuscation is bounded stable only for its pinned direct `puts` fixture: native macOS Intel run `49162786439` passed seven cases covering output parity, probability-zero image identity, partial call-site and stub rollback, validation rejection/exception rollback, and fatal reporting when rollback cannot be verified. Other imports, caves, or call-site layouts are not covered. The pass redirects supported direct calls through existing executable caves; it does not hide import names, replace the import table, or allocate a new section. Generic x86 and ARM call-site batches preflight every destination, verify every write, and roll back all earlier sites if any site fails; ELF ARM32 stub writes are also verified and restored after partial failure. Cave discovery checks references at every overwritten byte or instruction boundary and rejects a cave if xref metadata is missing or malformed. The PE x86/x86-64 native gate passed on Windows in run `49081934069`: both pinned fixtures preserve output, probability zero is a full-image no-op, and a partial call-site write restores the full image. These stable cells are limited to the tested fixture profiles and do not claim general PE parity. ELF AArch64 is stable only for its pinned fixed-address `ET_EXEC` fixture: run `49136138010` passed nine emulator cases for PLT-call parity, image no-op, layout/relocation rejection, and stub/call-site rollback; Unicorn intercepts the PLT, so native loader resolution is not claimed. ELF ARM32/A32 is bounded stable only for its pinned fixed-address `ET_EXEC` PLT-call fixture under Unicorn: Linux run `49152733580` passed 10 required JUnit cases, including direct imported-call argument parity `[7, 8]`, no-op behavior, unsafe-layout rejection, and stub/call-site rollback. Unicorn models the PLT, so native ARM execution and loader symbol resolution are not claimed. ELF x86-32 ImportObfuscation is bounded stable only for its tested `puts@PLT` fixture: Linux x86-64 run [49207056908](https://github.com/seifreed/r2morph/actions/runs/49207056908) passed five cases covering imported-call behavior, probability-zero identity, invalid-call rejection, partial-write rollback, and native process-result parity. Other imports and layouts are not covered. PE ARMNT Thumb accepts only a verified import thunk and branch-guarded `.text` NOP cave up to 512 bytes; the stub itself writes four bytes, and the emulation test checks the call and exact write sites. PE AArch64 redirects direct `BL` calls through verified `ADRP`/`LDR`/`BR` thunks and guarded caves. Mach-O i386 and ARM32 A32 use synthetic import metadata; Unicorn models the lazy pointer target, not dyld binding or native execution. Other emulated results remain fixture-bounded and do not establish native parity Mach-O ARM64 is bounded to one native imported-call rewrite in run [49204472563](https://github.com/seifreed/r2morph/actions/runs/49204472563): the gate requires the imported-call result, unsafe-cave no-write, probability-zero image identity, stub and call-site rollback, and validation rejection/exception rollback. Other import targets and layouts are not covered. | `README.md`, `tests/unit/test_import_obfuscation_transaction.py`, `tests/unit/test_import_obfuscation_arch_transaction.py`, `tests/unit/test_import_obfuscation_cave_xrefs.py`, `tests/integration/test_import_obfuscation_elf_x86_64.py`, `tests/integration/test_polymorphic_engine_real.py::test_elf_x86_64_import_obfuscation_preserves_native_output`, `tests/integration/test_import_obfuscation_elf_x86_32.py`, `tests/integration/test_import_obfuscation_elf_arm32.py`, `tests/integration/test_import_obfuscation_elf_aarch64.py`, `tests/integration/test_import_obfuscation_macho_x86_64.py`, `tests/integration/test_import_obfuscation_macho_arm32_a32.py`, `tests/integration/test_import_obfuscation_macho_arm64.py`, `tests/integration/test_import_obfuscation_macho_i386.py`, `tests/integration/test_import_obfuscation_pe_arm64.py`, `tests/integration/test_import_obfuscation_pe_armnt_thumb.py`, `tests/integration/test_nop_insertion_pe_real.py`, `.github/workflows/ci.yml` |
| Self-modifying code | Tier 1 | ELF x86-64; bounded stable ELF x86/AArch64 and PE x86/x86-64; PE ARM64 rebased-image emulation preview; Mach-O x86-64/i386, AArch64, and ARM32/A32 bounded previews | Runtime validation is mandatory. ELF x86-64 verifies staged writes and restores all touched bytes after partial or failed entry installation; its decrypt stub checks both `mprotect` results, restores the text page to RX, and traps on failure. A Linux native gate pauses after decryption and checks the target mapping is `r-xp`; the named Linux gate also requires its rollback regression. ARM32/ARM64/Thumb writers across ELF, PE, and Mach-O now preflight captured ranges, verify exact readback, and restore writes in reverse order; unverifiable rollback raises `MutationRollbackError`. PE x86/x86-64 require fixed images without ASLR/relocations and a verified `VirtualProtect` IAT. PE x86 and x86-64 are bounded stable for their tested fixed-image fixtures: native Windows runs `49081934069` and `49085261933` passed native result parity, probability-zero byte identity, and full-image rollback after a partial write. ELF x86-32 is bounded stable for its fixed-image fixture: native Linux x86-64 run `49087787656` passed execution parity, a probability-zero full-image no-op, and full-image rollback after a partial write under native i386 compatibility. ELF AArch64 is bounded stable for its pinned static ET_EXEC fixture: native Linux ARM64 run `49094627048` passed execution/syscall parity, probability-zero full-image identity, and full-image rollback after a partial write; the profile requires single-threaded initialization and excludes PIE/dynamic images. ELF ARM32/A32 is bounded stable only for its pinned little-endian static `ET_EXEC` fixture under Unicorn: the exact gate checks all 16 NZCV states, RW-to-RX restoration, cache flush, a forced-draw probability-zero no-op, transactional partial-write rollback, and rejection of dynamic/relocatable, non-EABI-v5, execute-only, or unsafe-initialization inputs; native ARM execution is not claimed. PE ARM64 requires an executable PE32+ ARM64 image, page-local register-only code without target relocations, and verified `VirtualProtect` plus `FlushInstructionCache` imports; Unicorn confirms preferred/rebased behavior, protection restoration, and full ARM64 architectural state, but no native Windows ARM64 execution is claimed. Mach-O x86-64 accepts fixed non-PIE images and models `mprotect`; i386 uses synthetic import metadata and an explicit Unicorn hook to check the cdecl permission transition and caller state. ARM32/A32 is limited to one synthetic fixed `MH_EXECUTE` leaf; explicit Unicorn hooks model `mprotect` and cache invalidation and check restored bytes, return value, registers, stack, and CPSR. Neither synthetic-import preview proves dyld binding or native execution. Mach-O ARM64 has verified import metadata and checks the PIE image at preferred and slid bases under Unicorn; this does not establish dyld binding or native execution | `README.md`, `tests/unit/test_self_modifying_code_transaction.py`, `tests/unit/test_self_modifying_code_rel32.py`, `tests/integration/test_self_modifying_code_native.py`, `tests/integration/test_self_modifying_code_pe_x86_transactions.py`, `tests/integration/test_self_modifying_code_pe_x64_transactions.py`, `tests/integration/test_self_modifying_code_elf_x86_64_rollback.py`, `tests/integration/test_self_modifying_code_macho_x86_64.py`, `tests/integration/test_self_modifying_code_macho_i386.py`, `tests/integration/test_self_modifying_code_macho_arm32.py`, `tests/integration/test_self_modifying_code_macho_arm64.py`, `tests/integration/test_self_modifying_code_elf_aarch64.py`, `tests/integration/test_self_modifying_code_elf_arm32_a32.py`, `tests/integration/test_elf_x86_32_native.py` |
| Stack strings | Tier 1 | ELF x86-64/x86 and ARM32 A32; Mach-O x86-64, i386, and ARM32 A32; PE x86/x86-64 and ARMNT Thumb previews | Transaction tests inject partial writes at cave, literal, and entry sites and verify rollback. Validation rejection and exceptions now restore the original bytes and discard the provisional record even without a session checkpoint; unverified restores fail explicitly. ELF x86-64 native integration checks literal removal/output parity for a direct `lea`/`call` reference, SysV stack alignment through a tail-jump bridge, and unchanged bytes for unsupported references. ELF ARM32 is bounded stable only for fixed, relocation-free little-endian A32 literal-pool `r0`/`BL` references in its pinned `ET_EXEC` fixture, fully decoded direct callees that use incoming LR only as a return target, and files without EHABI/unwind metadata. Linux run `49152733580` passed 17 exact emulator cases for state parity, zero-probability identity, unsupported loader/callee rejection, and install/validation rollback. Native ARM execution is not claimed. Unsupported references, encodings, targets, or unavailable caves remain unchanged | `README.md`, `tests/unit/test_stack_strings_transaction.py`, `tests/integration/test_stack_strings_elf_x86_64.py`, `tests/integration/test_elf_x86_32_native.py`, `tests/integration/test_stack_strings_elf_arm32.py`, `tests/integration/test_stack_strings_macho_arm32_a32.py`, `tests/integration/test_macho_x86_stack_strings.py`, `tests/integration/test_macho_x86_64_native.py`, `tests/integration/test_nop_insertion_pe_real.py`, `.github/workflows/ci.yml`, `.github/workflows/differential-corpus.yml` |
| String obfuscation | Tier 1 | ELF x86-64; bounded stable ELF ARM32/A32 and x86-32; ELF AArch64, PE x86/x86-64, and Mach-O x86-64 preview/experimental; bounded stable Mach-O ARM64 | Encodes only strings with no discovered references; checks every byte in the candidate range and fails closed if reference analysis is unavailable. Every analyzed image with functions scans decoded instruction operands as well as xrefs; functionless Mach-O relocatable objects must be positively identified and retain per-byte relocation/xref checks. The pass also searches mapped sections for pointer-width VA, RVA, and file-offset encodings in chunks up to 1 MiB, under a shared 128 MiB work budget; incomplete scans, oversized candidates, and exhausted budgets fail closed before mutation. Writes are verified and rolled back. ELF ARM32/A32 StringObfuscation is bounded stable only for one unreferenced `.rodata` string in its pinned static ELF fixture: the required QEMU gate checks output/exit parity, probability-zero image identity, rejection of referenced strings, and partial-write rollback. Active strings and native ARM execution are not claimed. ELF x86-32 StringObfuscation is bounded stable only for one unreferenced `.rodata` string in its pinned static i386 fixture: native Linux run `49160982139` passed execution parity, full-image probability-zero no-op, referenced-string rejection, and partial-write rollback. Other ELF x86-32 layouts, active strings, and native 32-bit hosts are not covered. Mach-O ARM64 String Obfuscation is bounded stable for its tested unreferenced-string fixture: run `49076963994` passed output parity, probability-zero image identity, partial-write rollback, and validation-rejection rollback. Mutation records omit source text, raw bytes, and XOR keys. Probability 0 always skips mutation, including when the random draw is 0. ELF x86-64 includes mergeable `.rodata.*` sections even when `.rodata` is present. PE reference checks accept RVA or VA metadata, normalize against ImageBase, and fail closed when the base or operand scan is unavailable. The pass does not create runtime decode stubs, so active strings are not supported; opaque/compressed/dynamic reference completeness across targets remains unproven. PE ARM64 is bounded stable only for its pinned unreferenced-string fixture: native Windows run 49080980533 passed process-output parity, full-image zero-probability no-op, partial-write rollback, and validation-rejection rollback; ARMNT remains structural-only | `README.md`, `tests/unit/test_string_obfuscation_transaction.py`, `tests/integration/test_elf_x86_64_string_obfuscation.py`, `tests/integration/test_string_obfuscation_elf_x86_64.py`, `tests/integration/test_dead_code_injection_elf_x86_64.py`, `tests/integration/test_elf_x86_32_native.py`, `tests/integration/test_elf_arm32_native.py`, `tests/integration/test_elf_arm64_native.py`, `tests/integration/test_macho_x86_64_native.py`, `tests/integration/test_macho_arm64_string_obfuscation.py`, `tests/integration/test_macho_arm64_string_obfuscation_transactions.py`, `tests/integration/test_macho_32bit_string_obfuscation.py`, `tests/integration/test_nop_insertion_pe_real.py`, `tests/integration/test_pe_arm64_string_obfuscation.py`, `tests/unit/test_published_windows_arm64_pe_mutations_47574651833.py` |
| Pattern substitution | Tier 1 | ELF x86-64; ELF x86-32 and ARM32/A32 bounded stable for their tested fixtures; bounded stable Windows PE x86 and x86-64 and PE AArch64; PE ARMNT preview; bounded stable Mach-O x86-64 native and i386 object-emulation profiles | Writes now capture the original instruction bytes, verify exact readback, and restore on partial writes, validation rejection, or validator exceptions even without a session checkpoint; an unverifiable restore raises `MutationRollbackError`. Native Linux x86-64 gate `49123435129` passed parity, full-image probability-zero no-op, partial-write rollback, and validation-rejection rollback for the tested i386 fixture; this does not establish parity for other patterns or formats. Native Windows run `49184097005` passed eight required PE x86/x86-64 cases for output/exit parity, full-image probability-zero no-op, partial-write rollback, and validation-rejection rollback. Support is bounded to the tested compiler-generated fixtures and patterns; other PE rules remain unverified. Windows CI run `49186259811` passed four required PE ARM64 cases under Unicorn: full-state parity over three inputs, full-image probability-zero no-op, partial-write rollback, and validation-rejection rollback. This profile is emulated only; native Windows ARM64 execution and other patterns are not claimed. ELF ARM32/A32 is bounded stable only for its pinned relocatable object fixture and flag-neutral `mov r4, #0` to `eor r4, r4, r4` rewrite: Unicorn checks all NZCV states, exact changed bytes, and the gate checks a forced-draw probability-zero no-op, flag-setting rejection, and partial-write rollback. It does not claim other ARM patterns or native ARM execution. Native macOS Intel run `49195792079` passed four Mach-O i386 PatternSubstitution cases for one pinned object rewrite, including modeled flag parity, full-image no-op, partial-write rollback, and validation rollback. This does not claim native i386 execution or executable-image support. ARM32/A32 only rewrites unconditional zeroing MOV in verified 32-bit functions; other x86 pattern coverage remains intentionally narrow | `README.md`, `docs/compatibility-corpus.md`, `tests/unit/test_pattern_substitution_transaction.py`, `tests/integration/test_elf_x86_32_native.py`, `tests/integration/test_pattern_substitution_elf_arm32.py`, `tests/integration/test_nop_insertion_pe_real.py`, `tests/integration/test_macho_x86_64_native.py` |
| Polymorphic engine | Tier 1 | ELF x86-64; ELF x86-32 and Mach-O i386 substitution-only bounded object/emulation previews; PE AArch64 and ARMNT Thumb, and Mach-O ARM32 A32 pattern-substitution-only emulation previews | The x86-32 ELF and Mach-O i386 fixtures enable only instruction substitution through the engine; the Mach-O i386 test pins one existing object fixture/seed, reopens it, and compares registers, stack, and flags under Unicorn. PE AArch64 pins one PE32+ fixture, verifies an actual four-byte rewrite, and compares GPR, SP, NZCV, PC, and stack over four inputs; PE ARMNT Thumb compares GPR, SP, LR, PC, and CPSR under Unicorn and rejects flag-setting patterns; Mach-O ARM32 pins an object fixture and compares GPR, SP, LR, CPSR, PC, and stack over 16 flag states. These do not validate the default multi-stage profile or native Windows execution. The x86-64 real smoke covers 47 cases and 44 directional pairs; subpass failures now restore and verify the whole backing image when available, or journaled `write_bytes` regions for pathless protocol objects. Probability selection follows the documented transition contract. Arbitrary combinations remain unsupported | `tests/unit/test_polymorphic_engine_transaction.py`, `tests/integration/test_polymorphic_engine_real.py`, `tests/integration/test_polymorphic_engine_elf_x86_64_rollback.py`, `tests/integration/test_elf_x86_32_native.py`, `tests/integration/test_macho_x86_polymorphic_engine.py`, `tests/integration/test_polymorphic_engine_pe_arm64.py`, `README.md` |

The machine-readable format and evidence paths are in
[`support-matrix.json`](support-matrix.json). A pass cannot be promoted by a
single fixture or a static disassembly result alone.

Recent fail-closed safeguards make ShortJumpPatching reject expanded NOP slack
when any consumed byte has an incoming reference or reference metadata is
unavailable; its scan is capped at 64 bytes. PolymorphicEngine now treats an
unregistered configured transition as an operation failure and rolls back
earlier stages. These safeguards improve failure behavior but do not promote
either pass: native Linux ELF x86-64 runtime and corpus gates still apply.
CodeMobility and FunctionOutlining now require raw instruction bytes to prove
relocatability; a decoded record without bytes is rejected. This also does not
promote either pass without the required native runtime and corpus evidence.
PatternSubstitution now defines native Linux ELF x86-64 integration cases for
AND-to-SUB flag preservation and ADD-to-LEA output parity in addition to the
existing MOV-to-LEA smoke. Those two cases failed in CI run `48980841946`
because the pass rejected flag-changing rewrites even when flags were dead;
the pass and fixtures are corrected, and a new Linux run is pending.
ControlFlowFlattening now defines native ELF x86-64 checks for output and
defined branch flags, plus byte-for-byte rollback after validator rejection.
Both cases passed in CI run `48980841946`. The same run passed the focused
native CodeVirtualization PIE case, DataFlowMutation flag/call-boundary cases,
CodeMobility and FunctionOutlining partial-write rollback, OpaquePredicates,
StringObfuscation, and StackStrings rollback, and ImportObfuscation import
redirection. The overall integration job still failed other existing cases;
these focused results do not close the corpus gate.
CodeVirtualization now defines a Linux ELF x86-64 PIE regression that requires
an applied application-function mutation, excludes PLT thunks, and compares
native execution before/after. It passed in that run. New Linux cases for
AntiDisassembly, PolymorphicEngine native composition, SelfModifyingCode native
decryption, and FunctionOutlining ET_REL rejection are being added; their
results remain pending the next CI run. FunctionOutlining now rejects ELF
x86-64 non-`ET_EXEC` inputs before relocation. PatternSubstitution changes
flags only when liveness proves they are dead. APIHashing normalizes verified
PE thunk RVAs and VAs. The native Windows PE x86-64 APIHashing gate passed eight exact-head cases in
run `49045701395`, covering the runtime fixture, all five hash algorithms, a
five-argument direct export, and forwarded-export fallback. PE x86 APIHashing
passed three native cases for the verified direct-IAT `GetCurrentProcessId`
path, no-op behavior, and partial-write rollback in the same run; other PE x86
resolver paths remain experimental. Each other APIHashing target retains its
own matrix status.

Native validation on 2026-12-12 used Debian 13.8 (trixie) amd64 image
`python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7`
and Radare2 6.2.6 (`+1 abi:174`, commit
`06a7c9d35468676cc3fe6ea299885cf53aa8ad9b`). The Radare2 package SHA-256 was
`0dddf90e217e38a6a658881b9ec7e217198487c75b7f82a332b3cbd30834636f`. The
command ran the two DeadCodeInjection and two ControlFlowFlattening native ELF
tests listed in the pass table; all four passed. This closes their focused
native fixture check, but not the current full-tree compatibility-corpus gate.

The generated matrix summary records evidenced versus not-supported cells,
including official and non-official targets, so the Linux ELF x86-64 baseline
and PE, Mach-O, ARM, and AArch64 parity gaps are visible without expanding every
cell. It also records evidence percentages for official and non-official targets
so preview coverage cannot look equivalent to the supported baseline. The
official Linux ELF x86-64 target records 100.0% official evidence. The current
matrix records 100.0% non-official evidence (242/242 cells) and no
`not-supported` cells. Evidence in every declared cell is bounded and does not
demonstrate full cross-platform parity or production support. No scoped
CodeVirtualization PE/Mach-O ARM/AArch64 gap remains active in the release
ledger; the generated matrix reports no missing-evidence cells and 0 total
parity blockers for that specific measure. This does not close the broader
`cross_platform_parity` readiness gate. Mach-O i386 BlockReordering,
CodeMobility, ControlFlowFlattening, FunctionOutlining, PolymorphicEngine, and
StackStrings evidence is object-only and emulated; other preview evidence is
bounded to the fixtures listed in the pass table and does not imply full
format/architecture parity.
The generated summary also counts passes per declared stability and maturity
profile so Tier 1, corpus-selected,
anti-disassembly-instruction-catalogued,
api-hashing-instruction-catalogued,
code-mobility-instruction-catalogued,
code-virtualization, data-flow-mutation-instruction-catalogued,
import-obfuscation-instruction-catalogued,
opaque-predicates-instruction-catalogued,
polymorphic-engine-instruction-catalogued,
self-modifying-code-instruction-catalogued,
short-jump-patching-instruction-catalogued,
function-outlining-instruction-catalogued,
stack-strings-instruction-catalogued,
string-obfuscation-instruction-catalogued, and target-specific preview coverage remain visible at release-gate
level: 22 tier-1 passes, 0 experimental passes on the official target, 5 tier-1-native profile passes,
4 corpus-selected-native profile passes, 1
anti-disassembly-instruction-catalogued profile pass, 1 api-hashing-instruction-catalogued
profile pass, 1 code-mobility-instruction-catalogued profile pass, 1 code-virtualization profile
pass, 1 data-flow-mutation-instruction-catalogued profile pass, 1
function-outlining-instruction-catalogued profile pass, 1
import-obfuscation-instruction-catalogued profile pass, 1
opaque-predicates-instruction-catalogued profile pass, 1
polymorphic-engine-instruction-catalogued profile pass, 1
self-modifying-code-instruction-catalogued profile pass, 1
short-jump-patching-instruction-catalogued profile pass, 1
stack-strings-instruction-catalogued profile pass, 1
string-obfuscation-instruction-catalogued profile pass. It also summarizes the declared
performance, false-positive-risk,
instructions-affected, decompiler-effectiveness, and compatibility/composition
text by profile so unmeasured cost, ISA coverage, risk, analyzer effectiveness,
and pass-composition gaps remain visible release gaps instead of being buried in
each pass row.
The scheduled extended maturity smoke now records output-size,
transform-duration, runtime-duration, and static metric summaries for every
selected pass. It now also executes generated argv inputs and records
`behavioral_validation_observations`,
`behavioral_false_positive_observations`, and
`behavioral_false_positive_rate_percent` for every applied run. A non-zero
rate or missing observation fails the scheduled evidence gate. On Linux the
same gate compares every applicable applied run against an independent QEMU
x86-64 exit-code oracle, falling back to the bounded Unicorn oracle elsewhere;
missing or divergent oracle observations are rejected. This is an execution
oracle for behavioral false positives, not a static-risk claim.
Applied mutation records now also contribute a bounded
`affected_instruction_mnemonics` catalogue and record count per pass. An
applied run without those records is a release-gate blocker, so an instruction
family cannot appear covered only because a binary changed on disk.
The aggregate job now persists these per-pass results as
`extended-maturity-merged.json` alongside the differential corpus artifact,
so the evidence is retained as a reviewable campaign output rather than only
being checked transiently inside a runner.
For run `42980449435` at commit `019a0551`, the bounded report
[`protection-extended-differential-2026-11-11-019a0551.json`](protection-extended-differential-2026-11-11-019a0551.json)
publishes the twelve extended passes' correctness and observed-cost results:
13,032 seeded runs, 3,374 applied transformations, zero errors or semantic and
runtime-observable failures, complete evidence, and zero output-size delta.
Its durations are corpus observations rather than controlled performance
benchmarks. Combined with the core differential report, this closes published
correctness and cost evidence for all 22 passes on Linux ELF x86-64 only; it
does not close platform parity or general analyzer resistance.
The same aggregate job now publishes `maturity-evidence-merged.json`. It joins
the differential and extended-pass summaries with the composition JUnit shards
and records, per pass, whether performance, behavioral validation, affected
instructions, composition, and analyzer evidence is complete, partial,
preview-only, or pending. This artifact is a reporting contract: a passing
workflow does not promote partial analyzer coverage or a preview-only pass to
official support.
The static profile summary remains a declared-gap view: it now reports 0 with
no independent false-positive measurement, 0 with no independent
decompiler-effectiveness measurement, 0 without contractual composition
support, and 0 total per-pass maturity field gaps across 0 maturity gap
categories, with no remaining exhaustive affected-instruction catalogue gap in
the static profiles. The current
last archived scheduled artifact records ten passes without independent semantic
false-positive observations, eight without contractual composition support,
22 without comparable decompiler evidence, and one without an applied
affected-instruction catalogue: 41 per-pass evidence blockers across four
measured categories. Those are historical archived totals. The current
scheduled adversarial run `36381653200` records all 22 passes as comparable,
with `7,964/7,964` expected pass rows and complete `radare2`, `angr`, and
`ghidra` evidence for every pass. Performance coverage is complete in that artifact. The
verified 47-case composition smoke now provides the scoped NOP-order contract
for all twelve extended passes, including the `StackStrings` native rewrite;
arbitrary pass combinations remain outside the contract. The
generated matrix also names the affected passes in
`maturity_gap_passes`, so per-pass maturity gaps are reviewable without
reconstructing them from profile text. It also publishes the inverse
`maturity_gaps_by_pass` map so each pass's remaining maturity blockers are
visible directly. It also publishes `native_evidence_gap_passes`; this list is
empty while the scheduled native campaign covers every extended pass and will
name any pass that falls out of that evidence profile.
The adversarial maturity join marks a pass as decompiler-comparable only when
complete `radare2`, `angr`, and `ghidra` pairs cover the full sample set and
every sample where that pass actually applied. It retains
`incomplete_tools` in every pass row, so unavailable Binary Ninja and other
optional analyzers remain visible under RB-005 without removing the required
three-tool per-pass measurement.

The generated summary also exposes `parity_gap_scope`, listing only formats and
architectures with incomplete non-official target evidence; it becomes empty
when all non-official targets are fully evidenced. Maturity-profile summaries
also count declared formats and architectures, making the current ELF
x86-64 scope explicit instead of implying PE, Mach-O, ARM, or AArch64 parity.
They also count declared unit and end-to-end evidence paths so test coverage
gaps are visible at release-gate level. The completed differential run
`36378342000` aggregates six ELF ARM32 cases under `qemu-arm`, seven ELF
AArch64 cases, and seven native ELF x86 32-bit cases, alongside twelve Windows
PE cases and thirty-four macOS Mach-O/format cases. Every platform report has
zero failures and zero missing required cases. These are preview evidence only
and do not close the per-pass ARM, AArch64, x86, PE, or Mach-O parity gaps.

The `maturity` section assigns every pass an explicit profile covering formats,
architectures, preconditions, invariants, affected instructions, false-positive
risk, unit and end-to-end tests, performance, decompiler effectiveness, and
pass-composition compatibility. Entries marked as not measured are deliberate
release gaps, not implied support.
New `MutationRecord` instances derive an affected-instruction mnemonic catalogue
from the original and mutated disassembly when a pass does not provide one.
Historical reports remain historical evidence and must be regenerated before
they can claim that catalogue coverage.
The Tier 1 native profile now links a focused adversarial corpus summary for
NopInsertion, InstructionSubstitution, and RegisterSubstitution:
[`protection-adversarial-tier1-2026-09-13-400c2a48-summary.json`](protection-adversarial-tier1-2026-09-13-400c2a48-summary.json).
That run completed `angr`, radare2, objdump, and the custom analyzer across all
483 Tier 1 pass/sample rows, with Unicorn completing 463 rows. Binary Ninja
remains an explicit unavailable-tool blocker; IDA, Ghidra, and Triton have
separate corpus evidence, but the full comparable campaign scope remains a
release blocker.
The aggregate jobs of the archived four-shard 22-pass campaign
[`35021131440`](https://github.com/seifreed/r2morph/actions/runs/35021131440)
completed 11,682 pass runs (5,310 core and 6,372 extended) with no
transformation, semantic, or runtime-observable errors. It provides continuous
output-size, duration, static-metric, and behavioral evidence for all 22 declared
passes. The public compatibility-corpus job is now a required input to the
differential aggregator, which validates its six-pass matrix and static-recovery
artifact before publishing the merged maturity evidence. The merged maturity
artifact
records zero performance-field gaps, ten passes without independent semantic
false-positive observations, eight without contractual composition coverage,
22 without comparable decompiler evidence, and `StackStrings` without an
applied instruction catalogue. The current follow-up smoke has applied
composition evidence for the extended passes, including `StackStrings`; these
remain release gaps until the scheduled aggregate publishes the updated
artifact.
The generated summary exposes an empty `vm_semantic_gap_scope` for the declared
ELF x86-64 VM contract. The three-seed campaign records 453/453 passing fixture
runs with zero unsupported functions across memory, direct/indirect calls,
ABI/varargs, unwinding, TLS/signals, threads, FP/SIMD, and SSA/liveness. The
resolved capability evidence remains machine-readable in
`vm_semantic_resolved_evidence`; fail-closed diagnostics still protect
instructions outside that declared scope. The companion
`total_vm_semantic_blockers` count is `0 VM semantic blockers`.

The VM semantic fixture inventory is exercised by the bounded native parity
campaign in [`scripts/vm_semantic_campaign.py`](../scripts/vm_semantic_campaign.py).
Every scheduled run processes all 151 ELF x86-64 fixtures from
[`virtualization-coverage.json`](virtualization-coverage.json), preserves the
executable mode in a temporary copy, requires one applied virtualization, and
compares return code, termination signal, hashed stdout/stderr, and bounded
created-file hashes, sizes, and modes before and after the mutation. The
workflow also compiles the reproducible C and C++ generated corpus used by the
differential campaign: 184 additional Linux ELF x86-64 fixtures. The scheduled
campaign repeats the combined 335-fixture set across three deterministic seeds,
for 1005 fixture runs (453 repository fixtures and 552 generated-corpus runs),
records the family counts in the JSON artifact, and fails on any missing,
non-virtualized, or divergent fixture. The latest passing campaign is retained in
[`protection-vm-semantic-2026-09-18-1d0b69e4.json`](protection-vm-semantic-2026-09-18-1d0b69e4.json).
Each fixture row now also carries a paired QEMU x86-64 observation; the report
summary counts completed, unavailable, divergent, and missing independent pairs.
The scheduled Linux CI contract requires all 1005 pairs to complete with no
divergence; the archived report above predates the six newly added C++ compiler
profiles and the dedicated SIMD family, producing twelve additional
exception/non-exception variants plus twelve SIMD variants.
The artifact also reports each declared capability explicitly: memory, calls,
ABI/varargs, ordinary unwind metadata, non-linear CFG SSA/liveness,
TLS/signals, threads, and FP/SIMD are campaign-measured. LSDA/landing-pad
exception transformation is measured by dedicated real and generated C++ gates,
including sixteen compiler profiles with complete runtime and semantic parity.
The virtualizer remains fail-closed outside those proven contracts. Fixture runs
still do not prove arbitrary inputs,
unsupported ABIs, or cross-platform parity.
The archived local run
[`protection-vm-semantic-2026-09-16-7356a474.json`](protection-vm-semantic-2026-09-16-7356a474.json)
completed 150 fixtures with zero failures for the official Linux ELF x86-64
target; it predates the current scheduled inventory of 335 fixtures per seed
(151 repository fixtures and 184 generated variants).

The companion adversarial aggregate
[`34999775170`](https://github.com/seifreed/r2morph/actions/runs/34999775170)
completed its four shards and aggregate validation without pass or analyzer
errors. Binary Ninja, IDA Pro, and Ghidra remained unavailable, and 132 Unicorn
rows lacked the required ISA capability; those rows remain explicit analyzer
coverage blockers.

The selection contract exposes only five short aliases through the CLI:
`nop`, `substitute`, `register`, `expand`, and `block`. The remaining entries
are engine-only capabilities until their configuration and end-to-end workflow
are promoted into the public CLI surface.

The VM resistance workflow now covers 10 seeds with 255 handlers per seed
across ten tracked repository ELF x86-64 fixtures plus five generated
cross-family fixtures (calls, C++, memory, threads, and `xlat`). The generated subset is
selected by name from the reproducible Linux corpus so fixture drift fails
closed before measurement. The committed 15-fixture artifact below is the
authoritative local evidence for the automated campaign.
0 exact normalized cross-seed handler matches, 0 exact normalized within-seed
handler matches, 12 handler stride values, and
target handler stride diversity. These are resistance indicators, not human
approval of anti-tamper or progressive bytecode protection. The generated
artifacts also carry `adversarial_validation.status` as
`pending-human-adversarial-review`, with automated adversarial smoke recorded as
the evidence quality. This describes the automated artifacts; the separate
historical human approval is recorded in
[`human-review-signoff.json`](human-review-signoff.json). The scheduled adversarial workflow additionally runs six real
tamper/progressive protection tests and publishes JUnit evidence, including
single-level tamper, nested tamper, nested growth, and diversified-build
checks. The generated `total_vm_resistance_blockers` count is 0 VM resistance
blockers for the declared campaign checks. This zero does not establish general
resistance to professional reverse engineering. Published resistance results
are outside the active 1.0 objectives.
The complete local artifact
[`protection-vm-resistance-2026-09-22-e3a491b3.json`](protection-vm-resistance-2026-09-22-e3a491b3.json)
passes semantic parity, artifact, opcode, dispatcher, handler, grammar,
anti-tamper, progressive-growth, and bounded recovery checks for all 15 fixtures
and 10 seeds.
The local refresh
[`protection-vm-resistance-2026-09-19-3feec419.json`](protection-vm-resistance-2026-09-19-3feec419.json)
extends that evidence across five tracked ELF x86-64 fixtures: semantic parity,
cross-fixture artifact diversity, single- and nested-layer tamper divergence,
and progressive bytecode growth all passed across ten seeds. Its human review
field remains pending by contract.
The same workflow now publishes `vm-resistance-adversarial.json`, a bounded
ten-seed report that joins semantic parity, distinct artifact hashes,
opcode-assignment, dispatcher/handler/stride diversity, single- and nested-layer tamper
divergence, and progressive blob growth. Its `human_adversarial_review` field
remains pending by contract, so the report is continuous automated evidence
rather than a human signoff. The independent human signoff is recorded separately.

The current matrix records 100.0% non-official evidence (242/242 cells) and no
not-supported cells after adding ELF ARM32/A32 FunctionOutlining, APIHashing,
CodeMobility, ShortJumpPatching and
CodeVirtualization to the prior ELF ARM32/A32 BlockReordering and
OpaquePredicates, and ELF64 AArch64 CodeMobility, ShortJumpPatching,
FunctionOutlining, APIHashing, and ImportObfuscation; ELF ARM32/A32 and ELF64
AArch64 PolymorphicEngine pattern-only previews, ELF64 AArch64
CodeVirtualization, ELF32 ARM/A32 ImportObfuscation, and ELF AArch64/ARM
SelfModifyingCode. The Mach-O ARM32/A32
CodeVirtualization runtime-bias fix is covered by the existing support cell. Earlier cells cover ELF AArch64
OpaquePredicates, ELF ARM32/A32 DataFlowMutation and ControlFlowFlattening,
ELF AArch64 BlockReordering, ELF ARM32 A32 AntiDisassembly, ELF x86-32
CodeVirtualization, and ELF ARM32 StackStrings previews. It also includes
the PE ARMNT Thumb, PE32, and Mach-O i386 bounded CodeVirtualization previews,
the PE and Mach-O x86-64 bounded CodeVirtualization previews, PE ARMNT Thumb
CodeMobility, Mach-O i386 APIHashing, Mach-O ARM32 A32 CodeMobility,
BlockReordering, FunctionOutlining, and ControlFlowFlattening, PE ARMNT Thumb
FunctionOutlining and ImportObfuscation, Mach-O ARM32 A32 PolymorphicEngine, PE
ARM64 SelfModifyingCode, Mach-O ARM32 A32 ImportObfuscation, Mach-O x86-64
SelfModifyingCode, PE AArch64 PolymorphicEngine, PE AArch64 ImportTableObfuscation,
Mach-O AArch64 FunctionOutlining, Mach-O AArch64 CodeMobility, PE ARMNT Thumb
AntiDisassembly, Mach-O ARM32 A32 AntiDisassembly, PE AArch64
APIHashing, PE ARMNT Thumb
SelfModifyingCode, Mach-O AArch64
PolymorphicEngine, PE AArch64
AntiDisassembly, PE ARMNT Thumb
BlockReordering, Mach-O AArch64 ImportTableObfuscation, Mach-O ARM64
SelfModifyingCode, PE ARM64 FunctionOutlining, PE ARMNT Thumb APIHashing, PE ARMNT Thumb
ShortJumpPatching, Mach-O AArch64 AntiDisassembly, PE ARM64 CodeMobility,
PE ARMNT Thumb ControlFlowFlattening, Mach-O AArch64
BlockReordering, PE ARMNT Thumb OpaquePredicates, Mach-O AArch64
ShortJumpPatching, and Mach-O i386 BlockReordering, CodeMobility,
ControlFlowFlattening, FunctionOutlining, PolymorphicEngine, DataFlowMutation,
OpaquePredicates, PatternSubstitution, ShortJumpPatching, AntiDisassembly, and
StackStrings object/emulation fixtures, plus native Mach-O ARM64 DataFlowMutation
and APIHashing, Mach-O i386 and ARM32/A32 SelfModifyingCode, and Mach-O ARM32
Thumb ShortJumpPatching,
ELF AArch64 DataFlowMutation is bounded to static-linked, branch-free
register-only leaf code and three-input Unicorn comparison. CFF on Mach-O
AArch64 has one native Apple Silicon NOP-sled fixture. ELF AArch64
PatternSubstitution is limited to one same-size zero-register move rewrite
(`mov` to `eor`) checked under Unicorn. PE ARM64 DataFlowMutation is emulated
under Unicorn and stays limited to branch-free register-only leaves.
StackStrings on ELF AArch64 has one unique `ADR` or `ADRP/ADD` to `x0` followed
immediately by `BL`; XOR_SINGLE and ADD_SHIFT are verified, while plain and
rolling modes are rejected. PE ARM64 adds bounded CFF NOP-sled, zero-move
PatternSubstitution, and StackStrings call-reference previews; all three have
Unicorn evidence and make no native Windows ARM64 claim. Mach-O ARM64 also has
bounded zero-move PatternSubstitution and StackStrings call-reference previews
under Unicorn, without a native Apple Silicon claim. PE x86 and x86-64
SelfModifyingCode runtime evidence,
Mach-O AArch64 APIHashing is checked natively for two imports through
branch-over NOP sleds in `__text`; the identifier is loaded into scratch `w16`
before calling the original import, so the import name remains visible.
Mach-O ARM32 A32 StackStrings supports only fixed `MH_PRELOAD` images without
relocations or dynamic-link commands; one literal `LDR r0` plus direct `BL` is
checked under Unicorn for the supported encoded modes.
PE AArch64 BlockReordering is limited to contiguous leaf functions up to 256
bytes, a register-only instruction whitelist, and in-range direct branches;
Unicorn checks register, vector, flag, FP, and memory observables. The PE
base-relocation directory is parsed directly without optional LIEF, and
malformed or unmappable relocation data fails closed; the native Windows ARM64
gate passed eight required cases in Windows ARM64 run `49175271390`: native process-result parity, five-input full-observable emulation, probability-zero image identity, PC-relative data rejection, and validation/write rollback. This supports only the pinned contiguous leaf profile; broader PE ARM64 layouts are unverified.
Mach-O ARM32 and i386 object-only NOP evidence,
PE x86 APIHashing evidence, PE x86-64 APIHashing evidence, Mach-O x86-64 APIHashing evidence, PE
x86/x86-64 and Mach-O x86-64 ImportObfuscation previews, Mach-O i386
ConstantUnfolding object-only evidence,
bounded PE ARM32/ARM64 StringObfuscation structural fixtures, object-only
Mach-O i386/ARMv7 StringObfuscation fixtures, a PE ARM64 NOP structural preview,
and PE ARM64 RegisterSubstitution, InstructionSubstitution, ConstantUnfolding,
InstructionExpansion, and DeadCodeInjection structural previews. A PE ARMNT
Thumb DeadCodeInjection, RegisterSubstitution, and InstructionSubstitution
fixtures add experimental cells, without a native Windows ARM32 runtime claim.
PE ARMNT Thumb PatternSubstitution adds a pinned emulation preview for a single
flag-neutral `MOV.W`-to-`EOR.W` zeroing form; flag-setting forms are rejected.
Mach-O AArch64 OpaquePredicates replaces only aligned block-entry NOPs with
fixed-width branches to a bounded XZR-based trampoline cave; Unicorn checks
registers, stack, link register, flags, and control flow for two functions.
Mach-O ARM32 A32 OpaquePredicates replaces only three aligned executable-text
NOPs with complementary branches over one unreachable MOV; Unicorn compares
registers, CPSR, SP, LR and control flow.
PE AArch64 uses the same trampoline with a stricter `.text` cave gate and checks
the PE image layout and ARM64 state under Unicorn; neither target claims native
Windows execution.
Mach-O ARM32 A32 PatternSubstitution changes only unconditional, flag-neutral
zero-immediate MOV instructions to EOR in the pinned Unicorn fixture.
PE ARM64 ShortJumpPatching widens conditional branches only when the encoding,
relocation state, `.text` bounds, and adjacent NOP slack satisfy its gate.
Unicorn checks CBZ/CBNZ/TBZ/TBNZ and full register/SP/NZCV state.
PE ARMNT Thumb DataFlowMutation is limited to low-register MOV-only leaves
ending in `bx lr`; branch, memory, unsupported machine, and other instructions
are rejected. Unicorn checks ABI observables.
PE ARMNT Thumb StackStrings accepts a single `ldr r0, [pc, #offset]` literal
reference followed immediately by `BL`; only XOR_SINGLE and ADD_SHIFT are
accepted, with Unicorn checking the resulting execution and stack alignment.
Mach-O ARM32 A32 DataFlowMutation is limited to MOV-register-only ARMv7 leaves
ending in one `bx lr`; its fixture checks ABI observables under Unicorn.
PE ARMNT Thumb InstructionExpansion adds a bounded four-byte non-S rewrite
with Unicorn register/CPSR comparisons, without a native Windows ARM32 claim.
PE ARMNT Thumb ConstantUnfolding is limited to zeroing low registers with a
same-width Thumb-1 EORS and has bounded Unicorn flag evidence only.
Object-only Mach-O i386 InstructionSubstitution and ARMv7 InstructionSubstitution,
RegisterSubstitution, InstructionExpansion, ConstantUnfolding, and
DeadCodeInjection experiments add six experimental cells without claiming
executable images or native runtime behavior. Mach-O i386
DeadCodeInjection replaces one two-byte NOP run with a self-MOV in an object;
this adds no native-runtime claim. Mach-O i386 RegisterSubstitution adds one
object-only cell without claiming executable-image or native-runtime support.
Mach-O i386 InstructionExpansion has bounded Unicorn evidence for one same-width
shift/add rewrite and a following branch; it does not claim native execution.
The ARMv7 InstructionExpansion,
ConstantUnfolding, and DeadCodeInjection objects also have bounded Unicorn body
comparisons that stop before `bx lr`.
The PE ARM32 Thumb fixture adds
structural NOP evidence; it does not
claim native Windows ARM32 execution. The Mach-O objects do not claim executable
images or runtime support. Exact-main run
[`47596431832`](https://github.com/seifreed/r2morph/actions/runs/47596431832)
passed the Windows ARM64 smoke on source
`39466dd69e5e921eb0dbbb0e53b0053f2ff0e718`; its seven required JUnit cases,
including InstructionExpansion and DeadCodeInjection, had zero failures,
errors, or skips. JUnit SHA-256:
`481be59f3a2b84b80455208e61cd4f48089692f5049a850b35dafedf674bf1b2`. The full
CI run remains in progress.
