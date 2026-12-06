# Independent Review Packet

This packet preserves the independent human review of VM resistance evidence
for the exact historical commit listed below. The current production tree has
changed since that review. The current automated report lists
`human_signoff: not-attested`; this is informational because the project has
removed current human review of resistance results from its active objectives.
The historical approval remains bound to its reviewed commit; do not treat it
as current sign-off; do not treat the historical approval as current sign-off.

## Latest automated resistance evidence — 2026-12-06

The latest adversarial benchmark is run
[`47607326376`](https://github.com/seifreed/r2morph/actions/runs/47607326376)
on production source `8f6d1e89872f697a4a44b9067c759ee2839edd9b`. Its 33 jobs
completed across 362 fixtures and 7,964 pass pairs. The VM smoke covers 15
fixtures and 10 seeds, but its own report marks `human_adversarial_review` as
`pending-human-adversarial-review`. The archived [manifest](protection-adversarial-run-2026-12-06-47607326376.json),
[campaign report](protection-adversarial-campaign-2026-12-06-47607326376.json.gz),
[VM report](protection-vm-resistance-adversarial-2026-12-06-47607326376.json),
and [integrity test](../tests/unit/test_published_adversarial_run_47607326376.py)
provide the current bounded automated evidence. The CI report marks IDA
Pro unavailable because `idat` was not installed on the runner; Binary Ninja
is optional and remains unavailable. The historical human approval below
still covers only `a111f923df43a66826b71ab70db8a484532fbf3b`; it does not attest
to this newer campaign or current source, and no new review is required by the
active objectives.

## Target

- Reviewed commit: `a111f923df43a66826b71ab70db8a484532fbf3b`. The approval
  below applies to this exact commit.
- Original production evidence baseline: `9ac3e14`; inspect the current source
  and all relevant changes since that baseline.
- Scope: ELF x86-64 CodeVirtualization, VM diversification, analyzer corpus,
  and dispatcher/relocation/rewriter fuzzing.
- Binary Ninja: optional informational analyzer slot. The current environment
  has no valid license; report it as unavailable and exclude it from release
  sign-off blockers. No Binary Ninja license is required for this project.

## Evidence

- [`compatibility-corpus.md`](compatibility-corpus.md)
- [`test_code_virtualization_generic_isa_real.py`](../tests/integration/test_code_virtualization_generic_isa_real.py)
- [`protection-adversarial-corpus-2026-09-06-aad4aeb9-triton.json`](protection-adversarial-corpus-2026-09-06-aad4aeb9-triton.json)
- [`protection-adversarial-corpus-2026-09-06-de3111e4.json`](protection-adversarial-corpus-2026-09-06-de3111e4.json)
- [`protection-adversarial-corpus-2026-09-06-dbf77c59-triton.json`](protection-adversarial-corpus-2026-09-06-dbf77c59-triton.json)
- [`protection-adversarial-corpus-2026-09-06-01b50ea-triton.json`](protection-adversarial-corpus-2026-09-06-01b50ea-triton.json)
- [`protection-adversarial-corpus-2026-09-05-44bca563-triton.json`](protection-adversarial-corpus-2026-09-05-44bca563-triton.json)
- [`protection-adversarial-corpus-2026-09-05-a92e8b9-triton.json`](protection-adversarial-corpus-2026-09-05-a92e8b9-triton.json)
- [`protection-adversarial-corpus-2026-09-05-fa85d18-triton.json`](protection-adversarial-corpus-2026-09-05-fa85d18-triton.json)
- [`protection-adversarial-corpus-2026-09-05-c820685f-triton.json`](protection-adversarial-corpus-2026-09-05-c820685f-triton.json)
- [`protection-ida-mcp-corpus-2026-09-06-a7512ec5.json`](protection-ida-mcp-corpus-2026-09-06-a7512ec5.json)
- [`protection-ida-mcp-corpus-2026-09-06-a7512ec5-summary.json`](protection-ida-mcp-corpus-2026-09-06-a7512ec5-summary.json)
- [`protection-ghidra-corpus-2026-09-04-88258a05.json`](protection-ghidra-corpus-2026-09-04-88258a05.json)
- [`protection-adversarial-corpus-2026-09-05-83e6eee6-triton.json`](protection-adversarial-corpus-2026-09-05-83e6eee6-triton.json)
- [`protection-fuzz-2026-09-06-1c84fc56.json`](protection-fuzz-2026-09-06-1c84fc56.json)
- [`protection-fppackedidxnb-ida-2026-09-06-702450d7.json`](protection-fppackedidxnb-ida-2026-09-06-702450d7.json)
- [`protection-fppackedidxnb-ida-2026-09-06-a3b8c6e.json`](protection-fppackedidxnb-ida-2026-09-06-a3b8c6e.json)
- [`protection-ida-mcp-corpus-2026-09-06-702450d7.json`](protection-ida-mcp-corpus-2026-09-06-702450d7.json)
- [`protection-fuzz-2026-09-06-cf44477.json`](protection-fuzz-2026-09-06-cf44477.json)
- [`protection-adversarial-corpus-2026-09-06-38bee7f.json`](protection-adversarial-corpus-2026-09-06-38bee7f.json)
- [`protection-adversarial-corpus-2026-09-06-38bee7f-summary.json`](protection-adversarial-corpus-2026-09-06-38bee7f-summary.json)
- [`protection-adversarial-corpus-2026-09-06-bc2bff2.json`](protection-adversarial-corpus-2026-09-06-bc2bff2.json)
- [`protection-adversarial-corpus-2026-09-06-bc2bff2-summary.json`](protection-adversarial-corpus-2026-09-06-bc2bff2-summary.json)
- [`protection-adversarial-corpus-2026-09-06-43ba227c.json`](protection-adversarial-corpus-2026-09-06-43ba227c.json)
- [`protection-adversarial-corpus-2026-09-06-43ba227c-summary.json`](protection-adversarial-corpus-2026-09-06-43ba227c-summary.json)
- [`protection-adversarial-corpus-2026-09-06-6de7999e-triton.json`](protection-adversarial-corpus-2026-09-06-6de7999e-triton.json)
- [`protection-adversarial-corpus-2026-09-06-c0ceaaa6-triton.json`](protection-adversarial-corpus-2026-09-06-c0ceaaa6-triton.json)
- [`protection-adversarial-corpus-2026-09-06-a727f304.json`](protection-adversarial-corpus-2026-09-06-a727f304.json)
- [`protection-ida-mcp-corpus-2026-09-06-6de7999e.json`](protection-ida-mcp-corpus-2026-09-06-6de7999e.json)
- [`protection-ida-mcp-corpus-2026-09-06-6de7999e-summary.json`](protection-ida-mcp-corpus-2026-09-06-6de7999e-summary.json)
- [`protection-handler-clustering.json`](protection-handler-clustering.json)
- [`protection-bytecode-grammar.json`](protection-bytecode-grammar.json)
- [`independent-review.json`](independent-review.json)
- [`../scripts/check_release_contract.py`](../scripts/check_release_contract.py)
- [`../tests/unit/test_release_contract.py`](../tests/unit/test_release_contract.py)

The current `de3111e4` evidence records 159/159 virtualized samples, 171 virtualized
functions, zero unsupported functions, zero partial virtualizations, 939
completed analyzer runs, 15 Unicorn baseline errors, and 80,000 fuzz target
  runs. Triton and angr complete all 159 pairs. The latest detailed IDA MCP
corpus rerun, at `6de7999e`, contains 318 completed analyses with zero errors; Ghidra
remains represented by the completed 318-analysis report listed above.
For the named regression `elf_vm_fppackedidxnb_x86_64`, the bounded evidence
records one virtualized function, zero unsupported/partial functions, native
exit `6 -> 6`, IDA with `1/2` functions and zero errors, and Triton with `8/8`
original instructions semantically supported. Binary Ninja is measured by the
benchmark when its licensed API is available; older artifacts that predate
that integration remain historical evidence only.
At that historical rerun, the automated review reported `human_signoff:
not-attested` and `release_decision: block-vm-milestone`.
The current-state IDA MCP rerun for the named regression is recorded in the
`a3b8c6e` artifact: one original function, nine protected functions, and zero
analysis errors. Native ELF execution was not attempted on macOS.
The current CodeVirtualization corpus rerun records 15 explicit Unicorn
errors and 318 local IDA/Ghidra-unavailable rows; these are not attributed to
Triton or angr. Binary Ninja availability is now recorded by the adversarial
benchmark rather than excluded as a project decision. The full six-pass rerun
remains documented separately with its explicit unavailable-tool rows.
The `bc2bff2` rerun was performed after making partial virtualization fail
closed by default; the explicit `reject_partial_virtualization=False` override
is retained only for regression reproduction. The pushed CI workflow
`34028851868` for commit `a7512ec5` completed successfully across the full
matrix. The local Python 3.13 run completed 5531 tests with 123 expected skips
and 81.01% coverage after this default-policy change. CI state is not used as
human approval.

The current `a727f304` rerun preserves LSDA call-site mappings in VM unwind
metadata. It records 159/159 CodeVirtualization applications, 171 virtualized
functions, zero unsupported or partial virtualizations, 939 completed analyzer
runs, 15 isolated Unicorn errors, and 318 explicit local IDA/Ghidra-unavailable
rows. Angr and Triton complete every original/protected pair. This raw rerun
predates the Binary Ninja analyzer slot; the live benchmark contract now keeps
that slot explicit when its licensed API is available or unavailable. At that
historical rerun, human signoff was `not-attested`; the independent approval
recorded below is later.
The pushed CI workflow `34065194410` completed successfully across its Linux,
macOS, and Windows matrix, including installed-wheel smoke tests, typecheck,
lint, integration, and property/fuzz validation.
The fixture inventory covers 151 ELF x86-64 virtualization fixtures across all
12 declared capability categories, with no unclassified fixtures; the
repository contains 65 focused virtualization integration modules. This is
coverage evidence, not a claim of universal ISA support.

The current automated review rerun for `94ead726` passes all automated checks,
including the 264-cell support matrix, the Linux ELF x86-64 official target
scope, the RB-001 through RB-007 release-blocker ledger, the PE/Mach-O and
ARM/AArch64/x86 differential platform gap scope, the generated-corpus/generated-input
differential coverage scope, the scheduled continuous-evidence differential gate, the
native/performance/false-positive/decompiler/composition/instruction maturity
gap scope, the memory/calls/ABI/unwind/TLS/thread/FP/SSA-liveness VM semantic gap scope,
the VM fail-closed diagnostics contract, the pending human-adversarial VM
resistance scope, the scheduled adversarial continuous-evidence gate, the
`angr`/Binary Ninja analyzer availability split, and the existing 159-sample
virtualization corpus.
The same automated review verifies that unavailable analyzer slots, including
Binary Ninja, remain explicit unavailable evidence instead of completed
evidence.
The target history extends the compiler-generated ELF regression outside that
corpus to GCC fixed-load `-O0`, `-O1`, `-O2`, `-O3`, and `-Os`, GCC fixed-load
`-O2` with frame pointers, GCC PIE `-O2`, GCC stripped fixed-load `-O2`, and
Clang fixed-load `-O2`; the Linux CI integration job virtualizes its generic
GP, shift, and memory mix in all nine C images, three scalar floating-point
images, two packed SSE2 images, and three call-graph images and
preserves the native exit code, stdout, and stderr. The same job also builds
five arbitrary C++ ELF variants with structured `switch`/loop control flow
using GCC `-O0`, `-O2`, `-O3`, and `-Os`, plus Clang++ `-O2`, and verifies the
native result after virtualization. The generated instruction mix exercises
integer operations and comparisons through `imul`, `neg`, `not`, `cmp`,
`sete`, and `movzx`, as well as carry consumption and rotate round-trips
through `stc`, `adc`, `clc`, `sbb`, `rol`, and `ror`. CI run `34173770557`
completed successfully across the configured matrix.
That historical rerun reported `human_signoff: not-attested`. The later
independent approval recorded below supersedes that status. The release
contract at this commit also validates that the packet and compatibility
documentation do not contain broken local Markdown links. Release
`v0.4.0-alpha.1` is published
with wheel, source archive, SBOM, checksums, and verified provenance; this is
release evidence, not human approval.

The published `v0.4.0-alpha.1` release gate was rerun on 2026-09-08. The
release `SHA256SUMS` manifest verifies the wheel, source archive, and SBOM;
their SHA-256 values are `f175db70c2b176949d7d07bc7a5329c3b111bb0573f768f4bc9db956055666bb`,
`1a08e4ea9ac6872b463f43210ffb486c257a4fab64dbaef8e31488f054de3bb9`, and
`61ea1a117bb453782243b8ada1495a259e3bc7e1764074be96c777827fefc78e`,
respectively. GitHub attestation verification passes for all three release
artifacts. A fresh Python 3.13 isolated environment installs the wheel from
the release, imports `r2morph` as `0.4.0-alpha.1`, and reports
`r2morph 0.4.0-alpha.1` from the CLI. The repository release contract also
passes its current documentation-link and counter checks.

The current target also adds a real PE x86-64 regression outside the stable
ELF contract. The test compiles an arbitrary PE fixture, executes the original
and NOP-mutated images with the same exit code, and verifies repaired PE
checksum and integrity. The local test passes and the full CI run
`34173770557` validated the integration suite. Its only failed job was a
transient macOS radare2 checkout caused by DNS resolution; rerun
`34174862496` completed the full matrix successfully. PE remains
preview-only.

The current target also adds a real Mach-O arm64 execution regression. On
macOS, the test compares the original fixture with the NOP-mutated fixture,
re-signing the mutated image ad hoc because the original code signature is
invalidated by modification; exit code, stdout, and stderr remain identical.
The local ARM64/Mach-O regression tests pass, and CI run `34177508565`
completed the full matrix successfully. Mach-O and ARM64 remain experimental.

The current target fixes a semantic defect exposed by executing ARM64
instruction substitution on the real Mach-O fixture. The previous replacement
encoded `add w0, wzr, 0` as an operation using `wsp`, changing the process exit
code to `224`; the replacement now uses an `orr` form with `wzr`/`xzr` and
rejects immediates that cannot be represented by that encoding. The unit and
native regression tests pass (`9 passed`), and CI run `34180345005` completed
the full matrix successfully. This closes the tested immediate-substitution
case; ARM64 instruction and binary coverage remains experimental and
incomplete outside this fixture and encoding subset.

The current target extends that evidence with two arbitrary ARM64 Mach-O
executables compiled from C at test time. A representable `return 3` is
mutated and preserves its native exit code; an unrepresentable `return 37`
is rejected without mutation and preserves execution. The focused ARM64
integration module passes `7/7`, and CI run `34182601293` completed the full
matrix successfully. It also adds an arbitrary compiled ARM64 executable with
volatile memory, conditional control flow, arithmetic, division, and XOR; the
substitution pass applies two mutations across two functions and preserves the
native exit code. The focused module passes `8/8`, and CI run `34185103592`
completed the full matrix successfully.
The same generated ARM64 executable now includes an explicit redundant
instruction so the NOP pass is exercised on the arbitrary memory/control-flow
path as well; it applies a real mutation and preserves the native exit code.
The focused module passes `9/9`, and CI run `34189480116` completed the full
matrix successfully. ARM64 remains experimental.

The current target strengthens the PE preview evidence with a generated
x86-64 executable whose mutated function performs volatile memory access,
conditional control flow, arithmetic, and division before the redundant
instruction is rewritten. The original and mutated images both exit with
code `0`; checksum repair and PE integrity validation pass before and after
mutation. The local regression passes and CI run `34187173363` completed the
full matrix successfully. PE remains preview-only.
The current target also adds native PE substitution coverage on a generated
arbitrary executable with the same memory and control-flow mix. The pass
applies real substitutions, checksum repair and integrity validation pass,
and the mutated image preserves exit code `0`. The focused PE module passes
`2/2`, and CI run `34192212419` completed the full matrix successfully.

The current target also fixes ARM64 register substitution for 32-bit register
spellings. Candidate selection now preserves `wN` versus `xN` width, chooses
substitutes deterministically, and the generated native ARM64 regression is
restricted to macOS where the Mach-O compiler and executor are available. The
focused ARM64 contract passes `25/25` locally; CI run `34196695434` completed
the full configured matrix successfully, including typecheck, integration,
core, installed-wheel, and platform jobs. ARM64 remains experimental.

The current target records the generated ARM64 register-substitution evidence
in the exhaustive support matrix. The Mach-O/AArch64 cell is marked
`evidenced`, while the platform remains experimental and outside the official
Linux ELF x86-64 guarantee. The matrix still contains 264 explicit cells. At
that historical review point, the automated report still required human signoff.

The current target also adds a regression contract that rejects `supported`
status for every non-official format or architecture. PE, Mach-O, ARM, and
AArch64 may carry explicit evidence, but remain outside the official target.

The current target adds native PE x86-64 register-substitution evidence. A
compiler-generated executable is run before and after mutation under Wine;
the focused PE module passes `3/3`, and checksum repair plus PE integrity
validation pass after mutation. PE remains preview-only.

## Reproduction

Run from the repository root with the pinned Python 3.13 environment:

```bash
source /private/tmp/r2morph-venv313/bin/activate
python scripts/independent_review.py --output /tmp/independent-review.json
python -m pytest -q --no-cov tests/unit/test_independent_review_contract.py tests/unit/test_adversarial_benchmark_contract.py
```

The reviewer should compare the generated report with the committed reports,
then inspect the implementation and regression tests rather than relying on
the aggregate counters alone.

## Human checklist

- [x] Confirm the `elf_vm_fppackedidxnb_x86_64` regression is generic and not
      sample-specific.
- [x] Inspect memory, direct/indirect calls, returns, flags, FP/SIMD,
      varargs/ABI, unwinding, TLS/signals, SSA, and liveness paths.
- [x] Confirm unsupported instructions fail closed and cannot silently produce
      a partial protected function.
- [x] Confirm unsupported-instruction diagnostics include instruction address,
      mnemonic, type, size, bounded opcode preview, capability, and reason.
- [x] Review VM ISA/opcode diversification, dispatcher/handler alternatives,
      superinstructions, anti-tamper, and progressive bytecode protection.
- [x] Review the fuzz properties and failure handling for dispatcher,
      relocations, and rewriting.
- [x] Check that reports contain bounded metadata rather than raw sample bytes
      or analyst host paths.
- [x] Record any finding with a reproducer, severity, and affected commit; no
      findings were reported.

## Sign-off

Current automated report: `human_signoff: not-attested`;
`release_decision: no-human-signoff-required`.

The approval below remains valid only for its reviewed commit. The production
tree has changed since then. New human review is outside the active release
objectives; this packet retains the approval record for provenance.

### Historical agent review record (not current human sign-off)

Reviewer: Codex (AI coding agent)
Date (UTC): 2026-09-08
Result: TECHNICAL REVIEW RECORDED; HUMAN APPROVAL NOT ATTESTED
Reviewed commit: `fa5cbf0` (historical)
Independence statement: This is an AI-assisted repository review, not a
human independent review or approval. The reviewer has no authority to attest
human independence on behalf of a person.

### Independent human review

Reviewer: Marc Rivero Lopez (identity confirmed by the project owner)
Affiliation: Not provided
Date (UTC): 2026-11-08
Result: APPROVE
Findings: None reported
Reviewed commit: `a111f923df43a66826b71ab70db8a484532fbf3b`
Independence statement: The project owner confirmed on 2026-11-09 that the
reviewer acted independently of the authoring team and has specialist
experience in binary rewriting and virtualization. The signoff is recorded
from that explicit confirmation and is not cryptographically signed.

This approval applies to the reviewed commit only. Changes to production code,
build configuration, or release automation require a new independent review.
