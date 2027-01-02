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

**r2morph** is a metamorphic mutation engine that applies tracked binary transformations with validation, rollback, and machine-readable reports. It uses **radare2** for analysis and includes 22 mutation passes. Pass support depends on the binary format and architecture; see the [support matrix](docs/support-matrix.json) and [pass maturity guide](docs/pass-maturity.md).

### Key Features

| Feature | Description |
|---------|-------------|
| **22 Mutation Passes** | NOP, instruction and register substitution, virtualization, and more |
| **ELF, PE, and Mach-O** | Support and validation level are defined per pass and architecture in the [support matrix](docs/support-matrix.json) |
| **4 Validation Modes** | Structural, runtime, symbolic (angr), CFG integrity |
| **Session Management** | Checkpoint/rollback system preserving binary state across mutation passes |
| **SARIF 2.1.0 Reports** | OASIS SARIF with MITRE ATT&CK taxonomy, fingerprints, code flows |
| **JSON Reports** | Documented schema, metadata, timing, gate evaluation |
| **Detection Suite** | Packer signatures, entropy analysis, pattern matching, similarity hashing |
| **Devirtualization** | VM handler analysis, MBA simplification (Z3-based) |

---

## Installation

### Prerequisites

- Python 3.12–3.15
- radare2 6.2.6 installed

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

### Development Install

```bash
git clone https://github.com/seifreed/r2morph.git
cd r2morph
pip install -e ".[dev]"
```

---

## Support Matrix

The supported baseline is Linux ELF x86-64. All 22 mutation passes are Tier 1
on this baseline. All 264 declared cells are stable within their documented
runtime, safety, and compatibility evidence profiles. Check the [support
matrix](docs/support-matrix.json) for pass and target details, and the
[pass maturity guide](docs/pass-maturity.md) for validation levels. See the
[compatibility corpus](docs/compatibility-corpus.md) for differential testing.
Platform support claims are tied to the code, tests, fixtures, and build inputs
used to produce their linked evidence.

---

The [scale benchmark](docs/scale-benchmark.md) can reuse a verified corpus from
its original artifact or the retained scale-evidence bundle. New corpus
artifacts are retained for 90 days; expired artifacts do not count as successful
measurements, and manifest hashes are checked before reuse.
Scale reports keep three indicators separate: observed runtime correctness,
application/omission rates, and corpus representativeness. The
`representativeness` summary counts binary hashes, declared source projects,
languages, and symbol/size profiles independently of seeds and pass shards.
Analysis scope is recorded separately; repeated runs do not establish coverage
of additional independent programs.
The standalone scale-report merger preserves failed and omitted measurements;
producing a merged report does not make an incomplete campaign release-ready.
An optional `baseline_source_sha` mode measures baseline and candidate
sequentially on the same runner for each binary/pass/seed. It verifies immutable
main-reachable sources, identical measurement protocols and dependency
declarations, and imports each checkout in fresh Python processes. Both raw
aggregates retain source/workflow SHAs and each seed's actual environment;
comparison still rejects environmental differences and leaves omissions,
measurement failures, and the per-pass applicability gate visible.
The auxiliary ELF emulator batches contiguous page mappings and caps mapped
memory at 512 MiB. Reservations beyond that budget produce an explicit
`EmulationMemoryLimitError`; unavailable emulation is not a successful runtime
comparison. Native observations and full baseline static metrics remain separate.

## Mutation Passes

### Tier 1: Linux ELF x86-64

Passes in this profile: `nop`, `substitute`, `register`, `instruction-expansion`,
`block-reordering`, `dead-code-injection`, `control-flow-flattening`,
`opaque-predicates`, `code-virtualization`, `anti-disassembly`,
`data-flow-mutation`, `short-jump-patching`, `constant-unfolding`,
`code-mobility`, `function-outlining`, `api-hashing`, `import-obfuscation`,
`self-modifying-code`, `stack-strings`, `string-obfuscation`,
`pattern-substitution`, and `polymorphic-engine`.

### Stable CLI options on Linux ELF x86-64

| Pass | CLI Flag | Description |
|------|----------|-------------|
| **NOP Insertion** | `-m nop` | Inserts benign NOP equivalents at safe locations |
| **Instruction Substitution** | `-m substitute` | Replaces instructions with semantically equivalent alternatives |
| **Register Substitution** | `-m register` | Substitutes unused caller-saved registers while preserving live call inputs, Linux exit syscall registers, and architecture-specific single- or pair-register ABI returns; supports extended x86-64 `movd` operands and leaves ARM64 values live across calls unchanged |
| **Instruction Expansion** | `-m expand` | Rewrites instructions to equivalent sequences that fit the available space |
| **Block Reordering** | `-m block` | Reorders basic blocks with jump patching |

### Additional passes

Other passes are available through the Python API with target-specific support
profiles. The CLI currently accepts only `nop`, `substitute`, `register`,
`expand`, and `block`; the additional passes below are not CLI mutation names.
Consult the support matrix and pass maturity guide before using them.

| Pass | Description |
|------|-------------|
| **Dead Code Injection** | Injects semantically neutral code in padding regions |
| **Control Flow Flattening** | Inserts opaque predicates and jump obfuscation |
| **Opaque Predicates** | Writes opaque predicate instructions into basic blocks |
| **Code Virtualization** | Translates instructions to VM bytecode with dispatcher |
| **Anti-Disassembly** | Injects anti-disassembly snippets |
| **Data Flow Mutation** | Data flow analysis-driven safe substitutions |
| **Short Jump Patching** | Patches short jumps to equivalent sequences |
| **Constant Unfolding** | Unfolds constant expressions into multi-instruction equivalents |
| **Code Mobility** | Relocates blocks to code caves with trampolines |
| **Function Outlining** | Distributes function chunks across code caves |
| **API Hashing** | Hash trampolines obscuring PLT references |
| **Import Obfuscation** | Jump stub indirection for import calls |
| **Self-Modifying Code** | XOR-encrypts function bodies with runtime decryptor |
| **Stack Strings** | Rewrites selected strings into stack construction sequences |
| **String Obfuscation** | Reversibly encodes selected string data |
| **Pattern Substitution** | Applies target-specific instruction pattern rewrites |
| **Polymorphic Engine** | Generates equivalent instruction sequences |

---

## Validation

| Mode | Flag | Status | Description |
|------|------|--------|-------------|
| **Structural** | `--validation-mode structural` | Stable | Binary format integrity checks (always runs) |
| **Runtime** | `--validation-mode runtime` | Stable | Compares original vs mutated execution (exit code, stdout, stderr, files) |
| **Symbolic** | `--validation-mode symbolic` | Experimental | Bounded symbolic step via angr (ELF x86_64, advisory) |
| **CFG Integrity** | Automatic | Experimental | Reachability and edge preservation checks |

Runtime comparison runs the original and candidate in separate temporary
directories initialized from the same working directory. It compares stdout
and stderr as bytes by default, records monitored files by existence, size,
and SHA-256, and stages copies without changing the input files or working
directory. Working-directory snapshots containing symlinks are rejected before
the executable is copied or run. Runtime execution requires trusted programs:
a temporary working directory is not a security sandbox for arbitrary file access. The
Python API requires an explicit runtime validator; a run with no checks is
reported as `not_run`, never as a pass.
Runtime JSON results, text summaries, and structured CLI logs distinguish
`passed`, `failed`, `not_run`, and `error`. Only `passed` produces a successful
validation exit status.
For `error` and `not_run`, similarity is the non-comparable `0.0` placeholder;
it is not a measurement of semantic equivalence.
Requested runtime validation also runs with an empty mutation pipeline and
records its outcome in the returned engine result and saved report.

The manual `Platform Evidence` workflow repeats the eight bounded platform
groups on one source SHA. It reuses the differential tests but does not replace
the full differential campaign required for releases. Stable-major gates require
both platform and scale evidence to match the candidate, allowing only later
commits that publish that same evidence.

Release validation checks for one nonempty changelog section for the tag version
before publishing to PyPI. Both plain version headings and headings ending in
`(candidate)` are accepted; duplicate version sections are rejected. Release
recovery uses the same notes extraction.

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

---

## CLI Reference

The installed `r2morph` command and `python -m r2morph.cli` share the same
dispatcher. Both accept `r2morph input.exe [output.exe]` and the option form
`r2morph -i input.exe -o output.exe`. Explicit `-i`/`-o` options take precedence
over positional paths. Subcommands come first: `r2morph morph input.exe -a -f`;
`r2morph -i input.exe -a -f morph` is invalid because `morph` needs its own
input argument. `-f` is a boolean force flag, not a format or command selector.

Saving a file does not guarantee that a safe mutation was available. The CLI
compares the input and saved output SHA-256 digests and prints `NO CHANGES`
when they are identical. With `-f`/`--force`, that outcome exits with status 1;
without it, the run completes with status 0 and the warning. The output and
diagnostic report are retained in both cases. `--aggressive` increases mutation
attempts within the existing safety rules; it cannot guarantee a change to
every binary. Inspect mutation counts, pass errors, and rollback reasons in the
report. Structural validation alone does not establish runtime equivalence.

Place workflow options after the subcommand. Simple-mode `-i`, `-o`, `-a`,
`-f`, and `--seed` before a subcommand are rejected rather than ignored.
CLI option-error tests explicitly select and verify both plain and colored diagnostics, and check
that invalid options do not start the workflow or clear the analysis cache.
Windows CI runs independent PE transaction suites even after another mutation
suite fails; their JUnit gates still reject missing, skipped, or failing cases.
Failing native PE x86 FunctionOutlining runs retain their generated source and
original/mutated executables as a reproduction artifact for five days.
PE x86/x86-64 FunctionOutlining preserves loader relocation fields and excludes
affected chunks and caves. It skips mutation when LIEF cannot read the PE metadata
or the analysis base cannot be verified against section RVAs; it does not repair
relocation tables to support moving those fields.
Unknown validation modes, rollback policies, symbolic policies, and report
formats are rejected with status 2. Timeouts and function display limits must
be positive. Mutation workflows currently reject `--cache` because they do
not consume the analysis cache; `--clear-cache` and `r2morph cache` remain
available for cache maintenance.

Input, binary output, and report must refer to different files. The CLI rejects
collisions, including existing symlinks and hard links, before loading the
binary so a report cannot overwrite the executable. In-place mutation is not
supported by these CLI workflows.

See the [CLI report review](docs/cli-report-review-2026-12-31.md) for verified
invocations, regression coverage, and the limits of the PE fixture checks.
Report-filter integration tests use a compiled deterministic fixture and fail
if the expected retained mutation or symbolic-status metadata is missing;
an empty report no longer silently skips those checks.

Generated campaigns under `temp/`, macOS resource metadata, local IDA databases,
and the unrelated local `uv.lock` are excluded from version control. The
existing unverified local report snapshots are also ignored; published support
claims continue to require their checked-in evidence.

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
from r2morph import EngineRunOptions, MorphEngine

with MorphEngine() as engine:
    engine.load_binary("input.elf").analyze()

    engine.add_mutation("nop")
    engine.add_mutation("substitute")
    engine.add_mutation("register")

    result = engine.run(EngineRunOptions(validation_mode="structural"))
    engine.save("output.elf")

print(f"Applied {result['total_mutations']} mutations")
```

See the [Python API guide](docs/API.md) for run options and runtime validation.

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

- Python 3.12–3.15
- radare2 6.2.6
- Optional: `lief` (additional format support), `angr` (symbolic validation), `frida` (instrumentation), `z3-solver` (MBA simplification)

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
