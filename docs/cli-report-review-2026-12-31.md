# CLI report review — 2026-12-31

Scope: the reported `r2morph -i winmine.exe -a -f morph` invocation, CLI option
handling, saved-output diagnostics, and artifact path safety. Reviewed against
`ad486b5c` plus the accompanying working-tree changes, using Python 3.15.3,
Typer 0.29.1, and radare2 on macOS ARM64.

## Findings and changes

| Finding | Result |
| --- | --- |
| The installed console script used `cli:app`, bypassing the positional dispatcher | Console script and module now use `main`, which routes simple mode through the same callback and error handling |
| Module dispatch treated `experimental` as an input filename | It is now recognized as a subcommand |
| The path helper could replace explicit output with a positional path | Explicit output keeps precedence |
| A saved output received `OK` even when its bytes were unchanged | The CLI compares SHA-256 digests and prints `NO CHANGES`; `--force` returns 1 for identical output, preserving output and report |
| Invalid mode/policy/format strings could pass through, or fall back silently | Mutation and report commands reject invalid choices with status 2; timeout and display limits must be positive |
| Mutation `--cache` was accepted but never used | It now reports that caching is unavailable; cache maintenance remains available |
| Simple-mode options before subcommands were discarded | Misplaced input/output/aggressive/force/seed options now fail with status 2 |
| Report, input, and output could alias each other | Workflows reject collisions before loading, including existing symlinks and hard links |
| README listed additional mutation flags absent from CLI selection | Documentation now distinguishes the five CLI names from additional Python API passes |

The reported mixed syntax is invalid in this checkout. `-f` is a boolean flag;
`morph` is a subcommand requiring its own input. The original reporter's
version, log, and `winmine.exe` were unavailable, so the historical cause of
that exact unchanged Minesweeper file is **not established**.

## Bounded installed-wheel checks

A local wheel was built and installed with no dependencies into a temporary
directory. A subprocess outside the checkout confirmed it imported the wheel's
package rather than the source tree. Both the installed console script and
`python -m r2morph.cli` passed these checks:

| Case | Expected and observed exit |
| --- | --- |
| `--version` | 0 |
| `experimental --help` | 0, with `analyze-enhanced` listed |
| Positional simple mode, aggressive + force, ELF containing only `ret` | 1, `NO CHANGES`, bytes unchanged |
| Option-style simple mode on that same ELF | 1, `NO CHANGES`, bytes unchanged |
| Reported mixed syntax | 2 |

The normal build dependency check found the optional build environment lacked
`wheel`; the build succeeded using the installed setuptools backend with
`--no-isolation --skip-dependency-check`. No project dependency was added.

The installed wheel also processed these repository PE fixtures with default
passes, `-a -f --seed 42`, structural validation, and separate output/report:

| Fixture | Retained mutations | Bytes changed | Exit | Structural validation |
| --- | ---: | --- | ---: | --- |
| `fixtures/dataset/pe_x86_64.exe` | 1 | yes | 0 | passed |
| `fixtures/dataset/pe_mutation_x86_64.exe` | 115 | yes | 0 | passed |

These are PE x86-64 fixture checks on macOS, not Windows execution evidence,
PE x86 support signoff, or Minesweeper compatibility evidence. No mutation
algorithms or target-support profiles were expanded by this review.

## Regression checks

The broad CLI run completed with **218 passed and 3 skipped** (221 collected):

```bash
venv/bin/python -m pytest -q --no-cov tests/unit/test_cli*.py \
  tests/unit/test_public_surface_contract.py tests/integration/test_cli*.py
```

Nine additional CLI collision/limit cases were added during that run and passed
in the targeted option-error suite (28 passed, including 19 already covered by
the broad run). Combined unique coverage is **227 passed, 3 skipped**. The
three skipped existing report-export/filter cases are not claimed as passed
coverage. This was the CLI suite, not the entire repository test suite.

The CLI unit/integration suite, new option/path/no-change tests, Ruff (excluding
pre-existing untracked macOS `._*` metadata), Black on changed Python files,
`git diff --check`, and `scripts/check_release_contract.py` were checked. See
the regression tests for executable coverage:

- `tests/unit/test_cli_entrypoint_contract.py`
- `tests/unit/test_cli_option_errors.py`
- `tests/unit/test_cli_path_resolution_contract.py`
- `tests/unit/test_cli_workflow_output_contract.py`
- `tests/integration/test_cli_unchanged_output.py`

The no-change integration tests cover simple mode, `morph`, and `mutate`, with
and without force, and verify input preservation and the retained JSON report.
The summary unit test also covers unchanged bytes despite a nonzero mutation
counter. Unforced unchanged runs retain status 0 for compatibility and display
the explicit warning.

Binary Ninja was unavailable and was not measured. This review does not close
any independent analyzer or platform release gate.

## Test review follow-up

The three skipped CLI report tests were reproduced as **3 failures** after
replacing their result-dependent skips with assertions. They used a minimal
general-purpose ELF fixture that did not guarantee retained mutations. The
tests now reuse `deterministic_nop_elf`, select only NOP substitution, fix the
seed, and use aggressive/force mode. Missing retained mutations or symbolic
status metadata is a failure, not a reason to skip. The two affected modules
pass all **7 tests with no skips**. Missing toolchain/package prerequisites
retain their normal availability skips.

After the correction the complete CLI unit/integration selection above passes
**230 tests with zero skips**. The seven affected-module tests also pass in
the isolated publishing checkout. Ruff, Black, the release-contract checker,
and `git diff --check` pass for this change; Ruff excludes only the pre-existing
untracked macOS `._*` metadata.

In this environment the generated symbolic statuses were `backend-unavailable`.
The tests exercise report filtering, JSON export, and `--require-results`
exit codes; they do not claim symbolic equivalence or availability of angr.

An attempted full repository run collected 12,448 tests but terminated with
`SIGILL` in Unicorn 2.1.4 during `Uc.mem_map`, at the first ARM32 A32
anti-disassembly integration test. Isolated subprocesses reproduced exit `-4`
using only Unicorn construction and memory mapping for ARM32, ARM64, and x86-64,
without r2morph transformations. This native-runtime blocker is not recorded
as a passing test or resolved by skipping the failing test.

A separate unit-only run collected 7,268 tests (plus five collection skips)
and also terminated with `SIGILL` in `Uc.mem_map`, this time in
`test_api_hashing_armnt_dynamic_resolver.py`. Neither interrupted run has a
completed-suite success result. No emulator test was disabled to obtain a
green run.

Publishing used an isolated `main` checkout because the original workspace's
`.git` directory rejects index writes. The pending changes were reconstructed
on `ad486b5c` with only reviewed source, tests, documentation, and artifact-ignore
rules. Generated campaigns, macOS metadata, IDA databases, an unrelated lockfile,
and unverified local report snapshots are excluded from the commit. The local
files are preserved. Earlier `git push origin main` attempts failed because the
environment could not resolve `github.com`; no remote publication is claimed.
