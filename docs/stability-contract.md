# Public API and CLI compatibility contract

This contract defines the compatibility surface intended for the 1.0 release.
The current `0.4.0-beta.1` release remains pre-stable; the contract does not
claim that 1.0 criteria have already been met.

## Python API

The package root is the supported import surface:

```python
from r2morph import Binary, EngineRunOptions, MorphEngine, Pipeline
```

`r2morph.__all__` and the behavior of those exported classes are covered by
`tests/unit/test_public_surface_contract.py`. CI also runs this contract
against the installed wheel on Linux and in the cross-platform package smoke
job. Modules not exported by the package root remain implementation details
unless a later version explicitly promotes them here.

`EngineRunOptions` is the supported argument to `MorphEngine.run`. Results are
plain dictionaries; run options and result fields are covered by the same
installed-package contract and engine-run tests.

### Runtime validation results

Runtime observations use the same `status` in the SDK result, serialized JSON,
human-readable result, and CLI structured log:

| Status | Meaning |
|---|---|
| `passed` | The enabled checks completed and matched. |
| `failed` | Completed observations differ or violate the configured expectations. |
| `not_run` | No comparison checks were enabled. |
| `error` | An execution did not complete, including launch failure or timeout. |

Only `passed` sets `passed=True`. `checks_performed` records the comparison
signals considered; it is zero for `not_run`. Runtime CLI validation exits with
0 only for `passed`, and 1 for the other three states. Requesting runtime
validation through `EngineRunOptions` requires a runtime validator; it cannot
report success without one. Engine results retain the serialized runtime
observations under `validation.runtime`.
An engine with no mutation passes still performs the requested runtime
comparison and records its result, while mutation counters remain zero.
Working-directory snapshots containing symbolic links are rejected before
copying the executable or starting either process, including broken links and
links with the executable's filename. This avoids following a copied link back
to the input tree or another file. Runtime validation is for trusted programs:
a temporary working directory is not an OS sandbox and does not prevent an
executable from deliberately writing an absolute path outside that directory.
File observations are compared only when both executions complete. For `error`
and `not_run`, `similarity_score=0.0` is a non-comparable placeholder rather
than a measurement of semantic equivalence; consumers must inspect `status`
and `checks_performed`. Completed comparisons retain their measured score,
including when their status is `failed`.

## CLI

The installed `r2morph` command is bound to `r2morph.cli:main`, sharing positional
dispatch and callback error handling with module execution. Its top-level
commands, the `morph`/`mutate` aliases, and the long options of `mutate` are
compatibility surfaces. The regression test for these names is
`tests/unit/test_public_surface_contract.py`, including when CI imports the
installed wheel rather than the source checkout.

The default command, `analyze`, `functions`, `validate`, `diff`, `report`,
`version`, `cache`, and `experimental analyze-enhanced` are listed explicitly
so changes to command routing are reviewed as API changes. The short options
remain aliases for their corresponding long options.

An identical saved output is reported as `NO CHANGES`. Without `--force` the
run retains status 0; with `--force` it returns 1 and preserves the output and
diagnostic report. Invalid choices and misplaced simple-mode options return
status 2. Mutation `--cache` remains a recognized option but reports that it is
unavailable instead of silently doing nothing. CLI mutation workflows reject
input/output/report path aliases; in-place mutation is not supported.

## Compatibility policy for 1.0 and later

- A minor release may add Python exports, commands, options, and report fields.
- A minor release must not remove or change the meaning of a contracted export,
  command, option, or report field.
- A removal or incompatible behavior change requires a deprecation period and a
  major version change. The release notes must identify the replacement and
  migration path.
- JSON and SARIF compatibility is governed by their checked-in schemas and
  schema-version fields; schema changes require the associated contract tests.
- Experimental commands and mutation capabilities are excluded from stability
  guarantees and must remain labeled experimental in help and documentation.

Before 1.0, changes may still revise this contract. The 1.0 release gate must
require this document and its regression tests to match the shipped package.
