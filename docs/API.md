# Python API

The supported package-root imports are listed in the
[stability contract](stability-contract.md). Import `EngineRunOptions` to
configure `MorphEngine.run`; the method returns a dictionary.

## Basic mutation

```python
from pathlib import Path

from r2morph import EngineRunOptions, MorphEngine

source = Path("input.elf")
output = Path("output.elf")

with MorphEngine() as engine:
    engine.load_binary(source).analyze()
    engine.add_mutation("nop")
    result = engine.run(EngineRunOptions(validation_mode="structural"))
    engine.save(output)

print(result["passes_run"])
print(result["total_mutations"])
print(result["validation"]["all_passed"])
```

Pass availability depends on the binary's format and architecture. Check the
[support matrix](support-matrix.json) before relying on a pass for a target.

## Runtime comparison

Runtime mode needs a validator and an original binary path. Loading a binary
with the default `writable=True` keeps that original path available to the
engine. It compares the input binary with the pipeline result before returning.

```python
from r2morph import EngineRunOptions, MorphEngine
from r2morph.validation import BinaryValidator

with MorphEngine() as engine:
    engine.load_binary("input.elf").analyze()
    engine.add_mutation("nop")
    result = engine.run(
        EngineRunOptions(
            validation_mode="runtime",
            runtime_validator=BinaryValidator(timeout=10),
        )
    )

runtime = result["validation"]["runtime"]
print(runtime["status"], runtime["checks_performed"])
```

`BinaryValidator` runs both files in isolated temporary directories. By default
it compares exit code, stdout, and stderr. Configure file observations with
`RuntimeComparisonConfig` and test cases with `add_test_case()` or
`load_test_cases()`. Runtime results identify `passed`, `failed`, `not_run`, or
`error`; `checks_performed == 0` never counts as a pass.

## Run options and result

`EngineRunOptions` accepts `validation_mode`, `rollback_policy`,
`checkpoint_per_mutation`, `validation_manager`, `runtime_validator`,
`runtime_validate_per_pass`, `report_path`, and `seed`. Pass an options object
to `engine.run(options)`; keyword arguments such as
`engine.run(validation_mode="structural")` are not supported.

The run result is a dictionary. Common fields include `passes_run`,
`total_mutations`, `pass_results`, `mutations`, `validation`, and
`execution_time_seconds`. `engine.build_report(result)` creates the full report
payload; `engine.save_report(path, result)` writes it as JSON.

## Command line

For CLI use, the equivalent commands are:

```bash
r2morph mutate input.elf -o output.elf -m nop --report report.json
r2morph validate input.elf output.elf --corpus fixtures/dataset/runtime_corpus.json
```

The installed command and its supported options are part of the compatibility
contract. The release workflow runs
[`examples/basic_usage.py`](../examples/basic_usage.py) from a temporary
directory against the built wheel.
