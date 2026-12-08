<p align="center">
  <a href="https://github.com/seifreed/r2morph/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/seifreed/r2morph/ci.yml?branch=main&style=flat-square&label=CI" alt="CI status"></a>
  <a href="https://pypi.org/project/r2morph/"><img src="https://img.shields.io/pypi/v/r2morph?style=flat-square" alt="PyPI version"></a>
  <img src="https://img.shields.io/badge/Python-3.12%E2%80%933.15-blue?style=flat-square&logo=python&logoColor=white" alt="Python 3.12 to 3.15">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="MIT license"></a>
</p>

<h1 align="center">r2morph</h1>

<p align="center"><strong>Transform binaries, check what changed, and keep a reproducible report.</strong></p>

`r2morph` is a Python command-line tool for applying tracked mutations to
binaries and validating the result. It uses radare2 to inspect files, records
what each pass changed, and can write JSON or SARIF reports.

## Start here

### 1. Install

You need Python 3.12–3.15 and [radare2 6.2.6](https://github.com/radareorg/radare2).
Then install the package:

```bash
python -m pip install r2morph
r2morph --help
```

For development, clone the repository and install its development tools:

```bash
git clone https://github.com/seifreed/r2morph.git
cd r2morph
python -m pip install -e ".[dev]"
```

### 2. Build a small test program

This example creates a Linux ELF x86-64 program that exits with code `0`:

```bash
cat > demo.c <<'EOF'
int main(void) {
    volatile int answer = 40 + 2;
    return answer == 42 ? 0 : 1;
}
EOF

cc -O0 -fno-pie -no-pie demo.c -o demo
```

### 3. Inspect, mutate, and review

```bash
r2morph analyze ./demo
r2morph functions ./demo

r2morph mutate ./demo \
  --output ./demo.mutated \
  --mutation nop \
  --mutation substitute \
  --seed 1337 \
  --report ./report.json

r2morph report ./report.json --summary-only
```

### 4. Compare runtime behavior

Create `cases.json` to describe the run to compare:

```bash
cat > cases.json <<'EOF'
[
  {
    "description": "default run",
    "args": [],
    "stdin": "",
    "expected_exitcode": 0
  }
]
EOF

r2morph validate ./demo ./demo.mutated --corpus ./cases.json
```

The seed makes mutation choices reproducible. `mutate` uses structural
validation by default; `validate` runs the original and mutated program against
the cases in the corpus. Runtime validation executes both files, so use an
isolated environment for untrusted samples.

To emit SARIF for code-scanning tools, add `--format sarif` to `mutate` or
`report`.

## What is supported?

The project's official target is **Linux ELF x86-64**. Other targets have
narrower evidence and should be treated as previews:

| Target | Status |
| --- | --- |
| Linux ELF x86-64 | Official target |
| PE | Preview / alpha |
| Mach-O | Experimental |
| x86 32-bit, ARM, AArch64 | Experimental; support varies by pass and file |

A supported format does not mean every mutation pass supports every binary.
Check the [machine-readable support matrix](docs/support-matrix.json) and
[pass maturity guide](docs/pass-maturity.md) before relying on a specific
combination. See the [stability contract](docs/stability-contract.md) for what
the project promises at this release stage.

## Python example

The same engine is available from Python:

```python
from r2morph import MorphEngine

with MorphEngine() as engine:
    engine.load_binary("program").analyze()
    engine.add_mutation("nop")
    result = engine.run()  # Structural validation is the default.
    engine.save("program.mutated")
    engine.save_report("report.json", result)

print(f"Applied {result['total_mutations']} mutations")
```

## Common commands

| Goal | Command |
| --- | --- |
| Inspect a binary | `r2morph analyze FILE` |
| List functions | `r2morph functions FILE` |
| Apply mutations | `r2morph mutate FILE -o OUTPUT -m nop` |
| Compare runtime behavior | `r2morph validate ORIGINAL MUTATED --corpus CASES.json` |
| Review a report | `r2morph report REPORT.json --summary-only` |
| See all options | `r2morph COMMAND --help` |

## Learn more

- [Support matrix](docs/support-matrix.json) — supported format, architecture, and pass combinations
- [Architecture](docs/ARCHITECTURE.md) and [Python API](docs/API.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Logging and observability](docs/observability.md)
- [Compatibility corpus and replay](docs/compatibility-corpus.md)
- [Pass maturity](docs/pass-maturity.md)

## Validation

CI tests Python 3.12–3.15 on Linux, Windows, macOS ARM, and macOS Intel. The
latest exact-main run [passed 24/24 jobs](https://github.com/seifreed/r2morph/actions/runs/47978667151).
Cross-platform mutation evidence is fixture-bounded; it does not claim that
all passes work on every format or architecture.

## Contributing

Use the development installation above to run the project locally. Bug reports
and feature requests are welcome in
[GitHub Issues](https://github.com/seifreed/r2morph/issues).

## License

MIT — see [LICENSE](LICENSE).
