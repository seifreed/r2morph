# Scale measurements

`scripts/scale_benchmark.py` runs the existing protection maturity harness once
per binary, pass, and seed. This keeps memory samples isolated and reports p50
and p95 transform time, peak worker RSS, output-size deltas, application,
omission and error rates, runtime divergences, restored errors, and measurement
failures.

Each repeat is capped at 3600 seconds by default. The workflow gives each
binary/pass shard a 360-minute job limit, allowing five full repeats plus
startup overhead. The harness prints repeat start and completion messages,
writes its report before returning failure for measurement errors, and the
workflow retains that report artifact for diagnosis.

The current harness is limited to Linux ELF x86-64. Use benign executables from
independent C, C++, Rust, and Go projects, and include symbol-rich and stripped
builds both below and at/above 50 MiB. The manifest pins each binary by SHA-256
and records the project revision, source URL, license, and language. The harness
requires HTTPS source URLs without embedded credentials and a non-empty license
identifier. It verifies ELF architecture, `.symtab` presence, and each binary
hash; keep the binaries and manifest with the published report so another
person can reproduce it.

Create a manifest beside the binaries:

```json
{
  "schema_version": 1,
  "binaries": [
    {
      "id": "project-c-release-symbols",
      "project": "project-name",
      "revision": "source-commit-or-release",
      "source_url": "https://example.org/project",
      "license": "MIT",
      "language": "C",
      "symbols": true,
      "target": "linux-elf-x86_64",
      "path": "./bin/program",
      "sha256": "64-character-sha256-from-sha256sum",
      "runtime_args": ["--background", "--version"]
    }
  ]
}
```

Run the three representative passes five times by default:

```bash
python scripts/scale_benchmark.py corpus.json \
  --repeats 5 \
  --timeout-seconds 3600 \
  --output docs/scale-results.json
```

For a later run over the same binary hashes and pass set, add
`--baseline docs/scale-results.json`. The report records percentage changes
in p50 time and peak RSS, plus output-size, application/omission, error, and
runtime-divergence changes. Comparisons require matching recorded runner
environments and reject reports without environment metadata. They also reject
different corpus hashes or binary/pass coverage; no noisy universal pass/fail
threshold is applied.

Use `--passes` to select other names accepted by
`scripts/protection_maturity_baseline.py`. Each sample records its size class,
hash, source metadata, raw runs, and evidence coverage; the report stores only
the binary filename, not local absolute repository or binary paths. Redaction
handles POSIX and Windows separators and case differences. p50/p95 use linear
interpolation; peak RSS comes from the isolated worker's OS high-water mark.
Missing memory measurements remain null and reduce the coverage count. A
restored-error count is reported only when a failed run's output hash matches
its original hash; this does not assert that a particular rollback mechanism
caused the equality.

Correctness, applicability, and representativeness are separate indicators.
Per-pass summaries report `comparable_runtime_runs` and `runtime_divergence_runs`
for observed correctness, and `applied_runs`/`omitted_runs` and their percentages
for applicability. Measurement errors remain separate from observed divergence.
The report-level `representativeness` counts corpus binaries, distinct binary
SHA-256 values, source repository URLs, languages, and covered language/symbol/
size profiles. Its `source_project_count` is the number of distinct declared
repository URLs, not a count of seeds, builds, or mutation passes; it does not
prove that those projects share no code. Missing provenance/profile metadata
in older reports contributes to `unclassified_binary_count`. Merging pass
shards recomputes these counts from deduplicated binary rows.

`analysis_scope_counts` preserves the scope of measured runs. The existing
protection harness limits mutation candidates in statically linked programs
to the first 128 functions by address, while retaining full baseline static
metrics. Such runs are labeled `bounded-static-address-scope`; they are not
evidence of full-program mutation analysis or applicability.

The optional Unicorn oracle has a cumulative 512 MiB mapped-memory budget.
Excessive mappings fail before allocation with `EmulationMemoryLimitError`,
which remains an explicit emulator error in raw measurements. This bounds
unsupported virtual-memory reservations, such as large Go runtime arenas;
native runtime and full static measurements remain separate. Adjacent missing
pages are mapped together instead of creating one Unicorn region per 4 KiB
page. Neither change establishes emulated OS/runtime support for those programs.

The opt-in integration checks require a complete manifest covering all four
languages, both symbol states, and both size classes for each language. Run
them on Linux with:

```bash
R2MORPH_SCALE_MANIFEST=corpus.json pytest -m large_binary \
  tests/integration/test_large_binary_scale.py
```

They exercise ControlFlowFlattening, RegisterSubstitution, and DeadCodeInjection
and require successful runtime comparisons and at least one applied mutation
per pass across the corpus. A pass may be omitted for an individual binary when
it finds no eligible function; those samples remain in the report, and the
release gate still requires every pass to apply somewhere in the corpus. They
are skipped when the manifest variable is not set.
Optional `runtime_args` are passed as separate process arguments to both the
original and transformed program. Use them for safe, non-interactive modes;
the benchmark never invokes the binary through a shell.

The report is descriptive evidence for its listed corpus and target. Synthetic
or padded binaries are stress inputs, not substitutes for independent project
binaries, and this result does not establish support for other formats or
architectures.

Each report also records the runner OS and release, machine architecture,
processor label when available, logical CPU count, and Python version. These
fields provide context for comparing timings; they do not normalize results
across different hardware or operating-system configurations.

`scripts/build_scale_corpus.py` checks out eight upstream projects at pinned
source commits and builds one small and one large program in each of C, C++,
Rust, and Go. It creates a symbol-rich binary and a `strip --strip-all` copy of
each build, then validates ELF architecture, `.symtab`, hashes, and all 16
language/symbol/size profiles before writing the manifest. A build that misses
any profile stops before measurement. The builds use the upstream source
licenses recorded in the manifest; 7-Zip's upstream unRAR restriction remains
part of its license identifier. The large FFmpeg build enables GPL codec
libraries and links them statically, so both symbol variants measure a binary
at the declared size class without padding its file.
The Godot editor build remains optimized with `dev_build=no` and sets
`debug_symbols=yes`; its symbol-preserving copy then removes DWARF sections
while retaining `.symtab`, keeping the corpus focused on static symbols. The
FFmpeg enables OpenJPEG and WebP and links them statically. Its core is built
with optimization level `-O1` to increase compiled code in the stripped large C
profile without padding the executable; profile size is checked before any
measurement starts.
The Rust corpus builds cap Cargo at two concurrent jobs to limit peak runner
resource use during corpus construction.

Dispatch [Large Binary Scale Benchmark](../.github/workflows/scale-benchmark.yml)
from `main` and leave `manifest_path` and `corpus_run_id` empty to build the
pinned corpus once on Ubuntu 24.04 x86-64. To reuse an existing build, provide
`corpus_run_id`; the workflow accepts only a main-branch scale run with a
successful corpus-build job, downloads its pinned artifact, and revalidates
the manifest, binary hashes, ELF targets, and symbol metadata before measuring.
The source artifact must still be retained by GitHub Actions. New corpus builds
are retained for 90 days. If an older corpus artifact has expired, reuse falls
back to that run's retained 90-day scale evidence bundle, which contains the same
manifest and binaries; the same manifest and binary checks still apply.
Either option measures each binary/pass pair on a separate runner,
then merges the shards after checking their source commit, manifest hash,
binary metadata, and pass coverage. The merged report records each shard's
runner environment so results remain interpretable across runners. Rust, Go,
and SCons versions are pinned by the workflow; the manifest records their
reported versions and the C/C++ compiler and strip tool versions. The run
retains the merged report, individual measurement shards, manifest, and built
binaries as a 90-day Actions artifact. Pass a repository-relative
`manifest_path` to measure a separately prepared corpus instead. The report
binds its manifest by SHA-256 and records the r2morph source commit. The builder
does not add binaries to the source repo.
Scale readiness requires a complete candidate-bound report that passes the
corpus, attempt and applicability checks and is published in the readiness
evidence ledger.

To measure a baseline and candidate together, set `baseline_source_sha` to a
full 40-character lowercase commit SHA reachable from `main`, and leave
`baseline_path` empty. The candidate is the dispatch commit; the workflow commit
is recorded separately. Both clean checkouts must have identical scale harness
and merger, fixture harness, worker supervision, emulator, radare2 installer, and dependency
declarations. A changed measurement protocol is rejected before measurements;
package version metadata alone does not change this protocol fingerprint.

Paired mode creates one job per binary/pass/seed. It runs the baseline first and
the candidate second, each through its own checkout's fixture harness in fresh
Python processes with verified module and worker paths. Both receive the same
absolute corpus manifest, binary, runtime arguments, seed, repeat inventory, and
3600-second timeout. The shared interpreter and installed dependencies stay the
same between the two measurements. Baseline-first ordering can still affect
caches and timing; pairing controls the recorded environment, not all runtime
variation.

The original mode keeps one job per binary/pass. Paired mode expands that matrix
by `repeats`, without truncating work: the pinned corpus with five repeats uses
240 jobs. Configurations beyond GitHub's 256-job matrix limit are rejected. A
pair contains one attempt per source so both sides fit within the hosted job's
six-hour limit even when each worker reaches its original deadline. See
[GitHub Actions limits](https://docs.github.com/en/actions/reference/limits).

The artifact retains every paired attempt and both `scale-baseline-results.json`
and `scale-results.json`. Their `source_commit` values come from the corresponding
checkout; `paired_provenance` keeps baseline, candidate and workflow commits plus
the shared protocol fingerprint. Environment maps identify each binary/pass and
seed and retain actual kernel metadata. Raw attempts are combined before
recomputing p50/p95; shard percentiles are never averaged. Paired aggregation
rejects missing/duplicate seeds or whole binary/pass groups against the common
manifest. The existing strict
comparator still requires identical complete environment maps. Both aggregates
are written before comparison, so a failed comparison preserves the measurements.
Omissions, measurement errors and unsupported emulator results remain explicit;
the existing gate still requires an observed application of every representative
pass across the corpus. A paired report alone does not close scale readiness.

The merger supports direct invocation, including outside the checkout working
directory: `python /path/to/r2morph/scripts/merge_scale_reports.py shard-*.json
--output partial-scale-results.json`. This preserves failed measurement rows
for review; generating a merged report does not make the campaign successful
or close scale readiness.

The large FFmpeg build statically links GPL-enabled x264, x265, VPX, and AOM
codec libraries plus BSD-licensed OpenJPEG and WebP. The builder removes x265's
`-lgcc_s` entry in a temporary
pkg-config overlay because Ubuntu 24.04 does not ship a static `libgcc_s`.
It omits dav1d because Ubuntu's development package provides no static archive.
