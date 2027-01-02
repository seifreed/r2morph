"""Exercise paired checkout routing through real Python and fixture workers."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import textwrap
import venv
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import paired_scale_benchmark as paired
from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_FIRST_SEED = 20261217
_BASELINE_SCRIPT = """
import argparse
import json
import os
import subprocess
import sys
from importlib.resources import files
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from r2morph import engine
from r2morph.adapters import process
from scripts import protection_maturity_worker as worker

def main():
    if sys.argv[1:] == ["--_worker-task"]:
        payload = json.load(sys.stdin)
        run = {
            "engine_marker": engine.MARKER,
            "resource_marker": files("r2morph").joinpath("marker.txt").read_text(),
            "engine_checkout": Path(engine.__file__).resolve().parents[1].name,
            "worker_checkout": Path(worker.__file__).resolve().parents[1].name,
            "adapter_checkout": Path(process.__file__).resolve().parents[2].name,
            "diagnostic": {"paths": [str(Path(engine.__file__).resolve())]},
            "worker_cwd": Path.cwd().name,
            "worker_pid": os.getpid(),
            "cli_pid": os.getppid(),
            "worker_source_commit": subprocess.check_output(
                ["git", "-C", str(Path.cwd()), "rev-parse", "HEAD"], text=True
            ).strip(),
            "dispatch_sha": os.environ["GITHUB_SHA"],
            "seed": payload["seed_start"],
            "transformation": {"status": "omitted"},
        }
        print(json.dumps({"results": [["fixture", run]]}))
        return
    parser = argparse.ArgumentParser()
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--passes")
    parser.add_argument("--first-seed", type=int)
    parser.add_argument("--count", type=int)
    parser.add_argument("--workers", type=int)
    parser.add_argument("--fixture-timeout-seconds", type=float)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--runtime-arguments-json", default="[]")
    args = parser.parse_args()
    results = worker.run_fixture_worker((
        args.fixture, range(args.first_seed, args.first_seed + args.count),
        args.output.parent, tuple(args.passes.split(",")), ((),),
        tuple(json.loads(args.runtime_arguments_json)), args.fixture_timeout_seconds,
    ))
    args.output.write_text(json.dumps({"fixtures": [{
        "runs": [result for _, result in results],
        "baseline_sha256": __import__("hashlib").sha256(args.fixture.read_bytes()).hexdigest(),
        "baseline_runtime": {}, "baseline_runtime_inputs": [],
    }]}))

if __name__ == "__main__":
    main()
"""


def _git(root: Path, *arguments: str) -> str:
    return subprocess.run(  # noqa: S603 - fixed Git operations in disposable test repositories.
        ["git", "-c", "core.autocrlf=false", "-C", str(root), *arguments],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _write(root: Path, relative: str, content: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _source_pair(tmp_path: Path) -> tuple[Path, Path, str, str]:
    candidate, baseline = tmp_path / "candidate", tmp_path / "baseline"
    candidate.mkdir()
    for package in ("r2morph", "r2morph/adapters", "r2morph/utils", "scripts", "tests", "tests/integration"):
        _write(candidate, f"{package}/__init__.py", "")
    for relative in (
        "scripts/scale_benchmark.py",
        "scripts/merge_scale_reports.py",
        "scripts/protection_maturity_worker.py",
        "r2morph/adapters/process.py",
        "r2morph/utils/logging.py",
    ):
        shutil.copyfile(_ROOT / relative, candidate / relative)
    _write(candidate, "scripts/protection_maturity_baseline.py", textwrap.dedent(_BASELINE_SCRIPT))
    _write(candidate, "tests/integration/elf_emulator.py", '"""Import-only emulator sentinel."""\n')
    _write(candidate, ".github/scripts/install_radare2.sh", "#!/bin/sh\nexit 0\n")
    _write(candidate, "pyproject.toml", '[project]\nname="paired-test-fixture"\nrequires-python=">=3.12"\n')
    _write(candidate, "r2morph/engine.py", 'MARKER = "baseline"\n')
    _write(candidate, "r2morph/marker.txt", "baseline-resource")
    _git(candidate, "init", "--initial-branch=main")
    _git(candidate, "config", "user.name", "Paired test")
    _git(candidate, "config", "user.email", "paired-test@example.invalid")
    _git(candidate, "config", "commit.gpgsign", "false")
    _git(candidate, "add", ".")
    _git(candidate, "commit", "-m", "baseline fixture")
    baseline_sha = _git(candidate, "rev-parse", "HEAD")
    _git(tmp_path, "clone", "--quiet", str(candidate), str(baseline))
    _write(candidate, "r2morph/engine.py", 'MARKER = "candidate"\n')
    _write(candidate, "r2morph/marker.txt", "candidate-resource")
    _git(candidate, "add", ".")
    _git(candidate, "commit", "-m", "candidate fixture")
    candidate_sha = _git(candidate, "rev-parse", "HEAD")
    _git(candidate, "update-ref", "refs/remotes/origin/main", candidate_sha)
    return baseline, candidate, baseline_sha, candidate_sha


def _manifest(tmp_path: Path) -> Path:
    binary = tmp_path / "fixture.elf"
    data = bytearray(128)
    data[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<HHIQQQIHHHHHH", data, 16, 2, 62, 1, 0, 0, 64, 0, 64, 56, 0, 64, 1, 0)
    binary.write_bytes(data)
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "binaries": [
                    {
                        "id": "fixture",
                        "project": "paired-test-fixture",
                        "revision": "fixture-v1",
                        "source_url": "https://example.invalid/fixture",
                        "license": "MIT",
                        "language": "C",
                        "symbols": False,
                        "path": str(binary.resolve()),
                        "sha256": hashlib.sha256(data).hexdigest(),
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return manifest


@pytest.mark.parametrize("autocrlf", ["false", "true"])
def test_pair_uses_each_checkout_in_real_worker_despite_candidate_import_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, autocrlf: str
) -> None:
    # Command configuration can override local/global Git settings on CI runners.
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.autocrlf")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", autocrlf)
    baseline, candidate, baseline_sha, candidate_sha = _source_pair(tmp_path)
    for relative in paired._PROTOCOL_FILES:
        expect((baseline / relative).read_bytes() == (candidate / relative).read_bytes())
    expect(paired.protocol_fingerprint(baseline) == paired.protocol_fingerprint(candidate))
    manifest = _manifest(tmp_path)
    workflow_sha = _git(candidate, "commit-tree", "HEAD^{tree}", "-p", candidate_sha, "-m", "workflow fixture")
    environment = tmp_path / "venv"
    venv.EnvBuilder(with_pip=False, symlinks=os.name != "nt").create(environment)
    python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    site_packages = subprocess.check_output(  # noqa: S603 - freshly created test interpreter.
        [str(python), "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"], text=True
    ).strip()
    # A path-based editable install remains on sys.path after PYTHONPATH is replaced.
    Path(site_packages, "candidate-editable.pth").write_text(f"{candidate}\n", encoding="utf-8")
    editable_marker = subprocess.check_output(  # noqa: S603 - fixed import probe in the test interpreter.
        [str(python), "-c", "from r2morph.engine import MARKER; print(MARKER)"],
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": ""},
        text=True,
    ).strip()
    expect(editable_marker == "candidate")
    monkeypatch.setenv("PYTHONPATH", str(candidate))
    monkeypatch.setenv("GITHUB_SHA", "f" * 40)
    monkeypatch.setattr(paired, "sys", SimpleNamespace(executable=str(python)))
    monkeypatch.chdir(candidate)

    report = paired.run_pair(
        baseline,
        candidate,
        baseline_sha,
        candidate_sha,
        workflow_sha,
        manifest,
        "fixture",
        paired.DEFAULT_PASSES[0],
        1,
        3,
        5.0,
    )

    expect(report["baseline_source_commit"] == baseline_sha)
    expect(report["candidate_source_commit"] == candidate_sha)
    expect(report["workflow_source_commit"] == workflow_sha)
    expect(report["seed"] == _FIRST_SEED + 1)
    expect(report["baseline"]["environment"] == report["candidate"]["environment"])
    workers = []
    for name, root, source_sha in (("baseline", baseline, baseline_sha), ("candidate", candidate, candidate_sha)):
        side = report[name]
        expect(side["source_commit"] == source_sha)
        measurement = side["results"][0]["measurements"][0]
        expect(measurement["measurement_errors"] == [])
        [run] = measurement["runs"]
        expect(run["engine_marker"] == name)
        expect(run["resource_marker"] == f"{name}-resource")
        expect(run["engine_checkout"] == root.name)
        expect(run["worker_checkout"] == root.name)
        expect(run["adapter_checkout"] == root.name)
        expect(run["diagnostic"] == {"paths": [f"<repo>{os.sep}r2morph{os.sep}engine.py"]})
        expect(run["worker_cwd"] == root.name)
        expect(run["worker_source_commit"] == source_sha)
        expect(run["dispatch_sha"] == "f" * 40)
        expect(run["seed"] == _FIRST_SEED + 1)
        expect(run["worker_pid"] != run["cli_pid"])
        expect(run["cli_pid"] != os.getpid())
        workers.append(run["worker_pid"])
        expect(_git(root, "status", "--porcelain", "--untracked-files=no") == "")
    expect(workers[0] != workers[1])
