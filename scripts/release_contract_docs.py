"""Documentation and release-claim checks for the release contract."""

from __future__ import annotations

import json
from pathlib import Path

try:
    from scripts.protection_maturity_baseline import CORPUS_PASS_NAMES
except ModuleNotFoundError:
    from protection_maturity_baseline import CORPUS_PASS_NAMES

try:
    from scripts.release_contract_common import (
        _BANNED_BINARY_NINJA_OMISSION_PHRASES,
        _DOCUMENTATION_LINK_FILES,
        _FORBIDDEN_RELEASE_CLAIMS,
        _MARKDOWN_LINK_PATTERN,
        _RELEASE_BLOCKER_FRAGMENTS,
        _RELEASE_BLOCKER_ID_PATTERN,
        _RELEASE_BLOCKER_IDS,
        _RELEASE_BLOCKER_INDEX_AREAS,
        _RELEASE_BLOCKER_REQUIRED_ENTRY_COUNT,
        _RELEASE_HONESTY_FILES,
        ROOT,
        VM_HANDLER_COUNT,
        _check_version,
    )
except ModuleNotFoundError:
    from release_contract_common import (
        _BANNED_BINARY_NINJA_OMISSION_PHRASES,
        _DOCUMENTATION_LINK_FILES,
        _FORBIDDEN_RELEASE_CLAIMS,
        _MARKDOWN_LINK_PATTERN,
        _RELEASE_BLOCKER_FRAGMENTS,
        _RELEASE_BLOCKER_ID_PATTERN,
        _RELEASE_BLOCKER_IDS,
        _RELEASE_BLOCKER_INDEX_AREAS,
        _RELEASE_BLOCKER_REQUIRED_ENTRY_COUNT,
        _RELEASE_HONESTY_FILES,
        ROOT,
        VM_HANDLER_COUNT,
        _check_version,
    )


def _check_readme_support_summary(matrix: dict[str, object]) -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    if "docs/support-matrix.json" not in readme or "docs/pass-maturity.md" not in readme:
        raise ValueError("README must link to the current support matrix and pass maturity contract")
    if not isinstance(matrix.get("matrix"), dict):
        raise ValueError("support matrix summary is missing")


def _check_readme_pass_surface(matrix: dict[str, object]) -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    if "docs/support-matrix.json" not in readme or "docs/pass-maturity.md" not in readme:
        raise ValueError("README pass overview must link to the detailed support contract")
    outlining = next((entry for entry in matrix["passes"] if entry["name"] == "function-outlining"), None)
    arm32_cell = (
        next(
            (
                cell
                for cell in outlining.get("evidence_cells", [])
                if cell.get("format") == "ELF" and cell.get("architecture") == "ARM"
            ),
            None,
        )
        if outlining
        else None
    )
    required_evidence = (
        "tests/integration/test_function_outlining_elf_arm32.py::"
        "test_elf_arm32_function_outlining_preserves_full_modeled_state",
        "tests/integration/test_function_outlining_elf_arm32.py::"
        "test_elf_arm32_function_outlining_rejects_unsupported_layout_without_writes",
    )
    if arm32_cell is None or any(test not in arm32_cell.get("evidence", []) for test in required_evidence):
        raise ValueError("Function Outlining ELF ARM32 preview is missing bounded behavior and rejection evidence")


def _check_readme_cross_platform_parity(matrix: dict[str, object]) -> None:
    readme = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    target = matrix["official_target"]
    target_description = f"{target['os'].title()} {target['format']} {target['architecture']}"
    summary = matrix["matrix"]["summary"]
    stability_counts = summary["stability_counts"]
    stable_passes = [entry["name"] for entry in matrix["passes"] if entry["stability"] == "tier-1"]
    experimental_count = stability_counts.get("experimental", 0)
    experimental_scope = (
        "No passes remain experimental on the official target."
        if experimental_count == 0
        else f"{experimental_count} remain experimental on the official target"
    )
    non_official_experimental = any(
        cell["support_status"] == "experimental"
        for entry in matrix["passes"]
        for cell in entry["target_cells"]
        if (cell["format"], cell["architecture"]) != (target["format"], target["architecture"])
    )
    non_official_unstable = [
        cell
        for entry in matrix["passes"]
        for cell in entry["target_cells"]
        if (cell["format"], cell["architecture"]) != (target["format"], target["architecture"])
        and cell["support_status"] != "supported"
    ]
    target_scope = (
        "The remaining preview and experimental target cells are PolymorphicEngine"
        if non_official_unstable
        and all(
            entry["name"] == "polymorphic-engine"
            for entry in matrix["passes"]
            for cell in entry["target_cells"]
            if cell in non_official_unstable
        )
        else "Other targets remain"
    )

    for fragment in (
        f"The supported baseline is {target_description}.",
        f"All {len(stable_passes)} mutation passes are Tier 1",
        experimental_scope,
        "pass-specific preview or experimental support"
        if not non_official_unstable
        else target_scope,
        "docs/support-matrix.json",
    ):
        if fragment not in readme:
            raise ValueError(f"README support scope is missing or stale: {fragment}")

    stable_section = readme.split("### Tier 1:", 1)[-1].split("## Other formats", 1)[0]
    if any(f"`{name}`" not in stable_section for name in stable_passes):
        raise ValueError("README Tier 1 pass list does not match the support matrix")
    if stability_counts.get("experimental", 0) != 0 or (
        non_official_experimental and target_scope not in readme
    ):
        raise ValueError("README must distinguish official pass maturity from target-specific limitations")


def _check_readme_differential_summary() -> None:
    readme = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    workflow = (ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    corpus = " ".join((ROOT / "docs" / "compatibility-corpus.md").read_text(encoding="utf-8").split())
    for fragment in ("--passes all", "--require-applied", "--require-complete-evidence"):
        if fragment not in workflow:
            raise ValueError(f"differential workflow is missing required flag: {fragment}")
    for fragment in (
        "nine seed-derived command-line inputs",
        "exit code, stdout, stderr, created files, and declared observable effects",
        "runtime, size, transform-duration, runtime-duration, and static analyzer evidence",
        "total_continuous_evidence_blockers",
    ):
        if fragment not in corpus:
            raise ValueError(f"compatibility corpus differential contract is missing: {fragment}")
    if "compatibility-corpus.md" not in readme:
        raise ValueError("README must link to the compatibility corpus")


def _check_pass_maturity_gap_summary(matrix: dict[str, object]) -> None:
    summary = matrix["matrix"]["summary"]
    contract = " ".join((ROOT / "docs" / "pass-maturity.md").read_text(encoding="utf-8").split())
    handler = json.loads((ROOT / "docs" / "protection-handler-clustering.json").read_text(encoding="utf-8"))
    bytecode = json.loads((ROOT / "docs" / "protection-bytecode-grammar.json").read_text(encoding="utf-8"))
    stability_counts = summary["stability_counts"]
    maturity_profile_counts = summary["maturity_profile_counts"]
    performance_gap_count = summary["performance_counts"].get("Not measured per pass.", 0)
    performance_fragment = (
        f"{performance_gap_count} passes with no per-pass performance"
        if performance_gap_count
        else "scheduled extended maturity smoke now records output-size,"
    )
    compatibility_gap_count = summary["compatibility_counts"].get(
        "Composition with other passes is not contractually supported.", 0
    )
    maturity_gap_category_count = summary["maturity_blocker_totals"]["maturity_gap_categories"]
    maturity_gap_category_label = "category" if maturity_gap_category_count == 1 else "categories"
    fragments = [
        f"{summary['official_evidence_percent']}% official evidence",
        f"{summary['non_official_evidence_percent']}% non-official evidence",
        f"{summary['parity_blocker_totals']['total_parity_blockers']} total parity blockers",
        f"{stability_counts['tier-1']} tier-1 passes",
        f"{stability_counts.get('experimental', 0)} experimental passes on the official target",
        f"{maturity_profile_counts['tier-1-native']} tier-1-native profile passes",
        f"{maturity_profile_counts['corpus-selected-native']} corpus-selected-native profile passes",
        f"{maturity_profile_counts['code-virtualization']} code-virtualization profile pass",
        performance_fragment,
        (
            f"{summary['false_positive_risk_counts'].get('Not independently measured.', 0)} with no independent "
            "false-positive measurement"
        ),
        (
            f"{summary['decompiler_effectiveness_counts'].get('Not independently measured.', 0)} with no independent "
            "decompiler-effectiveness measurement"
        ),
        (f"{compatibility_gap_count} without contractual composition support"),
        f"{summary['maturity_blocker_totals']['total_maturity_field_gaps']} total per-pass maturity field gaps",
        f"{maturity_gap_category_count} maturity gap {maturity_gap_category_label}",
        f"{summary['vm_semantic_blocker_totals']['total_vm_semantic_blockers']} VM semantic blockers",
        f"{summary['vm_resistance_blocker_totals']['total_vm_resistance_blockers']} VM resistance blockers",
        f"{handler['seed_count']} seeds with {VM_HANDLER_COUNT} handlers per seed",
        f"{handler['cross_seed_exact_normalised_matches']} exact normalized cross-seed handler matches",
        f"{handler['within_seed_exact_normalised_matches']} exact normalized within-seed handler matches",
        f"{bytecode['all_handler_stride_unique_count']} handler stride values",
        "target handler stride diversity",
        "not human approval of anti-tamper or progressive bytecode protection",
    ]
    experimental_profile_count = maturity_profile_counts.get("experimental", 0)
    if experimental_profile_count:
        fragments.append(f"{experimental_profile_count} experimental profile passes")
    instruction_gap_count = summary["instructions_affected_counts"].get("Not exhaustively catalogued.", 0)
    fragments.append(
        f"{instruction_gap_count} without an exhaustive affected-instruction catalogue"
        if instruction_gap_count
        else "no remaining exhaustive affected-instruction catalogue gap"
    )
    for fragment in fragments:
        if fragment not in contract:
            raise ValueError(f"pass maturity summary is missing: {fragment}")


def _check_corpus_pass_selection_docs() -> None:
    maturity = " ".join((ROOT / "docs" / "pass-maturity.md").read_text(encoding="utf-8").split())
    compatibility = " ".join((ROOT / "docs" / "compatibility-corpus.md").read_text(encoding="utf-8").split())
    maturity_passes = ", ".join(f"`{pass_name}`" for pass_name in CORPUS_PASS_NAMES[:-1])
    compatibility_passes = ", ".join(CORPUS_PASS_NAMES[:-1])
    if f"{maturity_passes}, and `{CORPUS_PASS_NAMES[-1]}`." not in maturity:
        raise ValueError("pass maturity contract must name the public corpus selection")
    selection_phrase = (
        f"for {len(CORPUS_PASS_NAMES)} selected passes: {compatibility_passes}, and {CORPUS_PASS_NAMES[-1]}."
    )
    if selection_phrase not in compatibility:
        raise ValueError("compatibility corpus must name the full pass selection")


def _check_changelog(package_version: str) -> None:
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    if f"## {package_version}" not in changelog:
        raise ValueError("changelog must contain the package version heading")
    if package_version == _check_version() and "Independent human review approval is recorded" not in changelog:
        raise ValueError("changelog must record the independent human review")


def _check_readme_adversarial_summary() -> None:
    report_name = "protection-adversarial-angr-local-2026-09-18-59898697.json"
    report = json.loads((ROOT / "docs" / report_name).read_text(encoding="utf-8"))
    blockers = (ROOT / "docs" / "release-blockers.md").read_text(encoding="utf-8")
    if not report.get("passes") or "all-named-analyzers gate remains open" not in blockers:
        raise ValueError("adversarial campaign evidence or its release limitation is missing")


def _check_readme_vm_review_scope() -> None:
    packet = " ".join((ROOT / "docs" / "independent-review-packet.md").read_text(encoding="utf-8").split())
    review = json.loads((ROOT / "docs" / "independent-review-current.json").read_text(encoding="utf-8"))
    release_decision = review["release_decision"]
    for fragment in (
        "Inspect memory, direct/indirect calls, returns, flags, FP/SIMD, varargs/ABI, unwinding, TLS/signals, SSA, "
        "and liveness paths.",
        "Confirm unsupported instructions fail closed and cannot silently produce a partial protected function.",
        "Confirm unsupported-instruction diagnostics include instruction address, mnemonic, type, size, bounded "
        "opcode preview, capability, and reason.",
        "Review VM ISA/opcode diversification, dispatcher/handler alternatives, superinstructions, anti-tamper, "
        "and progressive bytecode protection.",
    ):
        if fragment not in packet:
            raise ValueError(f"independent review packet VM scope is missing: {fragment}")
    if f"human_signoff: {review['human_signoff']}" not in packet or release_decision["status"] not in packet:
        raise ValueError("independent review packet must bind signoff and release decision")
    for fragment in (
        "VM ISA/opcode diversification, dispatcher/handler alternatives",
        "superinstructions, anti-tamper, and progressive bytecode protection",
    ):
        if fragment not in packet:
            raise ValueError(f"independent review packet VM scope is missing: {fragment}")


def _check_readme_vm_resistance_summary() -> None:
    handler = json.loads((ROOT / "docs" / "protection-handler-clustering.json").read_text(encoding="utf-8"))
    bytecode = json.loads((ROOT / "docs" / "protection-bytecode-grammar.json").read_text(encoding="utf-8"))
    independent_analysis = json.loads(
        (ROOT / "docs" / "protection-independent-analysis-2026-11-10.json").read_text(encoding="utf-8")
    )
    readiness = json.loads((ROOT / "docs" / "one-zero-readiness.json").read_text(encoding="utf-8"))
    required_limitations = (
        "does not establish general resistance to professional reverse engineering",
        "does not replace the required three-analyzer release campaign",
    )
    if not all(limitation in independent_analysis["limitations"] for limitation in required_limitations):
        raise ValueError("independent analysis must retain its resistance scope limitations")
    if (
        readiness["criteria"]["documented_resistance_scope"]["status"] != "complete"
        or "documented_resistance_scope" in readiness["blocking_criteria"]
    ):
        raise ValueError("documented resistance scope must match its published limitation evidence")
    if handler.get("seed_count", 0) <= 0 or bytecode.get("all_handler_stride_unique_count", 0) <= 0:
        raise ValueError("published resistance evidence is incomplete")


def _check_documentation_links(documents: tuple[Path, ...] = _DOCUMENTATION_LINK_FILES) -> None:
    for document in documents:
        for target in _MARKDOWN_LINK_PATTERN.findall(document.read_text(encoding="utf-8")):
            target_path = target.split("#", 1)[0].strip().strip("<>")
            if not target_path or target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            if not (document.parent / target_path).exists():
                raise ValueError(f"missing documentation link: {target}")


def _forbidden_release_claims(text: str) -> tuple[str, ...]:
    normalized = text.lower()
    return tuple(phrase for phrase in _FORBIDDEN_RELEASE_CLAIMS if phrase in normalized)


def _check_documentation_claims() -> None:
    for document in _RELEASE_HONESTY_FILES:
        text = document.read_text(encoding="utf-8")
        # Preserve the v0.3 README wording for its historical stable-pass heading.
        if document == ROOT / "README.md":
            text = text.replace("### Stable (tested, production-ready)", "### Stable (tested)")
        claims = _forbidden_release_claims(text)
        if claims:
            raise ValueError(f"{document.relative_to(ROOT)} contains unsupported release claim: {claims[0]}")
    corpus = (ROOT / "docs" / "compatibility-corpus.md").read_text(encoding="utf-8")
    if any(phrase in corpus for phrase in _BANNED_BINARY_NINJA_OMISSION_PHRASES):
        raise ValueError("compatibility corpus must not claim Binary Ninja is intentionally omitted")
    if "Binary Ninja through its installed API" not in corpus:
        raise ValueError("compatibility corpus must retain the Binary Ninja availability-slot contract")


def _validate_release_blockers_text(blockers: str) -> None:
    blocker_ids = tuple(_RELEASE_BLOCKER_ID_PATTERN.findall(blockers))
    if blocker_ids[: len(_RELEASE_BLOCKER_IDS)] != _RELEASE_BLOCKER_IDS:
        raise ValueError("release blockers ledger is missing stable blocker IDs")
    if (
        blocker_ids.count("RB-001") != _RELEASE_BLOCKER_REQUIRED_ENTRY_COUNT
        or blocker_ids.count("RB-007") != _RELEASE_BLOCKER_REQUIRED_ENTRY_COUNT
    ):
        raise ValueError("release blockers ledger must include prose and index entries")
    for fragment in _RELEASE_BLOCKER_FRAGMENTS:
        if fragment not in blockers:
            raise ValueError(f"release blockers ledger is missing: {fragment}")
    for blocker_id in _RELEASE_BLOCKER_IDS:
        _, tail = blockers.split(blocker_id, 1)
        section = tail.split("RB-", 1)[0]
        if "Evidence map:" not in section or not _MARKDOWN_LINK_PATTERN.search(section):
            raise ValueError(f"release blocker is missing evidence links: {blocker_id}")
        if "Exit criteria:" not in section:
            raise ValueError(f"release blocker is missing exit criteria: {blocker_id}")
    for blocker_id, area in _RELEASE_BLOCKER_INDEX_AREAS.items():
        if f"| {blocker_id} | {area} |" not in blockers:
            raise ValueError(f"release blocker index is missing: {blocker_id}")


def _check_release_blockers() -> None:
    blockers = " ".join((ROOT / "docs" / "release-blockers.md").read_text(encoding="utf-8").split())
    _validate_release_blockers_text(blockers)
