from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).parents[2]
_RUN_ID = 47519049794
_SOURCE_COMMIT = "09070fbefa4e1002a92bf464de6396122c42e99a"
_REPORT_PATH = _ROOT / f"docs/independent-review-2026-12-05-{_RUN_ID}.json"
_CURRENT_REPORT_PATH = _ROOT / "docs/independent-review-current.json"
_MANIFEST_PATH = _ROOT / f"docs/independent-review-run-2026-12-05-{_RUN_ID}.json"
_REPORT_SHA256 = "0cf1b09f91df338ddb0d63c4b2c573f9d36e3fde46839d13d39bef25dd7b1cec"
_CHECK_COUNT = 27


def test_published_independent_review_is_hash_bound_and_current_policy_is_separate() -> None:
    report_bytes = _REPORT_PATH.read_bytes()
    report = json.loads(report_bytes)
    manifest = json.loads(_MANIFEST_PATH.read_text(encoding="utf-8"))
    checks = report["checks"]
    checks_by_name = {check["name"]: check for check in checks}

    expect(
        sha256(report_bytes).hexdigest() == _REPORT_SHA256
        and manifest["workflow"]["run_id"] == _RUN_ID
        and manifest["workflow"]["status"] == "success"
        and manifest["workflow"]["source_commit"] == _SOURCE_COMMIT
        and manifest["report"]["path"] == f"docs/independent-review-2026-12-05-{_RUN_ID}.json"
        and manifest["report"]["sha256"] == _REPORT_SHA256
        and manifest["report"]["check_count"] == _CHECK_COUNT
        and report["passed"] is True
        and len(checks) == _CHECK_COUNT
        and all(check["status"] == "passed" for check in checks)
        and checks_by_name["parser_rewriter_fuzz_campaign"]["detail"]
        == "150471 target runs across 3 platforms, 0 failures"
        and checks_by_name["independent_fuzz_recheck"]["detail"] == "64 cases, 0 failures expected"
    )

    expect(
        report["human_signoff"] == "not-attested"
        and report["human_review"] is None
        and report["release_decision"]
        == {
            "reason": "current production tree lacks a matching independent human review",
            "status": "block-vm-milestone",
        }
        and report["limitations"] == ["The production tree changed after the recorded human review."]
    )

    current = json.loads(_CURRENT_REPORT_PATH.read_text(encoding="utf-8"))
    expect(
        current["human_signoff"] == "not-attested"
        and current["human_review"] is None
        and current["release_decision"]
        == {
            "reason": "human resistance review is outside the active release objectives",
            "status": "no-human-signoff-required",
        }
        and current["limitations"] == ["Human review of resistance results is outside the active release objectives."]
    )
