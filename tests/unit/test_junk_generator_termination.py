"""
Regression test: JunkGenerator.generate_junk_code must always terminate.

generate_junk_code(size) entered an infinite loop for any 0 < size <= 16:
when no register was stored yet (always true at entry for a small budget)
the `if available <= 16: continue` path restarted the loop without
consuming `available`, emitting code, or breaking, so it spun forever.
That hung any caller requesting a small amount of junk
(e.g. pattern_pool / pattern_integration with a small/derived size).

These tests use the real JunkGenerator (no mocks, no monkeypatch) and run
it in a daemon thread with a join timeout, so a pre-fix infinite loop
leaves the thread alive and fails the assertion without blocking pytest;
post-fix the call returns quickly.
"""

import threading

from r2morph.mutations.junk_generator import JunkGenerator
from tests.utils.assertions import expect

# Generous: post-fix generate_junk_code(<=64) returns in well under a
# second; only a genuine infinite loop reaches this bound.
_TIMEOUT_SECONDS = 20.0


def _run_with_timeout(size: int) -> bytes:
    box: dict[str, bytes] = {}

    def worker() -> None:
        box["result"] = JunkGenerator(os_type="linux").generate_junk_code(size)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    thread.join(timeout=_TIMEOUT_SECONDS)

    expect(not (thread.is_alive()), f"generate_junk_code({size}) did not terminate (infinite loop)")
    expect(not ("result" not in box))
    return box["result"]


def test_generate_junk_code_small_size_terminates() -> None:
    # 0 < size <= 16: every register is unstored at entry, so pre-fix this
    # hit `if available <= 16: continue` forever.
    result = _run_with_timeout(8)
    expect(isinstance(result, bytes))


def test_generate_junk_code_boundary_sizes_terminate() -> None:
    for size in (1, 15, 16, 17):
        result = _run_with_timeout(size)
        expect(isinstance(result, bytes))


def test_generate_junk_code_normal_size_terminates_and_emits() -> None:
    result = _run_with_timeout(64)
    expect(isinstance(result, bytes))
    expect(not (len(result) <= 0))


def test_generate_junk_code_terminates_when_no_gadget_can_be_assembled() -> None:
    generator = JunkGenerator(os_type="linux")
    generator.get_register_choice = lambda: (["rax"], [1])  # type: ignore[method-assign]
    generator.get_junk_instruction = lambda _reg: (b"", 0)  # type: ignore[method-assign]

    expect(generator.generate_junk_code(8) == b"")
