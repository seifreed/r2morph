"""Fail-closed contract for unsupported native calls in VM candidates."""

from typing import Any

from r2morph.mutations.code_virtualization import CodeVirtualizationPass
from r2morph.mutations.code_virtualization_apply import _transform_function, _UnwindContext
from tests.utils.assertions import expect

_FUNCTION_ADDRESS = 0x401000
_CALL_ADDRESS = 0x401010


class _Binary:
    def __init__(self) -> None:
        self.write_calls = 0
        self.r2 = self._Disassembler()

    class _Disassembler:
        @staticmethod
        def cmdj(command: str) -> dict[str, list[dict[str, Any]]] | list[dict[str, Any]]:
            if not command.startswith("pdfj"):
                return []
            return {
                "ops": [
                    {
                        "addr": _CALL_ADDRESS,
                        "type": "call",
                        "opcode": "call 0x401080",
                        "size": 5,
                    }
                ]
            }

    def write_bytes(self, *_args: Any, **_kwargs: Any) -> None:
        self.write_calls += 1


def test_unproven_direct_call_is_diagnosed_without_writing_or_partial_output() -> None:
    binary = _Binary()
    mutation_pass = CodeVirtualizationPass(config={"probability": 1.0, "seed": 1})
    unsupported: list[dict[str, Any]] = []
    partial: list[dict[str, Any]] = []

    outcome = _transform_function(
        mutation_pass,
        binary,
        {"addr": _FUNCTION_ADDRESS, "size": 0x30},
        (unsupported, partial),
        _UnwindContext(unproven=False, frame=None),
    )

    expect(
        outcome["skipped"] == 1
        and outcome["unsupported"] == 1
        and outcome["virtualized"] == 0
        and outcome["instructions"] == 0
        and outcome["bytecode"] == 0
        and outcome["partial"] == 0
        and partial == []
        and binary.write_calls == 0
        and len(unsupported) == 1
        and unsupported[0]["function_address"] == _FUNCTION_ADDRESS
        and unsupported[0]["instruction_address"] == _CALL_ADDRESS
        and unsupported[0]["instruction_type"] == "call"
        and unsupported[0]["capability"] == "calls"
        and unsupported[0]["severity"] == "error"
        and "call semantics were not proven" in unsupported[0]["reason"]
    )
