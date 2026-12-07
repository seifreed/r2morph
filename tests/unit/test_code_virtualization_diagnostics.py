"""Unit contracts for capability-specific virtualization diagnostics."""

from typing import Any

from r2morph.analysis.exception_models import (
    ExceptionAction,
    ExceptionFrame,
    LandingPad,
    LsdaCallSite,
    LsdaTemplate,
)
from r2morph.core.constants import MINIMUM_FUNCTION_SIZE
from r2morph.mutations.code_virtualization import CodeVirtualizationPass, _landing_pad_native_ranges
from r2morph.mutations.code_virtualization_apply import (
    _bounded_static_analysis_level,
    _empty_result,
    _ensure_code_virtualization_analyzed,
    _entrypoint_addresses,
    _field_counts,
    _function_has_unproven_unwind_metadata,
    _is_runtime_entrypoint,
    _ordinary_unwind_frame_for_function,
    _protected_callee_addresses,
    _runtime_initialization_addresses,
    _target_diagnostic,
    _transform_unsupported_function,
    _unwind_blocking_instruction,
    _unwind_contract_blocker,
    _unwind_metadata_name,
)
from r2morph.mutations.code_virtualization_region import (
    extract_region,
    region_preserves_unwind_contract,
    region_supports_unwind_contract,
)
from r2morph.mutations.code_virtualization_region_models import Region
from tests.utils.assertions import expect

_EXPECTED_DIAGNOSTIC_OPCODE_CHARS = 96
_EXPECTED_DIAGNOSTIC_INSTRUCTION_SIZE = 5
_EXPECTED_OFFSET_ONLY_INSTRUCTION_ADDRESS = 0x40100A
_TEST_FUNCTION_ADDRESS = 0x1000
_NATIVE_LANDING_PAD_ADDRESS = 0x1010
_CET_MARKER_ADDRESS = 0x1000
_CET_FIRST_REAL_ADDRESS = 0x1004
_PROTECTED_CALLER_ADDRESS = 0x401000
_PROTECTED_CALL_ADDRESS = 0x401010
_PROTECTED_CALL_END_ADDRESS = 0x401015
_PROTECTED_CALLER_END_ADDRESS = 0x401050
_PROTECTED_LANDING_PAD_ADDRESS = 0x401030
_PROTECTED_CALLEE_ADDRESS = 0x402000
_RUNTIME_CALLEE_ADDRESS = 0x405000
_APPLICATION_ENTRY_ADDRESS = 0x400000


class _TargetInfoBinary:
    def __init__(self, binary_format: str, architecture: str, bits: int) -> None:
        self._arch_info = {"format": binary_format, "arch": architecture, "bits": bits}

    def get_arch_info(self) -> dict[str, str | int]:
        return self._arch_info


def test_target_diagnostic_uses_exact_pass_support_cells() -> None:
    mutation_pass = CodeVirtualizationPass()

    expect(_target_diagnostic(mutation_pass, _TargetInfoBinary("PE", "x86", 32)) is None)
    unsupported = _target_diagnostic(mutation_pass, _TargetInfoBinary("ELF", "mips", 32))
    expect(unsupported is not None and unsupported["format"] == "ELF")
    expect(unsupported["architecture"] == "mips")
    expect(
        unsupported["supported_target_cells"]
        == [
            {"format": "ELF", "architecture": "x86_64"},
            {"format": "PE", "architecture": "x86_64"},
            {"format": "Mach-O", "architecture": "x86_64"},
            {"format": "PE", "architecture": "x86"},
            {"format": "Mach-O", "architecture": "x86"},
            {"format": "ELF", "architecture": "x86"},
            {"format": "PE", "architecture": "arm"},
            {"format": "PE", "architecture": "arm64"},
            {"format": "Mach-O", "architecture": "arm64"},
            {"format": "Mach-O", "architecture": "arm"},
            {"format": "ELF", "architecture": "arm"},
            {"format": "ELF", "architecture": "arm64"},
        ]
    )


class _SectionsBinary:
    def __init__(self, names: list[str], size: int | None = None) -> None:
        self._sections = [{"name": name, **({"size": size} if size is not None else {})} for name in names]

    def get_sections(self) -> list[dict[str, Any]]:
        return self._sections


class _StaticAnalysisBinary:
    def __init__(self, flags: list[dict[str, object]]) -> None:
        self.info = {"bin": {"static": True}, "core": {"size": 2 * 1024 * 1024}}
        self.r2 = self._Disassembler(flags)
        self._analyzed = False
        self.analysis_levels: list[str] = []

    class _Disassembler:
        def __init__(self, flags: list[dict[str, object]]) -> None:
            self._flags = flags

        def cmdj(self, command: str) -> list[dict[str, object]]:
            return self._flags if command == "fj" else []

    def is_analyzed(self) -> bool:
        return self._analyzed

    def analyze(self, level: str = "aa") -> None:
        self.analysis_levels.append(level)
        self._analyzed = True


class _FunctionDisassemblyBinary:
    def __init__(self, instructions: list[dict[str, Any]]) -> None:
        self._instructions = instructions

    def get_function_disasm(self, _address: int) -> list[dict[str, Any]]:
        return self._instructions


class _ProtectedCalleeBinary:
    def get_functions(self) -> list[dict[str, Any]]:
        return [
            {"addr": _APPLICATION_ENTRY_ADDRESS, "size": MINIMUM_FUNCTION_SIZE, "name": "main"},
            {"addr": _PROTECTED_CALLER_ADDRESS, "size": MINIMUM_FUNCTION_SIZE},
            {"addr": _PROTECTED_CALLEE_ADDRESS, "size": MINIMUM_FUNCTION_SIZE},
            {"addr": _RUNTIME_CALLEE_ADDRESS, "size": MINIMUM_FUNCTION_SIZE},
        ]

    class _Disassembler:
        @staticmethod
        def cmdj(command: str) -> dict[str, list[dict[str, int | str]]]:
            if command == f"pdfj @ {_APPLICATION_ENTRY_ADDRESS}":
                return {
                    "ops": [
                        {"type": "call", "jump": _PROTECTED_CALLEE_ADDRESS},
                        {"type": "call", "jump": _RUNTIME_CALLEE_ADDRESS},
                    ]
                }
            return {"ops": []}

    r2 = _Disassembler()

    def get_function_disasm(self, address: int) -> list[dict[str, Any]]:
        if address != _PROTECTED_CALLER_ADDRESS:
            return []
        return [
            {"offset": _PROTECTED_CALL_ADDRESS, "type": "call", "jump": _PROTECTED_CALLEE_ADDRESS},
            {"offset": _PROTECTED_CALL_ADDRESS + 2, "type": "call", "jump": _RUNTIME_CALLEE_ADDRESS},
        ]


class _UnresolvedApplicationCalleeBinary(_ProtectedCalleeBinary):
    class _Disassembler:
        @staticmethod
        def cmdj(_command: str) -> dict[str, list[dict[str, int | str]]]:
            return {"ops": []}

    r2 = _Disassembler()


class _TerminalSyscallBinary:
    class _Disassembler:
        @staticmethod
        def cmdj(_command: str) -> dict[str, list[dict[str, Any]]]:
            return {"ops": [{"type": "syscall", "addr": 0x1000}]}

    r2 = _Disassembler()


class _BlockScopedComputedJumpBinary:
    class _Disassembler:
        @staticmethod
        def cmdj(command: str) -> list[dict[str, Any]]:
            if command == "afbj @ 4096":
                return [{"addr": 4096, "size": 4}]
            if command == "pdj 4 @ 4096":
                return [{"addr": 4096, "type": "ret", "opcode": "ret"}]
            return [{"addr": 4352, "type": "rjmp", "opcode": "jmp rax"}]

    r2 = _Disassembler()


class _NonTerminalSyscallBinary:
    class _Disassembler:
        @staticmethod
        def cmdj(_command: str) -> dict[str, list[dict[str, str | int]]]:
            return {
                "ops": [
                    {"type": "syscall", "addr": 0x1000, "size": 2},
                    {"type": "mov", "opcode": "mov rax, 1", "addr": 0x1002, "size": 7},
                    {"type": "ret", "addr": 0x1009, "size": 1},
                ]
            }

    r2 = _Disassembler()


class _PaddedTerminalSyscallBinary:
    class _Disassembler:
        @staticmethod
        def cmdj(_command: str) -> dict[str, list[dict[str, str | int]]]:
            return {
                "ops": [
                    {"type": "syscall", "opcode": "syscall", "addr": 0x1000, "size": 2},
                    {"type": "trap", "opcode": "int3", "addr": 0x1002, "size": 1},
                ]
            }

    r2 = _Disassembler()


class _FarReturnBinary:
    class _Disassembler:
        @staticmethod
        def cmdj(_command: str) -> dict[str, list[dict[str, str | int]]]:
            return {"ops": [{"type": "ret", "opcode": "retfq", "addr": 0x1000, "size": 1}]}

    r2 = _Disassembler()


class _StackAdjustReturnBinary:
    class _Disassembler:
        @staticmethod
        def cmdj(_command: str) -> dict[str, list[dict[str, str | int]]]:
            return {"ops": [{"type": "ret", "opcode": "ret 0x10", "addr": 0x1000, "size": 3}]}

    r2 = _Disassembler()


class _RecordingPass:
    reject_partial_virtualization = False

    def __init__(self) -> None:
        self.diagnostics: list[dict[str, Any]] = []

    def _record_diagnostic(
        self,
        records: list[dict[str, Any]],
        _func: dict[str, Any],
        _instruction: dict[str, Any] | None,
        diagnostic: tuple[str, str, str],
    ) -> None:
        record = {"severity": diagnostic[0], "capability": diagnostic[1], "reason": diagnostic[2]}
        records.append(record)
        self.diagnostics.append(record)

    def _record_unsupported_function(
        self,
        _records: list[dict[str, Any]],
        _func: dict[str, Any],
        _instruction: dict[str, Any] | None,
        _reason_prefix: str = "",
    ) -> None:
        raise AssertionError("unwind-aware fallback must not use the legacy partial path")


def test_partial_virtualization_is_rejected_by_default() -> None:
    expect(CodeVirtualizationPass(config={}).reject_partial_virtualization)


def test_large_static_binary_uses_named_application_analysis() -> None:
    binary = _StaticAnalysisBinary([{"name": "sym.main"}])

    expect(_bounded_static_analysis_level(binary) == "af @ main")


def test_large_static_binary_without_main_uses_loader_entry_analysis() -> None:
    binary = _StaticAnalysisBinary([])

    expect(_bounded_static_analysis_level(binary) == "af @ entry0")


def test_large_static_binary_applies_bounded_analysis_by_default() -> None:
    binary = _StaticAnalysisBinary([{"name": "sym.main"}])

    _ensure_code_virtualization_analyzed(CodeVirtualizationPass(config={}), binary)

    expect(binary.analysis_levels == ["af @ main"])


def test_unwind_contract_rejects_tls_with_native_call() -> None:
    binary = _FunctionDisassemblyBinary(
        [
            {"type": "mov", "opcode": "mov rax, qword [fs:0x28]", "addr": _TEST_FUNCTION_ADDRESS},
            {"type": "call", "opcode": "call 0x2000", "addr": 0x1009},
        ]
    )

    blocker = _unwind_contract_blocker(
        binary, {"addr": _TEST_FUNCTION_ADDRESS}, ExceptionFrame(_TEST_FUNCTION_ADDRESS, 0x1010)
    )

    expect(
        blocker is not None
        and blocker[0]["addr"] == _TEST_FUNCTION_ADDRESS
        and blocker[1] == "native calls combined with TLS access have no proven VM unwind contract"
    )


def test_unwind_contract_allows_ordinary_tls_with_native_call() -> None:
    binary = _FunctionDisassemblyBinary(
        [
            {"type": "mov", "opcode": "mov qword fs:[0xfffffffffffffff8], rbp", "addr": _TEST_FUNCTION_ADDRESS},
            {"type": "call", "opcode": "call 0x2000", "addr": 0x1009},
        ]
    )

    blocker = _unwind_contract_blocker(
        binary, {"addr": _TEST_FUNCTION_ADDRESS}, ExceptionFrame(_TEST_FUNCTION_ADDRESS, 0x1010)
    )

    expect(blocker is None)


def test_partial_virtualization_can_be_enabled_for_regression_reproduction() -> None:
    expect(not CodeVirtualizationPass(config={"reject_partial_virtualization": False}).reject_partial_virtualization)


def test_runtime_entrypoint_is_skipped_only_with_ordinary_unwind_metadata() -> None:
    expect(
        _is_runtime_entrypoint({"name": "entry0"}, ".eh_frame")
        and _is_runtime_entrypoint({"name": "entry.init0"}, ".eh_frame")
        and _is_runtime_entrypoint({"name": "sub.__libc_start_main_1041"}, None)
        and _is_runtime_entrypoint({"addr": 0x401000}, ".eh_frame", frozenset({0x401000}))
        and _is_runtime_entrypoint({"addr": 0x401004}, ".eh_frame", frozenset({0x401000}))
        and _is_runtime_entrypoint({"addr": 0x401000}, None, frozenset({0x401000}))
        and not _is_runtime_entrypoint({"name": "entry0"}, None)
        and not _is_runtime_entrypoint({"name": "_start"}, ".eh_frame")
    )


def test_runtime_entrypoint_excludes_linker_initialization_helpers() -> None:
    expect(
        all(
            _is_runtime_entrypoint({"name": name}, None)
            for name in (
                "sym._init",
                "sym._fini",
                "sym.register_tm_clones",
                "sym.deregister_tm_clones",
                "sym.frame_dummy",
                "entry.init0",
                "entry.fini0",
            )
        )
    )


def test_computed_jump_detection_stays_inside_analyzed_cfg_blocks() -> None:
    pass_instance = CodeVirtualizationPass(config={})

    expect(pass_instance._find_computed_jump(_BlockScopedComputedJumpBinary(), {"addr": 4096}) is None)


def test_entrypoint_addresses_are_read_from_the_binary_adapter() -> None:
    class _Binary:
        class _Disassembler:
            @staticmethod
            def cmdj(command: str) -> list[dict[str, int]]:
                return [{"vaddr": 0x401000}] if command == "iej" else []

        r2 = _Disassembler()

    expect(_entrypoint_addresses(_Binary()) == frozenset({0x401000}))


def test_runtime_initialization_aliases_are_resolved_from_flags() -> None:
    class _Binary:
        class _Disassembler:
            @staticmethod
            def cmdj(command: str) -> list[dict[str, int | str]]:
                if command != "fj":
                    return []
                return [
                    {"addr": 0x1000, "name": "fcn.00001000", "realname": "deregister_tm_clones"},
                    {"addr": 0x2000, "name": "sym.user_function", "realname": "user_function"},
                ]

        r2 = _Disassembler()

    expect(_runtime_initialization_addresses(_Binary()) == frozenset({0x1000}))


def test_virtualization_result_exposes_diagnostic_counts() -> None:
    records = [
        {"severity": "error", "capability": "calls"},
        {"severity": "warning", "capability": "memory_operands"},
        {"severity": "error", "capability": "calls"},
        {"capability": "calls"},
    ]
    empty = _empty_result(None)

    expect(
        _field_counts(records, "severity") == {"error": 2, "warning": 1}
        and _field_counts(records, "capability") == {"calls": 3, "memory_operands": 1}
        and empty["unsupported_function_capabilities"] == {}
        and empty["unsupported_function_severities"] == {}
        and empty["partial_virtualization_capabilities"] == {}
        and empty["partial_virtualization_severities"] == {}
    )


def test_unsupported_record_includes_bounded_instruction_context() -> None:
    record = CodeVirtualizationPass._unsupported_record(
        {"addr": 0x401000},
        {
            "addr": 0x401004,
            "type": "call",
            "opcode": "call " + "x" * 200,
            "size": _EXPECTED_DIAGNOSTIC_INSTRUCTION_SIZE,
        },
        "calls",
        "call semantics were not proven",
        "error",
    )

    expect(
        record["instruction_type"] == "call"
        and record["instruction_mnemonic"] == "call"
        and str(record["instruction_opcode"]).startswith("call ")
        and len(str(record["instruction_opcode"])) == _EXPECTED_DIAGNOSTIC_OPCODE_CHARS
        and record["instruction_size"] == _EXPECTED_DIAGNOSTIC_INSTRUCTION_SIZE
    )


def test_unsupported_record_uses_disasm_when_opcode_is_absent() -> None:
    record = CodeVirtualizationPass._unsupported_record(
        {"addr": 0x401000},
        {
            "addr": 0x401004,
            "type": "call",
            "disasm": "call 0x401080",
            "size": _EXPECTED_DIAGNOSTIC_INSTRUCTION_SIZE,
        },
        "calls",
        "call semantics were not proven",
        "error",
    )

    expect(
        record["instruction_mnemonic"] == "call"
        and record["instruction_opcode"] == "call 0x401080"
        and record["instruction_size"] == _EXPECTED_DIAGNOSTIC_INSTRUCTION_SIZE
    )


def test_unsupported_record_uses_mnemonic_when_instruction_text_is_absent() -> None:
    record = CodeVirtualizationPass._unsupported_record(
        {"addr": 0x401000},
        {
            "addr": 0x401004,
            "type": "syscall",
            "mnemonic": "syscall",
            "size": 2,
        },
        "signals_and_system_calls",
        "system-call and interrupt semantics were not proven",
        "error",
    )

    expect(record["instruction_mnemonic"] == "syscall" and record["instruction_opcode"] == "syscall")


def test_unsupported_record_uses_offset_when_addr_is_absent() -> None:
    record = CodeVirtualizationPass._unsupported_record(
        {"addr": 0x401000},
        {
            "offset": _EXPECTED_OFFSET_ONLY_INSTRUCTION_ADDRESS,
            "type": "call",
            "opcode": "call 0x401080",
            "size": _EXPECTED_DIAGNOSTIC_INSTRUCTION_SIZE,
        },
        "calls",
        "call semantics were not proven",
        "error",
    )

    expect(record["instruction_address"] == _EXPECTED_OFFSET_ONLY_INSTRUCTION_ADDRESS)


def test_unproven_function_shape_reports_ssa_liveness_capability() -> None:
    capability, reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(None)

    expect(capability == "ssa_liveness" and "liveness" in reason)


def test_unsupported_dispatch_diagnostic_respects_enabled_configuration() -> None:
    pass_instance = CodeVirtualizationPass(config={"virtualize_dispatch": True})
    records: list[dict[str, Any]] = []

    pass_instance._record_unsupported_function(records, {"addr": 0x1000}, {"type": "ujmp", "opcode": "jmp qword [rax]"})

    expect(len(records) == 1 and "could not be proven" in records[0]["reason"])


def test_terminal_syscall_is_preserved_as_region_exit() -> None:
    pass_instance = CodeVirtualizationPass(config={})

    expect(pass_instance._find_first_unvirtualizable_instruction(_TerminalSyscallBinary(), {"addr": 0x1000}) is None)


def test_non_terminal_syscall_is_classified_for_native_bridge() -> None:
    pass_instance = CodeVirtualizationPass(config={})

    instruction = pass_instance._find_first_unvirtualizable_instruction(_NonTerminalSyscallBinary(), {"addr": 0x1000})

    expect(instruction is None)


def test_terminal_syscall_with_disassembler_padding_is_preserved_as_region_exit() -> None:
    pass_instance = CodeVirtualizationPass(config={})

    expect(
        pass_instance._find_first_unvirtualizable_instruction(_PaddedTerminalSyscallBinary(), {"addr": 0x1000}) is None
    )


def test_far_return_is_not_treated_as_ordinary_region_exit() -> None:
    pass_instance = CodeVirtualizationPass(config={})

    instruction = pass_instance._find_first_unvirtualizable_instruction(_FarReturnBinary(), {"addr": 0x1000})

    expect(instruction == {"type": "ret", "opcode": "retfq", "addr": 0x1000, "size": 1})


def test_stack_adjusting_return_is_treated_as_region_exit() -> None:
    pass_instance = CodeVirtualizationPass(config={})

    instruction = pass_instance._find_first_unvirtualizable_instruction(_StackAdjustReturnBinary(), {"addr": 0x1000})

    expect(instruction is None)


def test_rt_sigreturn_does_not_virtualize_unreachable_tail() -> None:
    instructions = [
        {"type": "mov", "opcode": "mov eax, 15", "addr": 0x1000, "size": 5},
        {"type": "syscall", "opcode": "syscall", "addr": 0x1005, "size": 2},
        {"type": "mov", "opcode": "mov edi, 42", "addr": 0x1007, "size": 5},
        {"type": "ret", "opcode": "ret", "addr": 0x100C, "size": 1},
    ]

    region = extract_region(instructions)

    expect(region is not None and region.body_ranges == [(0x1000, 5)])


def test_empty_eh_frame_is_not_unwind_metadata() -> None:
    expect(_unwind_metadata_name(_SectionsBinary([".eh_frame"], size=0)) is None)


def test_populated_eh_frame_is_unwind_metadata() -> None:
    expect(_unwind_metadata_name(_SectionsBinary([".eh_frame"], size=16)) == ".eh_frame")


def test_exception_table_is_rejected_before_virtualization() -> None:
    expect(_unwind_metadata_name(_SectionsBinary([".gcc_except_table"])) == ".gcc_except_table")


def test_protected_landing_pad_callee_is_rejected_before_virtualization() -> None:
    frame = ExceptionFrame(
        function_start=_PROTECTED_CALLER_ADDRESS,
        function_end=_PROTECTED_CALLER_END_ADDRESS,
        lsda_call_sites=[
            LsdaCallSite(
                _PROTECTED_CALL_ADDRESS,
                _PROTECTED_CALL_END_ADDRESS,
                _PROTECTED_LANDING_PAD_ADDRESS,
                1,
            )
        ],
    )

    protected = _protected_callee_addresses(_ProtectedCalleeBinary(), {_PROTECTED_CALLER_ADDRESS: frame})

    expect(protected == frozenset({_PROTECTED_CALLEE_ADDRESS}))


def test_unresolved_application_targets_do_not_protect_runtime_callees() -> None:
    frame = ExceptionFrame(
        function_start=_PROTECTED_CALLER_ADDRESS,
        function_end=_PROTECTED_CALLER_END_ADDRESS,
        lsda_call_sites=[
            LsdaCallSite(
                _PROTECTED_CALL_ADDRESS,
                _PROTECTED_CALL_END_ADDRESS,
                _PROTECTED_LANDING_PAD_ADDRESS,
                1,
            )
        ],
    )

    protected = _protected_callee_addresses(_UnresolvedApplicationCalleeBinary(), {_PROTECTED_CALLER_ADDRESS: frame})

    expect(protected == frozenset())


def test_parsed_landing_pad_frame_fails_closed_without_lsda_remap() -> None:
    frame = ExceptionFrame(
        function_start=0x401000,
        function_end=0x401050,
        landing_pads=[LandingPad(0x401030, 8, ExceptionAction.CATCH)],
    )

    expect(_function_has_unproven_unwind_metadata(".gcc_except_table", 0x401000, {0x401000: frame}))


def test_call_bearing_landing_pad_frame_fails_closed_without_lsda_remap() -> None:
    frame = ExceptionFrame(
        function_start=0x401000,
        function_end=0x401050,
        landing_pads=[LandingPad(0x401030, 8, ExceptionAction.CATCH)],
    )

    expect(_function_has_unproven_unwind_metadata(".gcc_except_table", 0x401000, {0x401000: frame}))


def test_call_bearing_frame_without_lsda_is_safe_for_vm_unwinding() -> None:
    frame = ExceptionFrame(function_start=0x401000, function_end=0x401050)

    expect(not _function_has_unproven_unwind_metadata(".eh_frame", 0x401000, {0x401000: frame}))


def test_unwind_frame_lookup_accepts_function_address_inside_frame_range() -> None:
    frame = ExceptionFrame(function_start=0x401000, function_end=0x401050)

    expect(not _function_has_unproven_unwind_metadata(".gcc_except_table", 0x401020, {0x401000: frame}))


def test_unmapped_ordinary_eh_frame_is_not_an_unwind_failure() -> None:
    frame = ExceptionFrame(function_start=0x401000, function_end=0x401050)

    expect(not _function_has_unproven_unwind_metadata(".eh_frame", 0x402000, {0x401000: frame}))


def test_unavailable_unwind_frames_fail_closed() -> None:
    expect(_function_has_unproven_unwind_metadata(".gcc_except_table", 0x401000, None))


def test_unavailable_ordinary_eh_frame_without_native_call_is_safe() -> None:
    expect(not _function_has_unproven_unwind_metadata(".eh_frame", 0x401000, None))


def test_unavailable_eh_frame_with_native_call_fails_closed() -> None:
    expect(_function_has_unproven_unwind_metadata(".eh_frame", 0x401000, None, True))


def test_unmapped_eh_frame_with_native_call_fails_closed() -> None:
    frame = ExceptionFrame(
        function_start=0x401000,
        function_end=0x401050,
    )

    expect(_function_has_unproven_unwind_metadata(".eh_frame", 0x402000, {0x401000: frame}, True))


def test_unmapped_elf_function_gets_an_ordinary_unwind_frame() -> None:
    frame = ExceptionFrame(function_start=0x401000, function_end=0x401050)
    ordinary_frame = _ordinary_unwind_frame_for_function(
        ".eh_frame",
        {"addr": 0x402000, "size": 0x30},
        {0x401000: frame},
    )

    expect(
        ordinary_frame == ExceptionFrame(function_start=0x402000, function_end=0x402030)
        and not _function_has_unproven_unwind_metadata(
            ".eh_frame", 0x402000, {0x401000: frame}, True, ordinary_frame_available=True
        )
    )


def test_ordinary_unwind_frame_is_not_synthesized_for_other_formats() -> None:
    expect(_ordinary_unwind_frame_for_function(".gcc_except_table", {"addr": 0x402000, "size": 0x30}, {}) is None)


def test_partial_virtualization_with_unwind_frame_is_rejected() -> None:
    pass_instance = _RecordingPass()
    records: tuple[list[dict[str, Any]], list[dict[str, Any]]] = ([], [])
    outcome = _transform_unsupported_function(
        pass_instance,
        None,
        {"addr": 0x401000},
        ({"addr": 0x401010}, ExceptionFrame(function_start=0x401000, function_end=0x401050)),
        records,
    )

    expect(
        outcome["skipped"] == 1
        and outcome["unsupported"] == 1
        and records[0][0]["capability"] == "exceptions_and_unwinding"
        and pass_instance.diagnostics[0]["reason"]
        == "partial virtualization has no unwind metadata for the injected VM run"
    )


def test_unwind_region_is_safe_when_landing_pad_and_call_site_are_disjoint() -> None:
    frame = ExceptionFrame(
        function_start=0x401000,
        function_end=0x401080,
        lsda_address=0x402000,
        landing_pads=[
            LandingPad(
                0x401060,
                8,
                ExceptionAction.CATCH,
                metadata={"call_site_start": 0x401050, "call_site_end": 0x401058},
            )
        ],
    )
    region = Region([], 0, 0, set(), [(0x401000, 0x30)])

    expect(region_preserves_unwind_contract(region, frame))


def test_unwind_region_is_rejected_when_protected_call_site_overlaps() -> None:
    frame = ExceptionFrame(
        function_start=0x401000,
        function_end=0x401080,
        lsda_address=0x402000,
        landing_pads=[
            LandingPad(
                0x401060,
                8,
                ExceptionAction.CATCH,
                metadata={"call_site_start": 0x401020, "call_site_end": 0x401028},
            )
        ],
    )
    region = Region([], 0, 0, set(), [(0x401000, 0x30)])

    expect(not region_preserves_unwind_contract(region, frame))


def test_unwind_region_supports_remapped_protected_call_site() -> None:
    frame = ExceptionFrame(
        function_start=0x401000,
        function_end=0x401080,
        personality=0x401090,
        lsda_address=0x402000,
        lsda_template=LsdaTemplate(0xFF, 0xFF, None, 8, bytes((0x01, 0x00))),
        landing_pads=[
            LandingPad(
                0x401060,
                8,
                ExceptionAction.CATCH,
                metadata={"call_site_start": 0x401020, "call_site_end": 0x401028, "action_index": 1},
            )
        ],
    )
    region = Region(
        [],
        0,
        0,
        set(),
        [(0x401000, 0x30)],
        call_site_items=((0x401020, 0x401028, 0),),
    )

    expect(region_supports_unwind_contract(region, frame))


def test_extract_region_preserves_native_landing_pad_and_exits_to_it() -> None:
    instructions = [
        {"addr": 0x1000, "size": 5, "type": "mov", "opcode": "mov eax, 1"},
        {"addr": 0x1005, "size": 2, "type": "cmp", "opcode": "cmp eax, 0"},
        {"addr": 0x1007, "size": 2, "type": "cjmp", "opcode": "je 0x1010", "jump": 0x1010, "fail": 0x1009},
        {"addr": 0x1009, "size": 3, "type": "add", "opcode": "add eax, 1"},
        {"addr": 0x100C, "size": 5, "type": "jmp", "opcode": "jmp 0x1015", "jump": 0x1015},
        {"addr": 0x1010, "size": 3, "type": "mov", "opcode": "mov ebx, eax"},
        {"addr": 0x1013, "size": 1, "type": "ret", "opcode": "ret"},
        {"addr": 0x1015, "size": 1, "type": "ret", "opcode": "ret"},
    ]

    region = extract_region(instructions, native_ranges=((_NATIVE_LANDING_PAD_ADDRESS, 0x1014),))

    expect(
        region is not None
        and all(address != _NATIVE_LANDING_PAD_ADDRESS for address, _size in region.body_ranges)
        and any(item == ("exit", _NATIVE_LANDING_PAD_ADDRESS) for item in region.instructions)
    )


def test_extract_region_aliases_cet_landing_pad_to_first_real_instruction() -> None:
    instructions = [
        {"addr": _CET_MARKER_ADDRESS, "size": 4, "type": "null", "opcode": "endbr64"},
        {"addr": _CET_FIRST_REAL_ADDRESS, "size": 5, "type": "mov", "opcode": "mov eax, 1"},
        {"addr": _CET_FIRST_REAL_ADDRESS + 5, "size": 1, "type": "ret", "opcode": "ret"},
    ]

    region = extract_region(instructions, entry_addresses=(_CET_MARKER_ADDRESS,))

    expect(
        region is not None and region.entry_vaddr == _CET_FIRST_REAL_ADDRESS and _CET_MARKER_ADDRESS in region.entry_map
    )


def test_landing_pad_native_ranges_follow_handler_control_flow() -> None:
    instructions = [
        {"addr": _NATIVE_LANDING_PAD_ADDRESS, "size": 3, "type": "mov", "opcode": "mov ebx, eax"},
        {"addr": 0x1013, "size": 1, "type": "ret", "opcode": "ret"},
    ]
    frame = ExceptionFrame(
        function_start=0x1000,
        function_end=0x1020,
        landing_pads=[LandingPad(_NATIVE_LANDING_PAD_ADDRESS, 1, ExceptionAction.CATCH)],
    )

    expect(_landing_pad_native_ranges(instructions, frame) == ((_NATIVE_LANDING_PAD_ADDRESS, 0x1013), (0x1013, 0x1014)))


def test_landing_pad_native_ranges_ignore_pads_outside_materialized_function() -> None:
    instructions = [{"addr": 0x1000, "size": 1, "type": "ret", "opcode": "ret"}]
    frame = ExceptionFrame(
        function_start=0x1000,
        function_end=0x2000,
        landing_pads=[LandingPad(0x3000, 1, ExceptionAction.CATCH)],
    )

    expect(_landing_pad_native_ranges(instructions, frame) == ())


def test_extract_region_rejects_native_landing_pad_that_reenters_vm_body() -> None:
    instructions = [
        {"addr": 0x1000, "size": 5, "type": "mov", "opcode": "mov eax, 1"},
        {"addr": 0x1005, "size": 2, "type": "jmp", "opcode": "jmp 0x1010", "jump": 0x1010},
        {"addr": 0x1007, "size": 3, "type": "add", "opcode": "add eax, 1"},
        {"addr": 0x100A, "size": 1, "type": "ret", "opcode": "ret"},
        {"addr": 0x1010, "size": 5, "type": "jmp", "opcode": "jmp 0x1007", "jump": 0x1007},
    ]

    expect(extract_region(instructions, native_ranges=((_NATIVE_LANDING_PAD_ADDRESS, 0x1015),)) is None)


def test_unwind_diagnostic_points_to_call_site() -> None:
    frame = ExceptionFrame(
        function_start=0x401000,
        function_end=0x401050,
        landing_pads=[LandingPad(0x401030, 8, ExceptionAction.CATCH, metadata={"call_site_start": 0x401020})],
    )

    expect(_unwind_blocking_instruction(frame, 0x401000) == {"addr": 0x401020})


def test_tls_instruction_reports_thread_local_storage_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "mov", "opcode": "mov rax, qword [fs:0x28]"}
    )

    expect(capability == "thread_local_storage")


def test_tls_base_instruction_reports_thread_local_storage_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "wrfsbase rax"}
    )

    expect(capability == "thread_local_storage")


def test_prefixed_tls_base_instruction_reports_thread_local_storage_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "rex.w wrfsbase rax"}
    )

    expect(capability == "thread_local_storage")


def test_swapgs_instruction_reports_thread_local_storage_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "swapgs"}
    )

    expect(capability == "thread_local_storage")


def test_tls_segment_register_reports_thread_local_storage_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "mov", "opcode": "mov ax, fs"}
    )

    expect(capability == "thread_local_storage")


def test_load_fs_far_pointer_reports_thread_local_storage_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "load", "opcode": "lfs eax, [rax]"}
    )

    expect(capability == "thread_local_storage")


def test_load_gs_far_pointer_reports_thread_local_storage_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "load", "opcode": "lgs eax, [rax]"}
    )

    expect(capability == "thread_local_storage")


def test_locked_instruction_reports_thread_synchronization_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "lock", "opcode": "lock add qword [rax], 1"}
    )

    expect(capability == "thread_synchronization")


def test_prefixed_lock_instruction_reports_thread_synchronization_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "rex.w lock add qword [rax], 1"}
    )

    expect(capability == "thread_synchronization")


def test_memory_xchg_reports_thread_synchronization_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "mov", "opcode": "xchg qword [rax], rbx"}
    )

    expect(capability == "thread_synchronization")


def test_memory_xadd_reports_thread_synchronization_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "xadd dword [rax], ebx"}
    )

    expect(capability == "thread_synchronization")


def test_memory_cmpxchg_reports_thread_synchronization_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "cmpxchg16b [rax]"}
    )

    expect(capability == "thread_synchronization")


def test_transactional_lock_prefix_reports_thread_synchronization_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "xacquire lock cmpxchg dword [rax], ebx"}
    )

    expect(capability == "thread_synchronization")


def test_transactional_release_prefix_reports_thread_synchronization_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "xrelease xadd dword [rax], ebx"}
    )

    expect(capability == "thread_synchronization")


def test_implicit_string_memory_instruction_reports_memory_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "cmp", "opcode": "repnz scasb"}
    )

    expect(capability == "memory_operands")


def test_prefixed_repeated_string_memory_instruction_reports_memory_capability() -> None:
    movs_capability, _movs_reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "data16 rep movsb"}
    )
    scas_capability, _scas_reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "addr32 repnz scasb"}
    )

    expect(movs_capability == "memory_operands" and scas_capability == "memory_operands")


def test_memory_fence_reports_thread_synchronization_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "sync", "opcode": "mfence"}
    )

    expect(capability == "thread_synchronization")


def test_pause_instruction_reports_thread_synchronization_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "pause"}
    )

    expect(capability == "thread_synchronization")


def test_mwait_instruction_reports_thread_synchronization_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "mwait"}
    )

    expect(capability == "thread_synchronization")


def test_user_wait_instruction_reports_thread_synchronization_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "umwait eax"}
    )

    expect(capability == "thread_synchronization")


def test_transaction_instruction_reports_thread_synchronization_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "cjmp", "opcode": "xbegin 0x401020"}
    )

    expect(capability == "thread_synchronization")


def test_transaction_suspend_tracking_instruction_reports_thread_synchronization_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "xsusldtrk"}
    )

    expect(capability == "thread_synchronization")


def test_transaction_resume_tracking_instruction_reports_thread_synchronization_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "xresldtrk"}
    )

    expect(capability == "thread_synchronization")


def test_syscall_instruction_reports_signals_and_system_calls_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "syscall", "opcode": "syscall"}
    )

    expect(capability == "signals_and_system_calls")


def test_prefixed_syscall_instruction_reports_signals_and_system_calls_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "rex.w syscall"}
    )

    expect(capability == "signals_and_system_calls")


def test_syscall_return_reports_signals_and_system_calls_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "syscall", "opcode": "sysretq"}
    )

    expect(capability == "signals_and_system_calls")


def test_interrupt_return_reports_signals_and_system_calls_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "iret", "opcode": "iretq"}
    )

    expect(capability == "signals_and_system_calls")


def test_user_interrupt_return_reports_signals_and_system_calls_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "uiret"}
    )

    expect(capability == "signals_and_system_calls")


def test_user_interrupt_send_reports_signals_and_system_calls_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "senduipi rax"}
    )

    expect(capability == "signals_and_system_calls")


def test_trap_instruction_reports_signals_and_system_calls_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic({"type": "trap", "opcode": "ud2"})

    expect(capability == "signals_and_system_calls")


def test_overflow_trap_reports_signals_and_system_calls_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic({"type": "trap", "opcode": "into"})

    expect(capability == "signals_and_system_calls")


def test_undefined_instruction_reports_signals_and_system_calls_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic({"type": "trap", "opcode": "ud1"})

    expect(capability == "signals_and_system_calls")


def test_missing_opcode_reports_instruction_semantics_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic({"type": "other"})

    expect(capability == "instruction_semantics")


def test_disasm_fallback_reports_computed_control_flow_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "disasm": "jmp qword [rax]"}
    )

    expect(capability == "computed_control_flow")


def test_mnemonic_fallback_reports_syscall_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "mnemonic": "syscall"}
    )

    expect(capability == "signals_and_system_calls")


def test_far_jump_instruction_reports_computed_control_flow_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "ljmp 0x33:0x401000"}
    )

    expect(capability == "computed_control_flow")


def test_indirect_jump_opcode_reports_computed_control_flow_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "jmp qword [rax]"}
    )

    expect(capability == "computed_control_flow")


def test_indirect_jump_diagnostic_respects_dispatch_configuration() -> None:
    instruction = {"type": "ujmp", "opcode": "jmp qword [rcx*8 + 0x402008]"}
    disabled = CodeVirtualizationPass._unsupported_instruction_diagnostic(instruction)
    enabled = CodeVirtualizationPass._unsupported_instruction_diagnostic(instruction, virtualize_dispatch=True)

    expect(
        disabled[1] == "computed control flow is not enabled for this pass"
        and enabled[1] == "computed control flow could not be proven for this function"
    )


def test_register_indirect_jump_opcode_reports_computed_control_flow_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "jmp rax"}
    )

    expect(capability == "computed_control_flow")


def test_notrack_indirect_jump_opcode_reports_computed_control_flow_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "notrack jmp qword [rax]"}
    )

    expect(capability == "computed_control_flow")


def test_bnd_indirect_jump_opcode_reports_computed_control_flow_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "bnd jmp qword [rax]"}
    )

    expect(capability == "computed_control_flow")


def test_bnd_notrack_indirect_jump_opcode_reports_computed_control_flow_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "bnd notrack jmp qword [rax]"}
    )

    expect(capability == "computed_control_flow")


def test_notrack_bnd_indirect_jump_opcode_reports_computed_control_flow_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "notrack bnd jmp qword [rax]"}
    )

    expect(capability == "computed_control_flow")


def test_counter_loop_instruction_reports_computed_control_flow_capability() -> None:
    loop_capability, _loop_reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "loop 0x401000"}
    )
    jecxz_capability, _jecxz_reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "jecxz 0x401000"}
    )

    expect(loop_capability == "computed_control_flow" and jecxz_capability == "computed_control_flow")


def test_prefixed_indirect_jump_reports_computed_control_flow_capability() -> None:
    rex_capability, _rex_reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "rex.w jmp qword [rax]"}
    )
    addr_capability, _addr_reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "addr32 jmp qword [eax]"}
    )

    expect(rex_capability == "computed_control_flow" and addr_capability == "computed_control_flow")


def test_indirect_call_instruction_reports_call_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "icall", "opcode": "qword [rax]"}
    )

    expect(capability == "calls")


def test_direct_call_instruction_reports_call_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "call", "opcode": "call 0x401000"}
    )

    expect(capability == "calls")


def test_prefixed_call_instruction_reports_call_capability() -> None:
    rex_capability, _rex_reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "rex.w call rax"}
    )
    data_capability, _data_reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "data16 call 0x401000"}
    )

    expect(rex_capability == "calls" and data_capability == "calls")


def test_notrack_indirect_call_opcode_reports_call_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "notrack call qword [rax]"}
    )

    expect(capability == "calls")


def test_bnd_indirect_call_opcode_reports_call_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "bnd call qword [rax]"}
    )

    expect(capability == "calls")


def test_bnd_notrack_indirect_call_opcode_reports_call_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "bnd notrack call qword [rax]"}
    )

    expect(capability == "calls")


def test_notrack_bnd_indirect_call_opcode_reports_call_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "notrack bnd call qword [rax]"}
    )

    expect(capability == "calls")


def test_far_call_instruction_reports_call_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "lcall 0x33:0x401000"}
    )

    expect(capability == "calls")


def test_stack_frame_instruction_reports_stack_abi_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "push", "opcode": "enter 0x20, 0x0"}
    )

    expect(capability == "stack_and_abi")


def test_stack_flag_instruction_reports_stack_abi_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "push", "opcode": "pushfq"}
    )

    expect(capability == "stack_and_abi")


def test_popq_instruction_reports_stack_abi_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "popq rax"}
    )

    expect(capability == "stack_and_abi")


def test_popcnt_instruction_is_not_stack_abi_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "popcnt eax, ebx"}
    )

    expect(capability == "instruction_semantics")


def test_direction_flag_instruction_reports_stack_abi_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic({"type": "other", "opcode": "std"})

    expect(capability == "stack_and_abi")


def test_carry_flag_instruction_reports_stack_abi_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic({"type": "other", "opcode": "stc"})

    expect(capability == "stack_and_abi")


def test_complement_carry_flag_instruction_reports_stack_abi_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic({"type": "other", "opcode": "cmc"})

    expect(capability == "stack_and_abi")


def test_load_flags_instruction_reports_stack_abi_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "lahf"}
    )

    expect(capability == "stack_and_abi")


def test_store_flags_instruction_reports_stack_abi_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "sahf"}
    )

    expect(capability == "stack_and_abi")


def test_shadow_stack_instruction_reports_stack_abi_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "rstorssp qword [rax]"}
    )

    expect(capability == "stack_and_abi")


def test_repeated_shadow_stack_instruction_reports_stack_abi_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "rep rstorssp qword [rax]"}
    )

    expect(capability == "stack_and_abi")


def test_repeated_shadow_stack_save_reports_stack_abi_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "rep saveprevssp"}
    )

    expect(capability == "stack_and_abi")


def test_far_return_reports_stack_abi_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic({"type": "ret", "opcode": "retfq"})

    expect(capability == "stack_and_abi")


def test_stack_adjusting_return_reports_stack_abi_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "ret", "opcode": "ret 0x10"}
    )

    expect(capability == "stack_and_abi")


def test_stack_adjusting_retq_reports_stack_abi_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "retq 0x10"}
    )

    expect(capability == "stack_and_abi")


def test_prefixed_stack_adjusting_return_reports_stack_abi_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "data16 ret 0x10"}
    )

    expect(capability == "stack_and_abi")


def test_indirect_branch_tracking_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "endbr64"}
    )

    expect(capability == "cpu_environment")


def test_cpu_environment_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "rdtsc"}
    )

    expect(capability == "cpu_environment")


def test_processor_id_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "rdpid eax"}
    )

    expect(capability == "cpu_environment")


def test_processor_trace_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "ptwrite rax"}
    )

    expect(capability == "cpu_environment")


def test_port_string_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "outsb"}
    )

    expect(capability == "cpu_environment")


def test_repeated_port_string_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "rep outsb"}
    )

    expect(capability == "cpu_environment")


def test_entropy_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "rdrand eax"}
    )

    expect(capability == "cpu_environment")


def test_msr_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "rdmsr"}
    )

    expect(capability == "cpu_environment")


def test_memory_protection_key_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "wrpkru"}
    )

    expect(capability == "cpu_environment")


def test_bounds_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "bndcl bnd0, [rax]"}
    )

    expect(capability == "cpu_environment")


def test_legacy_bounds_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "bound eax, qword [rax]"}
    )

    expect(capability == "cpu_environment")


def test_virtual_machine_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "vmcall"}
    )

    expect(capability == "cpu_environment")


def test_virtual_machine_function_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "vmfunc"}
    )

    expect(capability == "cpu_environment")


def test_virtual_machine_read_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "vmread rax, rbx"}
    )

    expect(capability == "cpu_environment")


def test_virtual_machine_write_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "vmwrite rax, rbx"}
    )

    expect(capability == "cpu_environment")


def test_enclave_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "enclu"}
    )

    expect(capability == "cpu_environment")


def test_trust_domain_call_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "tdcall"}
    )

    expect(capability == "cpu_environment")


def test_secure_arbitration_mode_call_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "seamcall"}
    )

    expect(capability == "cpu_environment")


def test_measured_launch_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "getsec"}
    )

    expect(capability == "cpu_environment")


def test_system_management_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic({"type": "other", "opcode": "rsm"})

    expect(capability == "cpu_environment")


def test_privileged_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic({"type": "other", "opcode": "hlt"})

    expect(capability == "cpu_environment")


def test_global_interrupt_flag_clear_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "clgi"}
    )

    expect(capability == "cpu_environment")


def test_global_interrupt_flag_set_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "stgi"}
    )

    expect(capability == "cpu_environment")


def test_control_register_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "mov", "opcode": "mov rax, cr3"}
    )

    expect(capability == "cpu_environment")


def test_cache_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "clflush [rax]"}
    )

    expect(capability == "cpu_environment")


def test_cache_zero_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "clzero [rax]"}
    )

    expect(capability == "cpu_environment")


def test_memory_commit_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "mcommit"}
    )

    expect(capability == "cpu_environment")


def test_persistent_commit_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "pcommit"}
    )

    expect(capability == "cpu_environment")


def test_repeated_cache_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "rep clflush [rax]"}
    )

    expect(capability == "cpu_environment")


def test_platform_config_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "pconfig"}
    )

    expect(capability == "cpu_environment")


def test_cache_writeback_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "wbnoinvd"}
    )

    expect(capability == "cpu_environment")


def test_direct_store_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "movdir64b rdi, [rsi]"}
    )

    expect(capability == "cpu_environment")


def test_device_queue_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "enqcmd rdi, [rsi]"}
    )

    expect(capability == "cpu_environment")


def test_descriptor_table_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "sgdt [rsp]"}
    )

    expect(capability == "cpu_environment")


def test_segment_access_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "lar eax, ax"}
    )

    expect(capability == "cpu_environment")


def test_data_segment_register_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "mov", "opcode": "mov ds, ax"}
    )

    expect(capability == "cpu_environment")


def test_load_ds_far_pointer_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "lds rax, [rsp]"}
    )

    expect(capability == "cpu_environment")


def test_load_es_far_pointer_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "les rax, [rsp]"}
    )

    expect(capability == "cpu_environment")


def test_load_ss_far_pointer_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "lss rax, [rsp]"}
    )

    expect(capability == "cpu_environment")


def test_page_invalidation_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "invpcid rax, [rsp]"}
    )

    expect(capability == "cpu_environment")


def test_address_space_page_invalidation_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "invlpga rax, ecx"}
    )

    expect(capability == "cpu_environment")


def test_protected_memory_validate_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "pvalidate rax, rcx, rdx"}
    )

    expect(capability == "cpu_environment")


def test_reverse_map_table_update_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "rmpupdate [rax], rdx"}
    )

    expect(capability == "cpu_environment")


def test_machine_status_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "lmsw ax"}
    )

    expect(capability == "cpu_environment")


def test_access_control_instruction_reports_cpu_environment_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "stac"}
    )

    expect(capability == "cpu_environment")


def test_simd_memory_instruction_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "mov", "opcode": "vmovdqu ymm0, ymmword [rax]"}
    )

    expect(capability == "floating_point_and_simd")


def test_simd_state_instruction_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "simd", "opcode": "xsave [rsp]"}
    )

    expect(capability == "floating_point_and_simd")


def test_simd_state_clear_instruction_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "simd", "opcode": "vzeroupper"}
    )

    expect(capability == "floating_point_and_simd")


def test_prefixed_simd_state_clear_instruction_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "other", "opcode": "rex.w vzeroupper"}
    )

    expect(capability == "floating_point_and_simd")


def test_simd_control_instruction_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "simd", "opcode": "ldmxcsr [rsp]"}
    )

    expect(capability == "floating_point_and_simd")


def test_x87_state_instruction_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "fpu", "opcode": "frstor [rsp]"}
    )

    expect(capability == "floating_point_and_simd")


def test_x87_memory_instruction_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "fpu", "opcode": "fld qword [rax]"}
    )

    expect(capability == "floating_point_and_simd")


def test_x87_arithmetic_instruction_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "fpu", "opcode": "fadd st0, st1"}
    )

    expect(capability == "floating_point_and_simd")


def test_x87_integer_arithmetic_instruction_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "fpu", "opcode": "fiadd dword [rax]"}
    )

    expect(capability == "floating_point_and_simd")


def test_x87_integer_compare_instruction_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "fpu", "opcode": "ficom word [rax]"}
    )

    expect(capability == "floating_point_and_simd")


def test_x87_conditional_move_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "fpu", "opcode": "fcmovb st0, st1"}
    )

    expect(capability == "floating_point_and_simd")


def test_x87_stack_pointer_instruction_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "fpu", "opcode": "fincstp"}
    )

    expect(capability == "floating_point_and_simd")


def test_x87_bcd_instruction_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "fpu", "opcode": "fbld tword [rax]"}
    )

    expect(capability == "floating_point_and_simd")


def test_x87_extract_instruction_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "fpu", "opcode": "fxtract"}
    )

    expect(capability == "floating_point_and_simd")


def test_x87_wait_instruction_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic({"type": "fpu", "opcode": "fwait"})

    expect(capability == "floating_point_and_simd")


def test_mmx_instruction_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "simd", "opcode": "paddb mm0, mm7"}
    )

    expect(capability == "floating_point_and_simd")


def test_mmx_state_instruction_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "simd", "opcode": "femms"}
    )

    expect(capability == "floating_point_and_simd")


def test_avx512_mask_instruction_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "simd", "opcode": "kortestw k1, k7"}
    )

    expect(capability == "floating_point_and_simd")


def test_amx_tile_instruction_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "simd", "opcode": "tdpbf16ps tmm0, tmm1, tmm2"}
    )

    expect(capability == "floating_point_and_simd")


def test_amx_tile_config_instruction_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "simd", "opcode": "ldtilecfg [rsp]"}
    )

    expect(capability == "floating_point_and_simd")


def test_x87_stack_instruction_reports_fp_simd_capability() -> None:
    capability, _reason = CodeVirtualizationPass._unsupported_instruction_diagnostic(
        {"type": "fpu", "opcode": "fadd st0, st7"}
    )

    expect(capability == "floating_point_and_simd")
