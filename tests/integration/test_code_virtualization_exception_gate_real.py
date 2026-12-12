"""Regression coverage for unwind-safe and unwind-unsafe functions."""

from __future__ import annotations

import platform
from pathlib import Path

import pytest

from r2morph.analysis.exception_reader import ExceptionInfoReader
from r2morph.core.binary import Binary
from r2morph.core.constants import MINIMUM_FUNCTION_SIZE
from r2morph.mutations.code_virtualization import CodeVirtualizationPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

EXPECTED_EXIT_CODE = 42
EXPECTED_CATCH_RETURN_CODE = 99
EXPECTED_MINIMUM_LANDING_PADS = 2
FIXTURE_SEED = 20260827


def test_code_virtualization_remaps_lsda_function_without_runtime_change(tmp_path: Path) -> None:
    """An LSDA-bearing function is virtualized with its native landing pad."""
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("the unwind-safe virtualization contract is x86-64 specific")
    source = tmp_path / "unwind.cpp"
    executable = tmp_path / "unwind"
    source.write_text("""
#include <stdexcept>

__attribute__((noinline)) int safe_arithmetic(int value) {
    return value * 3 + 1;
}

int protected_function(int value) {
    try {
        if (value < 0) {
            throw std::runtime_error("negative");
        }
        return value + 1;
    } catch (const std::runtime_error&) {
        return 0;
    }
}

int main() { return safe_arithmetic(13) == 40 && protected_function(-1) == 0 ? 42 : 1; }
""")
    result = run_command(["g++", "-O0", "-fno-pie", "-no-pie", "-o", executable, source], timeout=30)
    expect(result.returncode == 0, "failed to compile the real unwinding fixture")

    with Binary(executable, writable=True) as binary:
        binary.analyze()
        protected_address = next(
            int(function["addr"])
            for function in binary.get_functions()
            if "protected_function" in function.get("name", "")
        )
        protected_function = next(
            function for function in binary.get_functions() if int(function["addr"]) == protected_address
        )
        original_protected_bytes = binary.read_bytes(protected_address, int(protected_function["size"]))
        exception_frame = ExceptionInfoReader(binary).read_exception_frames()[protected_address]
        landing_pad_bytes = {
            landing_pad.address: binary.read_bytes(landing_pad.address, 5)
            for landing_pad in exception_frame.landing_pads
        }
        stats = CodeVirtualizationPass(
            config={
                "probability": 1.0,
                "max_functions": 1000,
                "reject_partial_virtualization": False,
                "seed": FIXTURE_SEED,
            }
        ).apply(binary)
        protected_was_transformed = (
            binary.read_bytes(protected_address, int(protected_function["size"])) != original_protected_bytes
        )
        landing_pad_was_transformed = all(
            binary.read_bytes(address, 5) != original_bytes for address, original_bytes in landing_pad_bytes.items()
        )

    runtime_result = run_command([executable], timeout=30)
    unwind_failure_addresses = {
        record["function_address"]
        for record in stats["unsupported_functions"] + stats["partial_virtualization"]
        if record["capability"] == "exceptions_and_unwinding"
    }
    expect(
        stats["functions_virtualized"] > 0
        and protected_was_transformed
        and landing_pad_was_transformed
        and protected_address not in unwind_failure_addresses
        and runtime_result.returncode == EXPECTED_EXIT_CODE,
        "an LSDA-bearing function did not preserve its native landing pad: "
        f"{protected_address=:#x}, {runtime_result.returncode=}, {unwind_failure_addresses=}, {stats=}",
    )


def test_code_virtualization_remaps_multiple_cpp_landing_pads_without_runtime_change(tmp_path: Path) -> None:
    """A shared C++ LSDA with multiple handlers remains executable after virtualization."""
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("the unwind-safe virtualization contract is x86-64 specific")
    source = tmp_path / "nested_handlers.cpp"
    executable = tmp_path / "nested_handlers"
    source.write_text("""
#include <stdexcept>

__attribute__((noinline)) int nested_handlers(int value) {
    try {
        try {
            if (value == 1) {
                throw std::runtime_error("runtime");
            }
            if (value == 2) {
                throw std::logic_error("logic");
            }
            return 14;
        } catch (const std::runtime_error&) {
            return 11;
        } catch (const std::logic_error&) {
            return 12;
        }
    } catch (...) {
        return 13;
    }
}

int main() {
    return nested_handlers(1) == 11 && nested_handlers(2) == 12 && nested_handlers(0) == 14 ? 42 : 1;
}
""")
    result = run_command(["g++", "-O0", "-fno-pie", "-no-pie", "-o", executable, source], timeout=30)
    expect(result.returncode == 0, "failed to compile the multiple-handler fixture")

    with Binary(executable, writable=True) as binary:
        binary.analyze()
        function = next(
            function for function in binary.get_functions() if "nested_handlers" in function.get("name", "")
        )
        function_address = int(function["addr"])
        original_bytes = binary.read_bytes(function_address, int(function["size"]))
        exception_frame = ExceptionInfoReader(binary).read_exception_frames()[function_address]
        landing_pad_bytes = {
            landing_pad.address: binary.read_bytes(landing_pad.address, 5)
            for landing_pad in exception_frame.landing_pads
        }
        stats = CodeVirtualizationPass(
            config={
                "probability": 1.0,
                "max_functions": 1000,
                "reject_partial_virtualization": False,
                "seed": FIXTURE_SEED,
            }
        ).apply(binary)
        function_was_transformed = binary.read_bytes(function_address, int(function["size"])) != original_bytes
        landing_pads_were_transformed = all(
            binary.read_bytes(address, 5) != original for address, original in landing_pad_bytes.items()
        )

    runtime_result = run_command([executable], timeout=30)
    unwind_failures = {
        record["function_address"]
        for record in stats["unsupported_functions"] + stats["partial_virtualization"]
        if record["capability"] == "exceptions_and_unwinding"
    }
    expect(
        len(landing_pad_bytes) >= EXPECTED_MINIMUM_LANDING_PADS
        and stats["functions_virtualized"] > 0
        and function_was_transformed
        and landing_pads_were_transformed
        and function_address not in unwind_failures
        and runtime_result.returncode == EXPECTED_EXIT_CODE,
        "multiple C++ landing pads lost their runtime contract: "
        f"{function_address=:#x}, {len(landing_pad_bytes)=}, {runtime_result.returncode=}, {stats=}",
    )


def test_code_virtualization_fails_closed_for_nested_cpp_exception_ranges(tmp_path: Path) -> None:
    """Do not report a nested-LSDA function as mutated when its ranges overlap."""
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("the unwind-safe virtualization contract is x86-64 specific")
    source = tmp_path / "nested_throw.cpp"
    executable = tmp_path / "nested_throw"
    source.write_text("""
#include <stdexcept>

__attribute__((noinline)) int nested_throw(int value) {
    try {
        try {
            throw std::runtime_error("inner");
        } catch (const std::runtime_error&) {
            if (value == 1) {
                throw std::logic_error("outer");
            }
            return 11;
        }
    } catch (const std::logic_error&) {
        return 12;
    }
    return 13;
}

int main() { return nested_throw(1) == 12 && nested_throw(0) == 11 ? 42 : 1; }
""")
    result = run_command(
        ["g++", "-O0", "-fcf-protection=branch", "-fno-pie", "-no-pie", "-o", executable, source],
        timeout=30,
    )
    expect(result.returncode == 0, "failed to compile the nested-exception fixture")

    with Binary(executable, writable=True) as binary:
        binary.analyze()
        function = next(function for function in binary.get_functions() if "nested_throw" in function.get("name", ""))
        function_address = int(function["addr"])
        exception_frame = ExceptionInfoReader(binary).read_exception_frames()[function_address]
        landing_pad_bytes = {
            landing_pad.address: binary.read_bytes(landing_pad.address, 5)
            for landing_pad in exception_frame.landing_pads
        }
        original_function_bytes = binary.read_bytes(function_address, int(function["size"]))
        candidate_function_summary = tuple(
            (
                int(candidate["addr"]),
                candidate.get("size"),
                candidate.get("minaddr"),
                candidate.get("maxaddr"),
                candidate.get("name"),
            )
            for candidate in binary.get_functions()
            if "nested_throw" in candidate.get("name", "")
        )
        candidate_disassembly = binary.r2.cmdj(f"pdfj @ {function_address}") or {}
        candidate_op_addresses = tuple(
            int(operation["addr"])
            for operation in candidate_disassembly.get("ops", [])
            if isinstance(operation, dict) and isinstance(operation.get("addr"), int)
        )
        exception_frame_summary = (
            exception_frame.function_start,
            exception_frame.function_end,
            tuple(
                (
                    landing_pad.address,
                    landing_pad.size,
                    landing_pad.metadata.get("call_site_start"),
                    landing_pad.metadata.get("call_site_end"),
                )
                for landing_pad in exception_frame.landing_pads
            ),
        )
        virtualization_pass = CodeVirtualizationPass(
            config={
                "probability": 1.0,
                "max_functions": 1000,
                "reject_partial_virtualization": False,
                "seed": FIXTURE_SEED,
            }
        )
        stats = virtualization_pass.apply(binary)
        transformed_function_bytes = binary.read_bytes(function_address, int(function["size"]))
        records_for_function = [
            record.to_dict()
            for record in virtualization_pass.get_records()
            if record.function_address == function_address
        ]
        landing_pads_unchanged = all(
            binary.read_bytes(address, len(original)) == original for address, original in landing_pad_bytes.items()
        )

    runtime_result = run_command([executable], timeout=30)
    target_unwind_diagnostics = [
        record
        for record in stats["unsupported_functions"] + stats["partial_virtualization"]
        if record["function_address"] == function_address and record["capability"] == "exceptions_and_unwinding"
    ]
    expect(
        len(landing_pad_bytes) >= EXPECTED_MINIMUM_LANDING_PADS
        and not records_for_function
        and transformed_function_bytes == original_function_bytes
        and landing_pads_unchanged
        and target_unwind_diagnostics
        and "overlap" in target_unwind_diagnostics[0]["reason"].lower()
        and runtime_result.returncode == EXPECTED_EXIT_CODE,
        "nested-LSDA overlap was not rejected without modifying the target function: "
        f"{function_address=:#x}, {len(landing_pad_bytes)=}, "
        f"{landing_pads_unchanged=}, {records_for_function=}, {target_unwind_diagnostics=}, "
        f"{runtime_result.returncode=}, {candidate_function_summary=}, "
        f"{candidate_op_addresses=}, {exception_frame_summary=}, {stats=}",
    )


def test_code_virtualization_does_not_globally_degrade_unwind_free_function(tmp_path: Path) -> None:
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("the unwind-safe virtualization contract is x86-64 specific")
    source = tmp_path / "unwind_scope.cpp"
    executable = tmp_path / "unwind_scope"
    source.write_text("""
#include <stdexcept>

__attribute__((noinline)) int safe_arithmetic(int value) {
    return value * 3 + 1;
}

int protected_function(int value) {
    try {
        if (value < 0) {
            throw std::runtime_error("negative");
        }
        return value + 1;
    } catch (const std::runtime_error&) {
        return 0;
    }
}

int main() { return safe_arithmetic(13) == 40 && protected_function(-1) == 0 ? 42 : 1; }
""")
    result = run_command(["g++", "-O2", "-fno-pie", "-no-pie", "-o", executable, source], timeout=30)
    expect(result.returncode == 0, "failed to compile the scoped unwinding fixture")

    with Binary(executable, writable=True) as binary:
        binary.analyze()
        safe_address = next(
            int(function["addr"])
            for function in binary.get_functions()
            if "safe_arithmetic" in function.get("name", "")
        )
        stats = CodeVirtualizationPass(
            config={
                "probability": 1.0,
                "max_functions": 20,
                "reject_partial_virtualization": False,
                "seed": FIXTURE_SEED,
            }
        ).apply(binary)

    degraded_addresses = {record["function_address"] for record in stats["partial_virtualization"]}
    expect(safe_address not in degraded_addresses, "unwind metadata from another function degraded safe_arithmetic")


def test_code_virtualization_preserves_native_call_with_ordinary_eh_frame(tmp_path: Path) -> None:
    """An ordinary FDE without LSDA remains safe across a VM call bridge."""
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("the unwind-safe virtualization contract is x86-64 specific")
    source = tmp_path / "ordinary_call.cpp"
    executable = tmp_path / "ordinary_call"
    source.write_text("""
__attribute__((noinline)) int helper(int value) { return value * 2; }
__attribute__((noinline)) int caller(int value) { return helper(value) + 1; }
int main() { return caller(20) == 41 ? 42 : 1; }
""")
    result = run_command(
        ["g++", "-O0", "-fno-pie", "-no-pie", "-funwind-tables", "-o", executable, source],
        timeout=30,
    )
    expect(result.returncode == 0, "failed to compile the ordinary unwind fixture")

    with Binary(executable, writable=True) as binary:
        binary.analyze()
        caller_address = next(
            int(function["addr"]) for function in binary.get_functions() if "caller" in function.get("name", "")
        )
        original_bytes = binary.read_bytes(caller_address, 8)
        stats = CodeVirtualizationPass(config={"probability": 1.0, "max_functions": 1000, "seed": FIXTURE_SEED}).apply(
            binary
        )
        caller_transformed = binary.read_bytes(caller_address, 8) != original_bytes

    runtime_result = run_command([executable], timeout=30)
    unwind_failures = {
        record["function_address"]
        for record in stats["unsupported_functions"] + stats["partial_virtualization"]
        if record["capability"] == "exceptions_and_unwinding"
    }
    expect(
        caller_transformed
        and caller_address not in unwind_failures
        and runtime_result.returncode == EXPECTED_EXIT_CODE,
        "an ordinary native call was rejected by the ELF unwind gate: "
        f"{caller_address=:#x}, {caller_transformed=}, {runtime_result.returncode=}, {stats=}",
    )


def test_code_virtualization_preserves_exception_from_call_inside_virtualized_function(tmp_path: Path) -> None:
    """A call that can unwind through a VM body is rejected without mutation."""
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("the unwind-safe virtualization contract is x86-64 specific")
    thrower_source = tmp_path / "unwind_thrower.cpp"
    source = tmp_path / "unwind_call.cpp"
    executable = tmp_path / "unwind_call"
    thrower_source.write_text("""
#include <stdexcept>

void thrower() {
    throw std::runtime_error("call escaped");
}
""")
    source.write_text("""
#include <stdexcept>

extern void thrower();

__attribute__((noinline)) int boundary(int value) {
    thrower();
    return value;
}

__attribute__((noinline)) int caller() {
    try {
        boundary(35);
        return 1;
    } catch (const std::runtime_error&) {
        return 42;
    }
}

int main() { return caller(); }
""")
    result = run_command(["g++", "-O2", "-fno-pie", "-no-pie", "-o", executable, thrower_source, source], timeout=30)
    expect(result.returncode == 0, "failed to compile the call/unwinding fixture")

    with Binary(executable, writable=True) as binary:
        binary.analyze()
        boundary_function = next(
            function for function in binary.get_functions() if "boundary" in function.get("name", "")
        )
        boundary_address = int(boundary_function["addr"])
        boundary_size = int(boundary_function["size"])
        original_boundary_bytes = binary.read_bytes(boundary_address, 8)
        stats = CodeVirtualizationPass(config={"probability": 1.0, "max_functions": 1000, "seed": FIXTURE_SEED}).apply(
            binary
        )
        boundary_was_transformed = binary.read_bytes(boundary_address, 8) != original_boundary_bytes

    runtime_result = run_command([executable], timeout=30)
    rejected_addresses = {
        record["function_address"] for record in stats["unsupported_functions"] + stats["partial_virtualization"]
    }
    expect(
        not boundary_was_transformed
        and (boundary_address in rejected_addresses or boundary_size < MINIMUM_FUNCTION_SIZE)
        and runtime_result.returncode == EXPECTED_EXIT_CODE,
        "a call with an exception edge crossing the VM was not rejected safely: "
        f"{boundary_address=:#x}, {boundary_was_transformed=}, {runtime_result.returncode=}, "
        f"{rejected_addresses=}, {stats=}",
    )


def test_code_virtualization_propagates_exception_through_virtualized_native_call(tmp_path: Path) -> None:
    """A native call that throws can unwind through a VM bridge to an outer catch."""
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("the unwind-safe virtualization contract is x86-64 specific")
    source = tmp_path / "unwind_propagation.cpp"
    executable = tmp_path / "unwind_propagation"
    source.write_text("""
#include <stdexcept>

__attribute__((noinline)) int thrower_value(int value) {
    if (value == 35) {
        throw std::runtime_error("call escaped");
    }
    return value;
}

__attribute__((noinline)) int boundary(int value) {
    int result = thrower_value(value);
    return result + 7;
}

__attribute__((noinline)) int caller() {
    try {
        return boundary(35);
    } catch (const std::runtime_error&) {
        return 42;
    }
}

int main() { return caller(); }
""")
    result = run_command(
        ["g++", "-O2", "-fno-pie", "-no-pie", "-funwind-tables", "-o", executable, source],
        timeout=30,
    )
    expect(result.returncode == 0, "failed to compile the exception propagation fixture")

    with Binary(executable, writable=True) as binary:
        binary.analyze()
        boundary_address = next(
            int(function["addr"]) for function in binary.get_functions() if "boundary" in function.get("name", "")
        )
        original_bytes = binary.read_bytes(boundary_address, 8)
        stats = CodeVirtualizationPass(config={"probability": 1.0, "max_functions": 1000, "seed": FIXTURE_SEED}).apply(
            binary
        )
        boundary_was_transformed = binary.read_bytes(boundary_address, 8) != original_bytes

    runtime_result = run_command([executable], timeout=30)
    expect(
        boundary_was_transformed and runtime_result.returncode == EXPECTED_EXIT_CODE,
        "an exception did not propagate through the virtualized native-call bridge: "
        f"{boundary_address=:#x}, {boundary_was_transformed=}, {runtime_result.returncode=}, {stats=}",
    )


def test_code_virtualization_dynamic_elf_preserves_cpp_catch_after_virtualization(tmp_path: Path) -> None:
    """A dynamic ELF keeps its C++ catch path after VM metadata injection."""
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("the unwind-safe virtualization contract is x86-64 specific")
    source = tmp_path / "dynamic_exception.cpp"
    executable = tmp_path / "dynamic_exception"
    source.write_text("""
#include <stdexcept>

__attribute__((noinline)) int checked(int value) {
    if (value < 0) {
        throw std::runtime_error("negative");
    }
    return value + 1;
}

int main(int argc, char**) {
    try {
        return checked(argc > 1 ? -11 : 1);
    } catch (const std::runtime_error&) {
        return 99;
    }
}
""")
    result = run_command(["g++", "-O0", "-fno-pie", "-no-pie", "-o", executable, source], timeout=30)
    expect(result.returncode == 0, "failed to compile the dynamic C++ unwinding fixture")

    with Binary(executable, writable=True) as binary:
        binary.analyze()
        main_function = next(function for function in binary.get_functions() if function.get("name") == "main")
        main_address = int(main_function["addr"])
        main_size = int(main_function["size"])
        original_main_bytes = binary.read_bytes(main_address, main_size)
        stats = CodeVirtualizationPass(
            config={
                "probability": 1.0,
                "max_functions": 1000,
                "reject_partial_virtualization": False,
                "seed": FIXTURE_SEED,
            }
        ).apply(binary)
        main_was_transformed = binary.read_bytes(main_address, main_size) != original_main_bytes

    runtime_result = run_command([executable, "throw"], timeout=30)
    expect(
        main_was_transformed and runtime_result.returncode == EXPECTED_CATCH_RETURN_CODE,
        "a dynamic ELF lost its C++ catch path after VM metadata injection: "
        f"{main_address=:#x}, {main_was_transformed=}, {runtime_result.returncode=}, {stats=}",
    )


def test_code_virtualization_stack_guarded_cleanup_preserves_caller_catch(tmp_path: Path) -> None:
    """A stack-guarded caller keeps native cleanup-only propagation intact."""
    if platform.system().lower() != "linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("the stack-guarded ELF regression is Linux x86-64 specific")
    source = tmp_path / "stack_guarded_cleanup.cpp"
    executable = tmp_path / "stack_guarded_cleanup"
    source.write_text(
        """
#include <stdexcept>

static int recurse(int value) {
    if (value <= 1) return value;
    return recurse(value - 1) + recurse(value - 2);
}

__attribute__((noinline)) static int checked(int value) {
    if (value < 0) throw std::runtime_error("negative");
    return value * 3 + recurse(value % 5);
}

int main(int argc, char**) {
    int values[] = {1, 4, 7};
    try {
        int input = argc > 1 ? -11 : 0;
        int total = checked(input);
        for (int value : values) total += checked(value);
        return total & 0x7f;
    } catch (const std::exception&) {
        return 99;
    }
}
""",
        encoding="utf-8",
    )
    result = run_command(
        ["g++", "-O0", "-g", "-fstack-protector-strong", "-fno-pie", "-no-pie", "-o", executable, source],
        timeout=30,
    )
    expect(result.returncode == 0, "failed to compile the stack-guarded cleanup fixture")

    original_result = run_command([executable, "throw"], timeout=30)
    with Binary(executable, writable=True) as binary:
        binary.analyze()
        stats = CodeVirtualizationPass(config={"probability": 1.0, "seed": FIXTURE_SEED}).apply(binary)

    transformed_result = run_command([executable, "throw"], timeout=30)
    expect(
        original_result.returncode == EXPECTED_CATCH_RETURN_CODE
        and transformed_result.returncode == EXPECTED_CATCH_RETURN_CODE,
        "stack-guarded cleanup propagation changed after virtualization: "
        f"{original_result.returncode=}, {transformed_result.returncode=}, {stats=}",
    )
