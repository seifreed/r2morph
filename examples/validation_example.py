#!/usr/bin/env python3
"""
Validation example for r2morph.

This example demonstrates validation capabilities:
1. Structural validation (binary integrity)
2. Runtime validation (behavior comparison)
3. Semantic validation (equivalence checking)
4. Custom validation configurations

Usage:
    python validation_example.py original.bin mutated.bin
"""

import sys
from pathlib import Path

from r2morph import EngineRunOptions, __version__
from r2morph.core.engine import MorphEngine
from r2morph.validation import BinaryValidator

_EXPECTED_LEN_SYS_ARGV_2 = 2
_EXPECTED_LEN_SYS_ARGV_2_2 = 2


def demo_structural_validation(original_path: Path, mutated_path: Path):
    """Example: Structural validation."""
    print("\n" + "=" * 60)
    print("Demo 1: Structural Validation")
    print("=" * 60)

    print("\nStructural validation checks:")
    print("  - Section headers valid")
    print("  - Entry points accessible")
    print("  - Import tables valid")
    print("  - Relocations resolvable")
    print()

    with MorphEngine() as engine:
        engine.load_binary(original_path).analyze()

        # Run mutations
        engine.add_mutation("nop")
        engine.add_mutation("substitute")

        result = engine.run(EngineRunOptions(validation_mode="structural"))

        print(f"Structural validation result: {result['validation']['all_passed']}")
        print(f"  Passes run: {result['passes_run']}")

        # Detailed validation info
        report = engine.build_report(result)
        validation = report["validation"]

        print(f"  Per-pass checks: {len(validation['passes'])}")
        print(f"  Issues found: {validation['total_issues']}")


def demo_runtime_validation(original_path: Path, mutated_path: Path):
    """Example: Runtime validation."""
    print("\n" + "=" * 60)
    print("Demo 2: Runtime Validation")
    print("=" * 60)

    print("\nRuntime validation compares:")
    print("  - Exit codes")
    print("  - Standard output")
    print("  - Standard error")
    print("  - File outputs (optional)")
    print()

    validator = BinaryValidator(timeout=10)
    validator.add_test_case(description="Default invocation")

    with MorphEngine() as engine:
        engine.load_binary(original_path).analyze()
        engine.add_mutation("nop")
        result = engine.run(
            EngineRunOptions(
                validation_mode="runtime",
                runtime_validator=validator,
            )
        )

        runtime = result["validation"]["runtime"]
        print(f"Runtime comparison: {runtime['status']}")
        print(f"  Checks performed: {runtime['checks_performed']}")
        if runtime["errors"]:
            print(f"  Errors: {runtime['errors']}")
        if mutated_path is not None and mutated_path != original_path:
            engine.save(mutated_path)
            print(f"  Candidate saved: {mutated_path}")


def demo_semantic_validation(original_path: Path, mutated_path: Path):
    """Example: Semantic validation."""
    print("\n" + "=" * 60)
    print("Demo 3: Semantic Validation (Experimental)")
    print("=" * 60)

    print("\nSemantic validation uses:")
    print("  - Symbolic execution")
    print("  - Bounded-step verification")
    print("  - Observable comparison")
    print()

    with MorphEngine() as engine:
        engine.load_binary(original_path).analyze()
        engine.add_mutation("nop")

        # Semantic validation is experimental
        # result = engine.run(EngineRunOptions(validation_mode="symbolic"))
        print("Note: Semantic validation requires symbolic execution support.")
        print("      Use --allow-limited-symbolic for partial support.")


def demo_binary_validator():
    """Example: Using BinaryValidator directly."""
    print("\n" + "=" * 60)
    print("Demo 4: Low-Level BinaryValidator")
    print("=" * 60)

    print("\nBinaryValidator provides direct validation:")
    print()

    validator = BinaryValidator(timeout=10)
    validator.add_test_case(description="Default invocation")
    print("Configured runtime validator:")
    print(f"  Timeout: {validator.timeout} seconds")
    print(f"  Test cases: {len(validator.test_cases)}")


def demo_validation_report(original_path: Path):
    """Example: Generating validation reports."""
    print("\n" + "=" * 60)
    print("Demo 5: Validation Reports")
    print("=" * 60)

    with MorphEngine() as engine:
        engine.load_binary(original_path).analyze()
        engine.add_mutation("nop")

        result = engine.run(
            EngineRunOptions(
                validation_mode="structural",
                rollback_policy="skip-invalid-pass",
            )
        )

        # Generate detailed report
        report = engine.build_report(result)

        # Extract validation section
        validation = report["validation"]

        print("\nValidation Report Structure:")
        print("  structural: Binary structure checks")
        print("  runtime: Runtime comparison results")
        print("  symbolic: Symbolic validation results")
        print()

        # Show structural details
        print("Validation summary:")
        print(f"  Passed: {validation['all_passed']}")
        print(f"  Per-pass checks: {len(validation['passes'])}")
        print(f"  Issues: {validation['total_issues']}")


def main():
    if len(sys.argv) < _EXPECTED_LEN_SYS_ARGV_2:
        print(f"Usage: {sys.argv[0]} <input.bin> [mutated.bin]")
        print()
        print("Demonstrates validation capabilities:")
        print("  1. Structural validation")
        print("  2. Runtime validation")
        print("  3. Semantic validation")
        print("  4. BinaryValidator configuration")
        print("  5. Validation reports")
        sys.exit(1)

    original_path = Path(sys.argv[1])
    mutated_path = Path(sys.argv[2]) if len(sys.argv) > _EXPECTED_LEN_SYS_ARGV_2_2 else None

    if not original_path.exists():
        print(f"Error: Input file not found: {original_path}")
        sys.exit(1)

    print(f"r2morph {__version__} - Validation Example")
    print("=" * 60)

    demo_structural_validation(original_path, mutated_path or original_path)
    demo_runtime_validation(original_path, mutated_path)
    demo_semantic_validation(original_path, mutated_path or original_path)
    demo_binary_validator()
    demo_validation_report(original_path)

    print("\n" + "=" * 60)
    print("Validation demos completed!")


if __name__ == "__main__":
    main()
