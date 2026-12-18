#!/usr/bin/env python3
"""
Mutation workflow example for r2morph.

This example demonstrates working with different mutation passes:
1. Using individual mutation passes
2. Combining passes in a pipeline
3. Controlling pass configuration
4. Checking mutation results

Usage:
    python mutation_workflow.py input.bin
"""

import sys
from pathlib import Path

from r2morph import EngineRunOptions, __version__
from r2morph.core.engine import MorphEngine
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from r2morph.mutations.nop_insertion import NopInsertionPass
from r2morph.mutations.register_substitution import RegisterSubstitutionPass

_EXPECTED_LEN_RECORDS_3 = 3
_EXPECTED_LEN_SYS_ARGV_2 = 2


def demo_individual_passes(input_path: Path):
    """Example: Using individual mutation passes."""
    print("\n" + "=" * 60)
    print("Demo 1: Individual Mutation Passes")
    print("=" * 60)

    with MorphEngine() as engine:
        engine.load_binary(input_path).analyze()

        # Demo NOP insertion only
        print("\n[NOP Insertion Pass]")
        engine.add_mutation("nop")

        result = engine.run(EngineRunOptions(validation_mode="off"))
        print(f"  Mutations: {result['total_mutations']}")

        # Get mutation details from report
        report = engine.build_report(result)
        for pass_name, pass_result in report.get("passes", {}).items():
            print(f"  Pass: {pass_name}")
            print(f"    Mutations: {pass_result.get('mutation_count', 0)}")


def demo_custom_config(input_path: Path):
    """Example: Custom pass configuration."""
    print("\n" + "=" * 60)
    print("Demo 2: Custom Pass Configuration")
    print("=" * 60)

    nop_config = {"max_nops_per_function": 5, "probability": 0.3}
    substitute_config = {"max_substitutions_per_function": 5, "probability": 0.7}
    register_config = {"max_substitutions_per_function": 5, "probability": 0.5}

    with MorphEngine() as engine:
        engine.load_binary(input_path).analyze()

        engine.add_mutation(NopInsertionPass(config=nop_config))
        engine.add_mutation(InstructionSubstitutionPass(config=substitute_config))
        engine.add_mutation(RegisterSubstitutionPass(config=register_config))

        result = engine.run(EngineRunOptions(validation_mode="structural"))
        print("\nCustom configuration applied:")
        print(f"  NOP config: max={nop_config['max_nops_per_function']}, prob={nop_config['probability']}")
        print(f"  Result: {result['total_mutations']} mutations")


def demo_aggressive_mode(input_path: Path):
    """Example: Aggressive mutation mode."""
    print("\n" + "=" * 60)
    print("Demo 3: Aggressive Mutation Mode")
    print("=" * 60)

    with MorphEngine() as engine:
        engine.load_binary(input_path).analyze()

        engine.add_mutation(NopInsertionPass(config={"max_nops_per_function": 20, "probability": 1.0}))
        engine.add_mutation(
            InstructionSubstitutionPass(config={"max_substitutions_per_function": 20, "probability": 1.0})
        )
        engine.add_mutation(RegisterSubstitutionPass(config={"max_substitutions_per_function": 20, "probability": 1.0}))

        result = engine.run(EngineRunOptions(validation_mode="structural"))

        print("\nAggressive mode:")
        print(f"  Mutations: {result['total_mutations']}")
        print(f"  Validation: {result['validation']['all_passed']}")


def demo_experimental_passes(input_path: Path):
    """Example: Experimental mutation passes."""
    print("\n" + "=" * 60)
    print("Demo 4: Experimental Passes")
    print("=" * 60)

    print("\nExperimental passes (best-effort support):")
    print("  - block: Basic block reordering")
    print("  - expand: Instruction expansion")
    print("  - cff: Control flow flattening")
    print("  - opaque: Opaque predicates")
    print("  - dead-code: Dead code injection")
    print()

    with MorphEngine() as engine:
        engine.load_binary(input_path).analyze()

        # Note: Experimental passes may not work on all binaries
        engine.add_mutation("block")  # Experimental

        try:
            result = engine.run(
                EngineRunOptions(
                    validation_mode="structural",
                    rollback_policy="skip-invalid-pass",
                )
            )
            print(f"Experimental pass result: {result['validation']['all_passed']}")
        except Exception as e:
            print(f"Experimental pass failed (expected): {e}")


def demo_mutation_records(input_path: Path):
    """Example: Accessing mutation records."""
    print("\n" + "=" * 60)
    print("Demo 5: Mutation Records")
    print("=" * 60)

    with MorphEngine() as engine:
        engine.load_binary(input_path).analyze()
        engine.add_mutation(NopInsertionPass(config={"max_nops_per_function": 1, "probability": 1.0}))

        result = engine.run(EngineRunOptions(validation_mode="off", seed=1337))

        # Access mutation records
        report = engine.build_report(result)

        print("\nMutation Records:")
        for pass_name, pass_data in report.get("passes", {}).items():
            records = pass_data.get("mutations", [])
            print(f"\n  Pass: {pass_name}")
            print(f"  Record count: {len(records)}")

            # Show first few records
            for i, record in enumerate(records[:3]):
                addr = record.get("start_address")
                desc = record.get("mutated_disasm") or record.get("original_disasm", "mutation")
                if addr is None:
                    print(f"    [{i}] {desc}")
                else:
                    print(f"    [{i}] 0x{addr:x}: {desc}")

            if len(records) > _EXPECTED_LEN_RECORDS_3:
                print(f"    ... and {len(records) - 3} more")


def main():
    if len(sys.argv) < _EXPECTED_LEN_SYS_ARGV_2:
        print(f"Usage: {sys.argv[0]} <input.bin>")
        print()
        print("Demonstrates various mutation workflows:")
        print("  1. Individual passes")
        print("  2. Custom configuration")
        print("  3. Aggressive mode")
        print("  4. Experimental passes")
        print("  5. Mutation records")
        sys.exit(1)

    input_path = Path(sys.argv[1])
    if not input_path.exists():
        print(f"Error: Input file not found: {input_path}")
        sys.exit(1)

    print(f"r2morph {__version__} - Mutation Workflow Example")
    print("=" * 60)

    demo_individual_passes(input_path)
    demo_custom_config(input_path)
    demo_aggressive_mode(input_path)
    demo_experimental_passes(input_path)
    demo_mutation_records(input_path)

    print("\n" + "=" * 60)
    print("Demos completed!")


if __name__ == "__main__":
    main()
