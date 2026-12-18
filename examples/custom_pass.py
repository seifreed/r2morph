#!/usr/bin/env python3
"""
Custom mutation pass example for r2morph.

This example demonstrates adapting a built-in mutation pass with a small
configuration class and adding it to an engine pipeline.

Usage:
    python custom_pass.py input.bin output.bin
"""

import sys
from dataclasses import dataclass
from pathlib import Path

from r2morph import EngineRunOptions, __version__
from r2morph.core.config import EngineConfig
from r2morph.core.engine import MorphEngine
from r2morph.mutations.nop_insertion import NopInsertionPass

_EXPECTED_LEN_SYS_ARGV_2 = 2
_EXPECTED_LEN_SYS_ARGV_2_2 = 2


@dataclass
class CustomNopConfig:
    """Configuration for custom NOP pass."""

    max_nops: int = 10
    probability: float = 0.5
    seed: int | None = None


class CustomNopPass(NopInsertionPass):
    """
    Example custom mutation pass that inserts NOP instructions.

    This reuses the built-in NOP pass and exposes a smaller example config.
    """

    def __init__(self, config: CustomNopConfig | None = None):
        """
        Initialize custom NOP pass.

        Args:
            config: Pass configuration options
        """
        selected = config or CustomNopConfig()
        super().__init__(
            config={"max_nops_per_function": selected.max_nops, "probability": selected.probability}
        )
        self.name = "custom_nop"


def demo_custom_pass(input_path: Path, output_path: Path):
    """Example: Using a custom mutation pass."""
    print("\n" + "=" * 60)
    print("Custom Mutation Pass Example")
    print("=" * 60)

    # Create configuration
    custom_config = CustomNopConfig(
        max_nops=5,
        probability=0.3,
        seed=42,  # Reproducible
    )

    print("\nConfiguration:")
    print(f"  Max NOPs: {custom_config.max_nops}")
    print(f"  Probability: {custom_config.probability}")
    print(f"  Seed: {custom_config.seed}")

    # Create pass instance
    custom_pass = CustomNopPass(config=custom_config)

    # Use with engine
    engine_config = EngineConfig.create_default()

    with MorphEngine(config=engine_config.to_dict()) as engine:
        engine.load_binary(input_path).analyze()

        # Add custom pass directly
        engine.add_mutation(custom_pass)

        result = engine.run(EngineRunOptions(validation_mode="off", seed=custom_config.seed))

        print("\nResults:")
        print(f"  Mutations: {result['total_mutations']}")

        # Show records
        for record in custom_pass._records[:3]:
            print(f"  - 0x{record.start_address:x}: {record.mutated_disasm}")

        engine.save(output_path)
        print(f"\nSaved: {output_path}")


def demo_pass_composition(input_path: Path):
    """Example: Combining custom pass with built-in passes."""
    print("\n" + "=" * 60)
    print("Pass Composition Example")
    print("=" * 60)

    custom_config = CustomNopConfig(max_nops=3, probability=0.5)
    custom_pass = CustomNopPass(config=custom_config)

    engine_config = EngineConfig.create_default()

    with MorphEngine(config=engine_config.to_dict()) as engine:
        engine.load_binary(input_path).analyze()

        # Mix custom and built-in passes
        engine.add_mutation("nop")  # Built-in NOP insertion
        engine.add_mutation(custom_pass)  # Custom pass
        engine.add_mutation("substitute")  # Built-in substitution

        result = engine.run(EngineRunOptions(validation_mode="structural"))

        print("\nComposed passes:")
        print("  Built-in: nop, substitute")
        print("  Custom: custom_nop")
        print(f"  Results: {result['total_mutations']} mutations")
        print(f"  Status: {result['validation']['all_passed']}")


def demo_pass_dependencies():
    """Example: Understanding pass dependencies."""
    print("\n" + "=" * 60)
    print("Pass Dependencies")
    print("=" * 60)

    print("""
Pass execution order matters:

    Recommended order:
    1. register       - Safe, preserves semantics
    2. substitute     - Replaces instructions
    3. nop           - Inserts at safe locations
    4. expand        - Expands instruction sequences
    5. block         - Reorders basic blocks
    6. dead-code     - Adds dead code
    7. opaque        - Adds control flow
    8. cff           - Flattens control flow

    Passes can conflict:
    - substitute after register may miss optimization opportunities
    - block after dead-code may break dead code isolation
    - cff should always be last

    Use rollback_policy to handle conflicts:
    - fail-fast: Stop on first failure
    - skip-invalid-pass: Skip failing passes
    - skip-invalid-mutation: Skip failing mutations
""")


def main():
    if len(sys.argv) < _EXPECTED_LEN_SYS_ARGV_2:
        print(f"Usage: {sys.argv[0]} <input.bin> [output.bin]")
        print()
        print("Demonstrates adapting and composing mutation passes:")
        print("  1. Configuring a built-in pass")
        print("  2. Using with MorphEngine")
        print("  3. Pass composition")
        print("  4. Pass dependencies")
        sys.exit(1)

    input_path = Path(sys.argv[1])
    output_path = Path(sys.argv[2]) if len(sys.argv) > _EXPECTED_LEN_SYS_ARGV_2_2 else input_path.with_suffix(".out")

    if not input_path.exists():
        print(f"Error: Input file not found: {input_path}")
        sys.exit(1)

    print(f"r2morph {__version__} - Custom Pass Example")
    print("=" * 60)

    demo_custom_pass(input_path, output_path)
    demo_pass_composition(input_path)
    demo_pass_dependencies()

    print("\n" + "=" * 60)
    print("Custom pass examples completed!")


if __name__ == "__main__":
    main()
