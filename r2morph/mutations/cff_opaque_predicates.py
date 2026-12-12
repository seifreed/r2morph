"""x86/ARM opaque-predicate instruction-sequence generator.

Pure sequence builders with no pass state, consumed only by
add_opaque_predicate in control_flow_flattening_strategies within the
mutations/ layer. Plain collaborator (no protocol) per the ValidationManager
decomposition precedent — a protocol would be premature abstraction for
an internal-only seam.
"""

from __future__ import annotations

_BITS_32 = 32
_BITS_64 = 64


class OpaquePredicateGenerator:
    """Builds register-preserving opaque-predicate instruction sequences."""

    @staticmethod
    def get_x86(bits: int) -> list[list[str]]:
        """
        Get x86 opaque predicate instruction sequences.

        Each sequence is designed to:
        1. Preserve all register values (push/pop)
        2. Set flags in a predictable way that's hard to analyze statically
        3. Be small enough to fit in slack space

        Args:
            bits: 32 or 64 bit mode

        Returns:
            List of instruction sequences
        """
        del bits
        # Existing templates clobber status flags, registers, or stack/red-zone
        # memory. Do not generate any until an instruction-level equivalence
        # proof can certify every live state component at the insertion site.
        return []

    @staticmethod
    def get_arm(bits: int) -> list[list[str]]:
        """
        Get ARM opaque predicate instruction sequences.

        Args:
            bits: 32 or 64 bit mode

        Returns:
            List of instruction sequences
        """
        del bits
        # These templates alter both a general register and condition flags.
        # Fail closed until liveness and state equivalence are proven.
        return []
