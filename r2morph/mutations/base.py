"""
Base class for mutation passes.
"""

from __future__ import annotations

import logging
import re
import time
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from itertools import zip_longest
from typing import Any, NotRequired, TypedDict, Unpack

import r2morph.core.randomness as random

# Mutation passes accept any object satisfying BinaryAccessProtocol.
# We use Any at runtime to avoid circular imports; the protocol is
# enforced structurally via the methods called on binary.

logger = logging.getLogger(__name__)


class MutationRollbackError(RuntimeError):
    """Fatal mutation failure when an in-progress write cannot be restored."""

    must_abort_pipeline = True


_DISASSEMBLY_PREFIXES = frozenset({"lock", "rep", "repe", "repz", "repne", "repnz"})
_HEX_TOKEN = re.compile(r"^(?:0x)?[0-9a-f]+$", re.IGNORECASE)


def _disassembly_mnemonics(*disassemblies: str) -> list[str]:
    """Extract stable instruction names from recorded disassembly text."""
    mnemonics: set[str] = set()
    for disassembly in disassemblies:
        for line in disassembly.splitlines():
            tokens = line.strip().replace(";", " ").split()
            while tokens and (_HEX_TOKEN.fullmatch(tokens[0]) or tokens[0].rstrip(":").isdigit()):
                tokens.pop(0)
            if tokens and tokens[0].lower() in _DISASSEMBLY_PREFIXES:
                tokens.pop(0)
            if tokens:
                mnemonics.add(tokens[0].lower())
    return sorted(mnemonics)


@dataclass(frozen=True)
class PassSupport:
    """Machine-readable support declaration for a mutation pass.

    ``stability`` describes the official Linux ELF x86-64 target. The target
    list only declares where a pass has an implementation; platform-specific
    maturity claims remain in the support matrix.
    """

    formats: tuple[str, ...]
    architectures: tuple[str, ...]
    validators: tuple[str, ...]
    stability: str
    notes: tuple[str, ...] = ()
    validator_capabilities: dict[str, Any] = field(default_factory=dict)
    target_cells: tuple[tuple[str, str], ...] | None = None

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        if self.target_cells is None:
            result.pop("target_cells")
        return result

    def supports(self, binary_format: str, architecture: str) -> bool:
        if self.target_cells is not None:
            return (binary_format, architecture) in self.target_cells
        return binary_format in self.formats and architecture in self.architectures


class PassSupportArgs(TypedDict):
    formats: tuple[str, ...]
    architectures: tuple[str, ...]
    validators: tuple[str, ...]
    stability: str
    notes: NotRequired[tuple[str, ...]]
    validator_capabilities: NotRequired[dict[str, Any]]
    target_cells: NotRequired[tuple[tuple[str, str], ...]]


class MutationRecordArgs(TypedDict):
    function_address: int | None
    start_address: int
    end_address: int
    original_bytes: bytes
    mutated_bytes: bytes
    original_disasm: str
    mutated_disasm: str
    mutation_kind: str
    metadata: NotRequired[dict[str, Any] | None]
    status: NotRequired[str]


@dataclass
class MutationRecord:
    """Structured record for a single applied mutation."""

    pass_name: str
    function_address: int | None
    start_address: int
    end_address: int
    original_bytes: str
    mutated_bytes: str
    original_disasm: str
    mutated_disasm: str
    mutation_kind: str
    metadata: dict[str, Any] = field(default_factory=dict)
    status: str = "applied"
    recorded_after_seconds: float | None = None
    seed: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-safe dict."""
        payload = asdict(self)

        # Safely parse hex bytes, handling invalid hex gracefully
        try:
            original = bytes.fromhex(self.original_bytes) if self.original_bytes else b""
        except ValueError:
            original = b""

        try:
            mutated = bytes.fromhex(self.mutated_bytes) if self.mutated_bytes else b""
        except ValueError:
            mutated = b""

        # original and mutated frequently differ in length (instruction
        # expansion grows, NOP removal shrinks). Plain zip() would stop at
        # the shorter sequence and silently drop every trailing
        # insertion/deletion, undercounting the diff. zip_longest with a
        # sentinel makes a byte present on only one side count as changed.
        missing = object()
        paired = list(zip_longest(original, mutated, fillvalue=missing))

        changed_offsets = [index for index, (left, right) in enumerate(paired) if left != right]
        payload["address_range"] = [self.start_address, self.end_address]
        payload["byte_diff_count"] = len(changed_offsets)
        payload["changed_byte_offsets"] = changed_offsets
        payload["byte_diffs"] = [
            {
                "offset": index,
                "original": "--" if left is missing else f"{left:02x}",
                "mutated": "--" if right is missing else f"{right:02x}",
            }
            for index, (left, right) in enumerate(paired)
            if left != right
        ]
        payload["size"] = len(mutated)
        return payload


@dataclass
class MutationResult:
    """Base result class for mutation operations."""

    success: bool = True
    mutations_applied: int = 0
    records: list[MutationRecord] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    seed: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "success": self.success,
            "mutations_applied": self.mutations_applied,
            "records": [r.to_dict() for r in self.records],
            "errors": self.errors,
            "metadata": self.metadata,
            "seed": self.seed,
        }


class MutationPass(ABC):
    """
    Abstract base class for all mutation passes.

    A mutation pass analyzes a binary and applies specific transformations
    while preserving semantic equivalence.

    Subclasses must implement the `apply()` method.

    Attributes:
        name: Name of the mutation pass
        enabled: Whether this pass is enabled
        config: Configuration dictionary for the pass
    """

    def __init__(self, name: str, config: dict[str, Any] | None = None):
        """
        Initialize a mutation pass.

        Args:
            name: Name of this pass
            config: Optional configuration dictionary
        """
        self.name = name
        self.enabled = True
        self.config = config or {}
        self._stats: dict[str, Any] = {}
        self._records: list[MutationRecord] = []
        self._validation_manager: Any | None = None
        self._session: Any | None = None
        self._rollback_policy = "skip-invalid-pass"
        self._checkpoint_per_mutation = False
        self._mutation_counter = 0
        self._run_started_at: float | None = None
        self._active_seed: int | None = None
        self._support = PassSupport(
            formats=("ELF",),
            architectures=("x86_64",),
            validators=("structural", "runtime"),
            stability="experimental",
        )

    @abstractmethod
    def apply(self, binary: Any) -> dict[str, Any]:
        """Apply mutations to the binary.

        Args:
            binary: Object satisfying BinaryAccessProtocol

        Returns:
            Dictionary with mutation statistics
        """
        pass

    def configure_for_memory_constraints(self, factor: float) -> None:
        """Adjust pass configuration for memory-efficient mode.

        Subclasses should override this to reduce their resource usage.
        The factor ranges from 0.0 (most aggressive reduction) to 1.0 (no change).

        Args:
            factor: Reduction factor (0.0-1.0)
        """
        return None

    def run(self, binary: Any) -> dict[str, Any]:
        """Run the mutation pass on a binary.

        Args:
            binary: Object satisfying BinaryAccessProtocol

        Returns:
            Dictionary with mutation results and statistics
        """
        if not self.enabled:
            logger.info(f"Pass {self.name} is disabled, skipping")
            return {"mutations_applied": 0, "skipped": True}

        logger.debug(f"Running mutation pass: {self.name}")
        self._records = []
        self._mutation_counter = 0
        self._run_started_at = time.perf_counter()

        try:
            result = self.apply(binary)
            result.setdefault("mutations", [record.to_dict() for record in self._records])
            result.setdefault("mutations_applied", len(self._records))
            self._stats = result
            return result
        except Exception as e:
            logger.error(f"Error in mutation pass {self.name}: {e}")
            raise
        finally:
            self._run_started_at = None

    def _rollback_mutation(self, binary: Any, mutation_checkpoint: Any) -> None:
        """Undo the last mutation after a failed validation.

        Restores the session checkpoint, reloads the binary, drops the pending
        record, and re-raises under the fail-fast rollback policy.
        """
        if self._session is not None:
            self._session.rollback_to(mutation_checkpoint)
        binary.reload()
        if self._records:
            self._records.pop()
        if self._rollback_policy == "fail-fast":
            raise RuntimeError("Mutation-level validation failed")

    def _rollback_uncommitted(self, binary: Any, mutation_checkpoint: Any, *, reason: str) -> None:
        """Roll back an in-progress mutation that was never recorded.

        Restores the session checkpoint and reloads the binary, then re-raises
        with ``reason`` under the fail-fast rollback policy. Unlike
        _rollback_mutation this does not drop a record, because the failure
        happens before the mutation is recorded.
        """
        if self._session is not None and mutation_checkpoint is not None:
            self._session.rollback_to(mutation_checkpoint)
        binary.reload()
        if self._rollback_policy == "fail-fast":
            raise RuntimeError(reason)

    def _validate_mutation_or_rollback(self, binary: Any, record: MutationRecord, mutation_checkpoint: Any) -> bool:
        """Validate a recorded mutation, rolling back to the checkpoint on failure.

        Returns True when the caller should skip the current mutation (continue),
        and False when the mutation is accepted or no validation manager is bound.
        """
        if self._validation_manager is None:
            return False
        outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
        if not outcome.passed and mutation_checkpoint is not None:
            self._rollback_mutation(binary, mutation_checkpoint)
            return True
        return False

    def enable(self) -> None:
        """Enable this mutation pass."""
        self.enabled = True
        logger.debug(f"Enabled pass: {self.name}")

    def disable(self) -> None:
        """Disable this mutation pass."""
        self.enabled = False
        logger.debug(f"Disabled pass: {self.name}")

    def get_stats(self) -> dict[str, Any]:
        """Get statistics from the last run."""
        return self._stats

    def set_support(self, **support: Unpack[PassSupportArgs]) -> None:
        """Declare pass support information for product reporting."""
        target_cells = support.get("target_cells")
        if target_cells is not None:
            if not target_cells or any(
                binary_format not in support["formats"] or arch not in support["architectures"]
                for binary_format, arch in target_cells
            ):
                raise ValueError(
                    "explicit target cells must be non-empty and match declared format and architecture dimensions"
                )
            if {binary_format for binary_format, _arch in target_cells} != set(support["formats"]):
                raise ValueError("formats must be the projection of explicit target cells")
            if {arch for _binary_format, arch in target_cells} != set(support["architectures"]):
                raise ValueError("architectures must be the projection of explicit target cells")
            if len(set(target_cells)) != len(target_cells):
                raise ValueError("explicit target cells must be unique")
        self._support = PassSupport(
            formats=support["formats"],
            architectures=support["architectures"],
            validators=support["validators"],
            stability=support["stability"],
            notes=support.get("notes", ()),
            validator_capabilities=support.get("validator_capabilities") or {},
            target_cells=target_cells,
        )

    def get_support(self) -> PassSupport:
        """Return support declaration for this pass."""
        return self._support

    def bind_runtime(
        self,
        *,
        validation_manager: Any | None = None,
        session: Any | None = None,
        rollback_policy: str = "skip-invalid-pass",
        checkpoint_per_mutation: bool = False,
    ) -> None:
        """Bind runtime services for a pipeline execution."""
        self._validation_manager = validation_manager
        self._session = session
        self._rollback_policy = rollback_policy
        self._checkpoint_per_mutation = checkpoint_per_mutation

    def clear_runtime(self) -> None:
        """Clear runtime services after execution."""
        self._validation_manager = None
        self._session = None
        self._rollback_policy = "skip-invalid-pass"
        self._checkpoint_per_mutation = False

    def _ensure_analyzed(self, binary: Any) -> None:
        """Analyze the binary if it has not been analyzed yet."""
        if not binary.is_analyzed():
            logger.warning("Binary not analyzed, analyzing now...")
            if "analysis_level" not in self.config:
                binary.analyze()
                return
            level = self.config["analysis_level"]
            if not isinstance(level, str) or not level:
                raise ValueError("analysis_level must be a non-empty string")
            binary.analyze(level)

    def _create_mutation_checkpoint(self, label: str, *, force: bool = False) -> str | None:
        """Create a session checkpoint when enabled or required for atomicity."""
        if not (self._session is not None and (self._checkpoint_per_mutation or force)):
            return None

        self._mutation_counter += 1
        checkpoint_name = f"{self.name.lower()}_{label}_{self._mutation_counter}"
        self._session.checkpoint(checkpoint_name, f"{self.name} mutation {self._mutation_counter}")
        return checkpoint_name

    def _record_mutation(self, **details: Unpack[MutationRecordArgs]) -> MutationRecord:
        """Append a structured mutation record to the pass."""
        metadata = dict(details.get("metadata") or {})
        metadata.setdefault(
            "affected_instruction_mnemonics",
            _disassembly_mnemonics(details["original_disasm"], details["mutated_disasm"]),
        )
        record = MutationRecord(
            pass_name=self.name,
            function_address=details["function_address"],
            start_address=details["start_address"],
            end_address=details["end_address"],
            original_bytes=details["original_bytes"].hex(),
            mutated_bytes=details["mutated_bytes"].hex(),
            original_disasm=details["original_disasm"],
            mutated_disasm=details["mutated_disasm"],
            mutation_kind=details["mutation_kind"],
            metadata=metadata,
            status=details.get("status", "applied"),
            recorded_after_seconds=(
                round(time.perf_counter() - self._run_started_at, 6) if self._run_started_at is not None else None
            ),
            seed=self._active_seed,
        )
        self._records.append(record)
        return record

    def _reset_random(self) -> int | None:
        """
        Reset the random module for deterministic pass execution when configured.

        Uses pass-specific derived seed if available (_pass_seed), falling back
        to explicit seed in config. This ensures reproducibility while maintaining
        independence between passes when using a base seed.
        """
        if self.config.get("_use_derived_seed") and self.config.get("_pass_seed") is not None:
            derived_seed = int(self.config["_pass_seed"])
            random.seed(derived_seed)
            self._active_seed = derived_seed
            logger.info("Mutation pass %s seed: %d", self.name, derived_seed)
            return derived_seed

        seed = self.config.get("seed")
        if seed is None:
            random.seed()
            generated_seed = random.getrandbits(64)
            random.seed(generated_seed)
            self._active_seed = generated_seed
            logger.info("Mutation pass %s seed: %d", self.name, generated_seed)
            return generated_seed
        random.seed(seed)
        self._active_seed = int(seed)
        logger.info("Mutation pass %s seed: %d", self.name, self._active_seed)
        return int(seed)

    def get_records(self) -> list[MutationRecord]:
        """Get mutation records from the last run."""
        return list(self._records)

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} name={self.name} enabled={self.enabled}>"
