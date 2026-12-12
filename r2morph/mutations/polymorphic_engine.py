"""
Polymorphic Engine - State machine for iterative mutations.

Orchestrates multiple mutation passes in a state machine pattern,
allowing for iterative transformations that build upon each other.
Each iteration can apply different mutations based on the current state,
creating complex polymorphic variants.

The state machine approach enables:
- Multiple rounds of mutations
- State-dependent mutation selection
- Convergence detection
- Adaptive mutation strategies

Example flow:

    State 0 (INIT):
        -> Apply instruction substitution
        -> Transition to State 1

    State 1 (SUBSTITUTED):
        -> Apply dead code injection
        -> Transition to State 2

    State 2 (DEAD_CODE):
        -> Apply block reordering
        -> Transition to State 3

    State 3 (REORDERED):
        -> Apply control flow flattening
        -> Transition to State 4

    State 4 (FINAL):
        -> Validate and output

Multiple iterations with different seeds produce
different polymorphic variants while maintaining semantics.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from pathlib import Path
from stat import S_IMODE
from typing import Any

import r2morph.core.randomness as random
from r2morph.mutations.base import MutationPass, MutationRollbackError
from r2morph.mutations.polymorphic_engine_models import (
    EngineRunResult,
    EngineState,
    MutationResult,
    StateTransition,
)
from r2morph.mutations.polymorphic_engine_noop import NoOp
from r2morph.mutations.polymorphic_engine_setup import EngineSetupConfig, setup_default_engine

logger = logging.getLogger(__name__)


class _WriteJournalBinary:
    """Protocol-compatible write journal for binaries without a backing path.

    The normal ``Binary`` implementation exposes its file path, allowing the
    engine to checkpoint the complete image. This fallback keeps direct use
    with lightweight BinaryAccessProtocol implementations transactional for
    writes made through ``write_bytes``.
    """

    def __init__(self, binary: Any) -> None:
        self._binary = binary
        self._writes: list[tuple[int, bytes]] = []

    def __getattr__(self, name: str) -> Any:
        return getattr(self._binary, name)

    def write_bytes(self, address: int, data: bytes) -> bool:
        original = self._binary.read_bytes(address, len(data))
        if len(original) != len(data):
            raise RuntimeError(f"Could not checkpoint write at 0x{address:x}")
        self._writes.append((address, original))
        return bool(self._binary.write_bytes(address, data))

    def restore(self) -> None:
        failures: list[Exception] = []
        for address, original in reversed(self._writes):
            try:
                self._binary.write_bytes(address, original)
                if self._binary.read_bytes(address, len(original)) != original:
                    raise RuntimeError(f"readback mismatch at 0x{address:x}")
            except Exception as error:
                failures.append(error)
        if failures:
            raise MutationRollbackError(
                "Polymorphic engine rollback could not verify all journaled bytes"
            ) from failures[0]


def _checkpoint_file(binary: Any) -> tuple[Path, bytes, int] | None:
    """Capture the complete file image when the binary exposes a path."""
    binary_path = getattr(binary, "path", None)
    if binary_path is None:
        return None
    path = Path(binary_path)
    return path, path.read_bytes(), S_IMODE(path.stat().st_mode)


def _restore_file_checkpoint(binary: Any, checkpoint: tuple[Path, bytes, int]) -> None:
    """Restore and verify a full file image, then refresh the binary handle."""
    path, original, mode = checkpoint
    try:
        path.write_bytes(original)
        path.chmod(mode)
        if path.read_bytes() != original:
            raise MutationRollbackError("Polymorphic engine rollback could not verify the restored file")
        reload_binary = getattr(binary, "reload", None)
        if callable(reload_binary):
            reload_binary()
        if path.read_bytes() != original:
            raise MutationRollbackError("Polymorphic engine rollback changed after reloading the binary")
    except MutationRollbackError:
        raise
    except Exception as error:
        raise MutationRollbackError("Polymorphic engine rollback could not restore the full file") from error


class PolymorphicEngine:
    """
    State machine for polymorphic mutation orchestration.

    Manages state transitions and applies mutations based on current state.
    Supports multiple paths through the state machine, creating
    different mutation sequences for different variants.

    Example:
        engine = PolymorphicEngine(seed=42)
        engine.add_transition(EngineState.INIT, EngineState.SUBSTITUTED, "InstructionSubstitution")
        engine.add_transition(EngineState.SUBSTITUTED, EngineState.DEAD_CODE_INJECTED, "DeadCodeInjection")

        result = engine.run(binary)
    """

    def __init__(self, seed: int | None = None):
        """
        Initialize polymorphic engine.

        Args:
            seed: Random seed for reproducibility
        """
        self.seed = seed
        self.rng = random.Random(seed)
        self.transitions: dict[EngineState, list[StateTransition]] = {}
        self.mutations: dict[str, MutationPass] = {}
        self.current_state = EngineState.INIT
        self.max_iterations = 10
        self.convergence_check: Callable[[dict[str, Any]], bool] | None = None

    def add_mutation(self, name: str, mutation_pass: MutationPass) -> None:
        """
        Register a mutation pass with the engine.

        Args:
            name: Name to identify the mutation
            mutation_pass: The mutation pass instance
        """
        self.mutations[name] = mutation_pass

    def add_transition(
        self,
        from_state: EngineState,
        to_state: EngineState,
        mutation_name: str,
        condition: Callable[[dict[str, Any]], bool] | None = None,
        probability: float = 1.0,
    ) -> None:
        """
        Add a state transition.

        Args:
            from_state: Starting state
            to_state: Target state after mutation
            mutation_name: Name of registered mutation to apply
            condition: Optional condition function (takes stats, returns bool)
            probability: Probability of following this transition
        """
        if from_state not in self.transitions:
            self.transitions[from_state] = []

        transition = StateTransition(
            from_state=from_state,
            to_state=to_state,
            mutation_name=mutation_name,
            condition=condition,
            probability=probability,
        )
        self.transitions[from_state].append(transition)

    def set_convergence_check(self, check: Callable[[dict[str, Any]], bool]) -> None:
        """
        Set a convergence check function.

        The check function takes mutation stats and returns True
        if the engine should stop early (converged).

        Args:
            check: Function that takes stats dict and returns bool
        """
        self.convergence_check = check

    def get_available_transitions(self, state: EngineState) -> list[StateTransition]:
        """
        Get all available transitions from a state.

        Args:
            state: Current state

        Returns:
            List of valid transitions
        """
        return self.transitions.get(state, [])

    def select_transition(self, state: EngineState, stats: dict[str, Any]) -> StateTransition | None:
        """
        Select a transition based on conditions and probabilities.

        Args:
            state: Current state
            stats: Current mutation statistics

        Returns:
            Selected transition or None if no valid transitions
        """
        available = self.get_available_transitions(state)
        if not available:
            return None

        valid_transitions = []
        for trans in available:
            if trans.condition is None or trans.condition(stats):
                valid_transitions.append(trans)

        if not valid_transitions:
            return None

        self.rng.shuffle(valid_transitions)

        for trans in valid_transitions:
            if self.rng.random() <= trans.probability:
                return trans

        return None

    def run(
        self,
        binary: Any,
        initial_state: EngineState = EngineState.INIT,
        max_iterations: int | None = None,
    ) -> EngineRunResult:
        """
        Run the polymorphic engine.

        Args:
            binary: Any to mutate
            initial_state: Starting state
            max_iterations: Maximum iterations (overrides instance setting)

        Returns:
            EngineRunResult with mutation history and final stats
        """
        if max_iterations is None:
            max_iterations = self.max_iterations

        self.current_state = initial_state
        current_stats: dict[str, Any] = {}
        mutations_applied: list[MutationResult] = []
        consecutive_empty = 0
        max_consecutive_empty = 3

        for iteration in range(max_iterations):
            transition = self.select_transition(self.current_state, current_stats)

            if transition is None:
                logger.info(f"No more transitions from state {self.current_state}")
                break

            mutation_name = transition.mutation_name
            mutation = self.mutations.get(mutation_name)

            if mutation is None:
                error = f"Mutation '{mutation_name}' not registered"
                logger.error(error)
                mutations_applied.append(
                    MutationResult(
                        name=mutation_name,
                        state_before=self.current_state,
                        state_after=self.current_state,
                        success=False,
                        error=error,
                    )
                )
                break

            logger.info(f"Iteration {iteration}: Applying {mutation_name}")

            try:
                mutation_stats = mutation.run(binary)
                recorded_mutations = mutation_stats.get("mutations")
                has_recorded_mutations = isinstance(recorded_mutations, list) and bool(recorded_mutations)
                has_numeric_mutations = any(
                    isinstance(mutation_stats.get(field), int) and mutation_stats[field] > 0
                    for field in ("mutations_applied", "functions_mutated")
                )

                if not mutation_stats or (
                    isinstance(mutation_stats, dict) and not has_recorded_mutations and not has_numeric_mutations
                ):
                    consecutive_empty += 1
                    if consecutive_empty >= max_consecutive_empty:
                        logger.info(f"Stopping: {max_consecutive_empty} consecutive empty mutations")
                        break
                else:
                    consecutive_empty = 0

                current_stats.update(mutation_stats)

                mutation_result = MutationResult(
                    name=mutation_name,
                    state_before=self.current_state,
                    state_after=transition.to_state,
                    success=True,
                    stats=mutation_stats,
                    records=list(mutation.get_records()),
                )
                mutations_applied.append(mutation_result)

                self.current_state = transition.to_state

                if self.convergence_check and self.convergence_check(current_stats):
                    logger.info("Convergence check passed, stopping early")
                    break

            except Exception as e:
                logger.error(f"Error applying {mutation_name}: {e}")
                mutation_result = MutationResult(
                    name=mutation_name,
                    state_before=self.current_state,
                    state_after=self.current_state,
                    success=False,
                    error=str(e),
                )
                mutations_applied.append(mutation_result)
                break

        return EngineRunResult(
            initial_state=initial_state,
            final_state=self.current_state,
            iterations=len(mutations_applied),
            mutations_applied=mutations_applied,
            final_stats=current_stats,
            converged=self.current_state == EngineState.FINAL,
        )

    def get_state_graph(self) -> dict[EngineState, list[str]]:
        """
        Get a representation of the state graph.

        Returns:
            Dictionary mapping states to list of possible next states
        """
        graph: dict[EngineState, list[str]] = {}
        for state in EngineState:
            transitions = self.transitions.get(state, [])
            graph[state] = [f"{t.mutation_name} -> {t.to_state.name}" for t in transitions]
        return graph


class PolymorphicEnginePass(MutationPass):
    """
    Mutation pass that uses the polymorphic engine for iterative mutations.

    Provides a convenient interface to use the polymorphic engine
    as a standard mutation pass.

    Config options:
        - seed: Random seed (default: None)
        - force_different: Force substitutions to change the instruction (default: False)
        - max_iterations: Maximum iterations (default: 10)
        - enable_substitution: Enable instruction substitution (default: True)
        - enable_pattern_substitution: Enable pattern-pool substitution (default: True)
        - enable_dead_code: Enable dead code injection (default: True)
        - enable_reordering: Enable block reordering (default: True)
        - enable_flattening: Enable control flow flattening (default: True)
        - enable_virtualization: Enable code virtualization (default: False)
        - enable_string_obfuscation: Enable string obfuscation (default: True)
        - enable_mobility: Enable code mobility (default: False)
        - enable_outlining: Enable function outlining (default: False)
    """

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(name="PolymorphicEngine", config=config)

        self.seed = self.config.get("seed", None)
        self.force_different = self.config.get("force_different", False)
        self.max_iterations = self.config.get("max_iterations", 10)

        self.enable_substitution = self.config.get("enable_substitution", True)
        self.enable_pattern_substitution = self.config.get("enable_pattern_substitution", True)
        self.enable_dead_code = self.config.get("enable_dead_code", True)
        self.enable_reordering = self.config.get("enable_reordering", True)
        self.enable_flattening = self.config.get("enable_flattening", True)
        self.enable_virtualization = self.config.get("enable_virtualization", False)
        self.enable_string_obfuscation = self.config.get("enable_string_obfuscation", True)
        self.enable_mobility = self.config.get("enable_mobility", False)
        self.enable_outlining = self.config.get("enable_outlining", False)

        self.engine = PolymorphicEngine(seed=self.seed)
        self._setup_engine()

        self.set_support(
            formats=("ELF", "PE", "Mach-O"),
            architectures=("x86_64", "x86", "arm", "arm64"),
            validators=("structural", "runtime"),
            stability="experimental",
            target_cells=(
                ("ELF", "x86_64"),
                ("ELF", "x86"),
                ("ELF", "arm64"),
                ("ELF", "arm"),
                ("PE", "x86_64"),
                ("PE", "x86"),
                ("PE", "arm64"),
                ("PE", "arm"),
                ("Mach-O", "x86"),
                ("Mach-O", "x86_64"),
                ("Mach-O", "arm64"),
                ("Mach-O", "arm"),
            ),
            notes=(
                "iterative polymorphic transformations",
                "state machine driven mutations",
                "convergence detection",
                "Mach-O i386 evidence is limited to substitution-only object emulation.",
                "Mach-O ARM64 evidence is limited to a substitution-only profile on an emulated native-image fixture.",
                "PE ARM64 evidence is limited to a pattern-substitution-only profile;",
                "PE ARMNT Thumb evidence is limited to a pattern-substitution-only profile;",
                "Mach-O ARM32 evidence is limited to a pattern-substitution-only A32 object-emulation profile;",
                "ELF AArch64 evidence is limited to a pattern-substitution-only executable-emulation profile;",
                "ELF ARM32 evidence is limited to a pattern-substitution-only A32 object-emulation profile;",
                "the default multi-stage pipeline is unvalidated.",
            ),
        )

    def _setup_engine(self) -> None:
        """Setup default state transitions and register the matching
        mutation passes with the engine.

        Every transition added below references a mutation by name;
        ``PolymorphicEngine.run`` then looks the name up in
        ``engine.mutations``. Previously this method only added the
        transitions and never populated ``engine.mutations``, so
        ``run`` aborted at the first iteration with
        ``"Mutation 'InstructionSubstitution' not registered"`` and the
        whole pass returned ``mutations_applied == 0`` regardless of
        the binary. The mutation classes are imported lazily inside this
        method to keep the module's import surface narrow and avoid
        forcing every importer of ``polymorphic_engine`` to drag in the
        whole ``r2morph.mutations`` subtree.
        """
        setup_default_engine(
            self.engine,
            EngineSetupConfig(
                seed=self.seed,
                force_different=self.force_different,
                enable_substitution=self.enable_substitution,
                enable_pattern_substitution=self.enable_pattern_substitution,
                enable_dead_code=self.enable_dead_code,
                enable_reordering=self.enable_reordering,
                enable_flattening=self.enable_flattening,
                enable_virtualization=self.enable_virtualization,
                enable_string_obfuscation=self.enable_string_obfuscation,
                enable_mobility=self.enable_mobility,
                enable_outlining=self.enable_outlining,
            ),
        )

    def register_mutation(self, name: str, mutation: MutationPass) -> None:
        """
        Register a mutation with the engine.

        Args:
            name: Name to identify the mutation
            mutation: Mutation pass instance
        """
        self.engine.add_mutation(name, mutation)

    def apply(self, binary: Any) -> dict[str, Any]:
        """
        Apply polymorphic engine to binary.

        Args:
            binary: Any to mutate

        Returns:
            Statistics from engine run
        """
        self._reset_random()
        self._records.clear()
        logger.info("Starting polymorphic engine")

        checkpoint = _checkpoint_file(binary)
        journal = None if checkpoint is not None else _WriteJournalBinary(binary)
        engine_binary = binary if journal is None else journal

        try:
            return self._apply_engine(engine_binary)
        except BaseException as error:
            try:
                if checkpoint is not None:
                    _restore_file_checkpoint(binary, checkpoint)
                elif journal is not None:
                    journal.restore()
            except MutationRollbackError as rollback_error:
                raise rollback_error from error
            raise

    def _apply_engine(self, binary: Any) -> dict[str, Any]:
        """Run the composed stages and build pass-level statistics."""

        result = self.engine.run(binary, max_iterations=self.max_iterations)

        failed_transitions = [mutation for mutation in result.mutations_applied if not mutation.success]
        if failed_transitions:
            failure = failed_transitions[0]
            raise RuntimeError(f"Polymorphic transition {failure.name!r} failed: {failure.error or 'unknown error'}")

        seen_records: set[int] = set()
        for mutation_result in result.mutations_applied:
            for record in mutation_result.records:
                record_id = id(record)
                if record_id not in seen_records:
                    self._records.append(record)
                    seen_records.add(record_id)

        mutations_by_name: dict[str, list[MutationResult]] = {}
        for m in result.mutations_applied:
            if m.name not in mutations_by_name:
                mutations_by_name[m.name] = []
            mutations_by_name[m.name].append(m)

        stats = {
            "initial_state": result.initial_state.name,
            "final_state": result.final_state.name,
            "iterations": result.iterations,
            "converged": result.converged,
        }

        for name, mutations in mutations_by_name.items():
            stats[f"{name}_count"] = len(mutations)

        stats.update(result.final_stats)
        actual_mutation_count = len(self._records)
        failed_transition_count = sum(1 for mutation in result.mutations_applied if not mutation.success)
        stats.update(
            {
                "transitions_applied": result.iterations,
                "mutations_applied": actual_mutation_count,
                "successful_mutations": actual_mutation_count,
                "failed_mutations": failed_transition_count,
            }
        )

        logger.info(
            f"Polymorphic engine completed: {stats['successful_mutations']}/{stats['mutations_applied']} "
            f"mutations in {result.iterations} iterations"
        )

        return stats


__all__ = ["NoOp", "PolymorphicEngine", "PolymorphicEnginePass"]
