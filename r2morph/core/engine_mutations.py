"""Mutation helpers extracted from MorphEngine."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from importlib import import_module
from typing import TYPE_CHECKING, Any, cast

from r2morph.protocols import MutationPassProtocol

if TYPE_CHECKING:
    from r2morph.core.engine import MorphEngine

logger = logging.getLogger(__name__)

_PASS_IMPLEMENTATIONS: dict[str, tuple[str, str]] = {
    "anti-disassembly": ("r2morph.mutations.anti_disassembly", "AntiDisassemblyPass"),
    "api-hashing": ("r2morph.mutations.api_hashing", "APIHashingPass"),
    "block-reordering": ("r2morph.mutations.block_reordering", "BlockReorderingPass"),
    "code-mobility": ("r2morph.mutations.code_mobility", "CodeMobilityPass"),
    "code-virtualization": ("r2morph.mutations.code_virtualization", "CodeVirtualizationPass"),
    "constant-unfolding": ("r2morph.mutations.constant_unfolding", "ConstantUnfoldingPass"),
    "control-flow-flattening": ("r2morph.mutations.control_flow_flattening", "ControlFlowFlatteningPass"),
    "data-flow-mutation": ("r2morph.mutations.data_flow_mutation", "DataFlowMutationPass"),
    "dead-code-injection": ("r2morph.mutations.dead_code_injection", "DeadCodeInjectionPass"),
    "function-outlining": ("r2morph.mutations.function_outlining", "FunctionOutliningPass"),
    "import-obfuscation": ("r2morph.mutations.import_obfuscation", "ImportTableObfuscationPass"),
    "instruction-expansion": ("r2morph.mutations.instruction_expansion", "InstructionExpansionPass"),
    "instruction-substitution": ("r2morph.mutations.instruction_substitution", "InstructionSubstitutionPass"),
    "nop-insertion": ("r2morph.mutations.nop_insertion", "NopInsertionPass"),
    "opaque-predicates": ("r2morph.mutations.opaque_predicates", "OpaquePredicatePass"),
    "pattern-substitution": ("r2morph.mutations.pattern_substitution", "PatternSubstitutionPass"),
    "polymorphic-engine": ("r2morph.mutations.polymorphic_engine", "PolymorphicEnginePass"),
    "register-substitution": ("r2morph.mutations.register_substitution", "RegisterSubstitutionPass"),
    "self-modifying-code": ("r2morph.mutations.self_modifying_code", "SelfModifyingCodePass"),
    "short-jump-patching": ("r2morph.mutations.short_jump_patching", "ShortJumpPatchingPass"),
    "stack-strings": ("r2morph.mutations.stack_strings", "StackStringsPass"),
    "string-obfuscation": ("r2morph.mutations.string_obfuscation", "StringObfuscationPass"),
}
_PASS_ALIASES = {
    "nop": "nop-insertion",
    "substitute": "instruction-substitution",
    "register": "register-substitution",
    "expand": "instruction-expansion",
    "block": "block-reordering",
}


def mutations(engine: Any) -> Sequence[MutationPassProtocol]:
    """Return the registered mutation passes."""
    return cast("Sequence[MutationPassProtocol]", engine.pipeline.passes)


def add_mutation(engine: Any, mutation: MutationPassProtocol | str) -> MorphEngine:
    """Add a mutation pass to the pipeline."""
    if isinstance(mutation, str):
        mutation = resolve_mutation_pass(mutation)
    if engine._memory_efficient_mode:
        mutation.configure_for_memory_constraints(0.4)

    engine.pipeline.add_pass(mutation)
    logger.debug(f"Added mutation: {mutation.__class__.__name__}")
    return cast("MorphEngine", engine)


def resolve_mutation_pass(name: str) -> MutationPassProtocol:
    """Resolve a stable pass ID or public CLI alias to an instance."""
    pass_id = _PASS_ALIASES.get(name, name)
    implementation = _PASS_IMPLEMENTATIONS.get(pass_id)
    if implementation is None:
        valid_names = sorted((*_PASS_IMPLEMENTATIONS, *_PASS_ALIASES))
        raise ValueError(f"Unknown mutation pass: {name!r}. Valid names: {valid_names}")
    module_name, class_name = implementation
    pass_class = getattr(import_module(module_name), class_name)
    return cast("MutationPassProtocol", pass_class())


def remove_mutation(engine: Any, mutation_name: str) -> MorphEngine:
    """Remove a mutation pass from the pipeline by name."""
    engine.pipeline.remove_pass_by_name(mutation_name)
    logger.debug(f"Removed mutation: {mutation_name}")
    return cast("MorphEngine", engine)
