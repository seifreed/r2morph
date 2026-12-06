"""Exact format/architecture support contract for control-flow flattening."""

from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from tests.utils.assertions import expect


def test_control_flow_flattening_support_matches_matrix_cells() -> None:
    support = ControlFlowFlatteningPass().get_support()

    expect(support.supports("ELF", "x86_64"))
    expect(support.supports("ELF", "x86"))
    expect(support.supports("PE", "x86_64"))
    expect(support.supports("PE", "x86"))
    expect(support.supports("Mach-O", "x86_64"))
    expect(not support.supports("Mach-O", "x86"))
