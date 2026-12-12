from types import SimpleNamespace

from r2morph.mutations import code_virtualization
from r2morph.mutations.code_virtualization import CodeVirtualizationPass
from tests.utils.assertions import expect

_SECOND_LANDING_PAD = 2


class _Binary:
    def __init__(self) -> None:
        self.data = {0x1000: b"A", 0x2000: b"B"}

    def write_bytes(self, address: int, data: bytes) -> bool:
        self.data[address] = data
        return True

    def reload(self) -> None:
        return None


class _Session:
    def __init__(self, binary: _Binary) -> None:
        self.binary = binary
        self.snapshots: dict[str, dict[int, bytes]] = {}

    def checkpoint(self, name: str, _description: str) -> None:
        self.snapshots[name] = self.binary.data.copy()

    def rollback_to(self, name: str) -> bool:
        self.binary.data = self.snapshots[name].copy()
        return True


def test_landing_pad_batch_rolls_back_prior_entry_when_later_entry_fails(monkeypatch) -> None:
    binary = _Binary()
    mutation_pass = CodeVirtualizationPass()
    mutation_pass._session = _Session(binary)
    original = binary.data.copy()
    emitted = 0

    monkeypatch.setattr(code_virtualization, "_landing_pad_ops", lambda *_args: [{"opcode": "mov"}])
    monkeypatch.setattr(
        code_virtualization,
        "extract_region",
        lambda _ops, _rng, **kwargs: SimpleNamespace(entry_map={kwargs["entry_addresses"][0]: 0}),
    )

    def emit_region(target_binary, _func, region, _options):
        nonlocal emitted
        emitted += 1
        address = next(iter(region.entry_map))
        if emitted == _SECOND_LANDING_PAD:
            return None
        target_binary.write_bytes(address, b"mutated")
        mutation_pass._records.append(object())
        return {"instructions": 1, "bytecode": 4, "body_ranges": ()}

    monkeypatch.setattr(mutation_pass, "_emit_region", emit_region)

    result = mutation_pass._virtualize_landing_pads(
        binary,
        {"addr": 0x1000},
        [],
        (0x1000, 0x2000),
        SimpleNamespace(rng=None, use_nesting=False, unwind_frame=None, overwrite_body=False),
    )

    expect(result is None)
    expect(binary.data == original)
    expect(mutation_pass._records == [])


def test_landing_pad_batch_without_session_fails_before_writing(monkeypatch) -> None:
    binary = _Binary()
    mutation_pass = CodeVirtualizationPass()
    original = binary.data.copy()
    emitted = False

    monkeypatch.setattr(code_virtualization, "_landing_pad_ops", lambda *_args: [{"opcode": "mov"}])
    monkeypatch.setattr(
        code_virtualization,
        "extract_region",
        lambda _ops, _rng, **kwargs: SimpleNamespace(entry_map={kwargs["entry_addresses"][0]: 0}),
    )

    def emit_region(*_args):
        nonlocal emitted
        emitted = True
        return {"instructions": 1, "bytecode": 4, "body_ranges": ()}

    monkeypatch.setattr(mutation_pass, "_emit_region", emit_region)

    result = mutation_pass._virtualize_landing_pads(
        binary,
        {"addr": 0x1000},
        [],
        (0x1000, 0x2000),
        SimpleNamespace(rng=None, use_nesting=False, unwind_frame=None, overwrite_body=False),
    )

    expect(result is None)
    expect(not emitted)
    expect(binary.data == original)
