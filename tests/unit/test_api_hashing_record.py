"""Regression: APIHashingPass must record the real cave bytes and the
patched call sites, never fabricate.

Pre-fix the mutation record used ``original_bytes=b"\\x00"*stub_size``
(the real pre-write cave bytes were never read) and omitted the patched
call sites entirely, so a record-based diff/restore was wrong and
incomplete (same family as the constant_unfolding / code_virtualization
"never fabricate the original" fixes). The fix reads the real cave
bytes (skipping the import if unreadable) and records every patched
call site in metadata. Real in-memory double, no mocks.

The cave here is a NOP (0x90) run, so a faithful original is
b"\\x90"*10 — distinguishable from the pre-fix fabricated b"\\x00"*10.
"""

from __future__ import annotations

from r2morph.mutations.api_hashing import APIHashingPass
from tests._doubles.in_memory_api_hashing_binary import InMemoryAPIHashingBinary
from tests.utils.assertions import expect

BASE = 0x1000
STUB_SIZE = 10
CALL_SITE = 0x1000
PLT = 0x2000

# [0x1000..0x1005) call e8 00000000 ; [0x1005..0x1040) 0xCC filler (non-cave)
# [0x1040..0x1080) 0x90 NOP run -> the cave CaveFinder will pick
_BUF = bytearray(128)
_BUF[0:5] = b"\xe8\x00\x00\x00\x00"
_BUF[5:0x40] = b"\xcc" * (0x40 - 5)
_BUF[0x40:0x80] = b"\x90" * 0x40

SECTION = {"name": ".text", "vaddr": BASE, "vsize": 128, "perm": "r-x"}
IMPORTS = [{"name": "MyApi", "plt": PLT, "type": "FUNC", "libname": "lib"}]
XREFS = [{"from": CALL_SITE}]


def _run() -> APIHashingPass:
    binary = InMemoryAPIHashingBinary(
        base_addr=BASE,
        contents=bytes(_BUF),
        section=SECTION,
        imports=IMPORTS,
        xrefs=XREFS,
    )
    p = APIHashingPass({"api_list": ["MyApi"]})
    p.apply(binary)
    return p


def test_records_real_cave_bytes_not_fabricated_zeros() -> None:
    recs = _run().get_records()
    expect(len(recs) == 1)
    rec = recs[0]
    expect(rec.original_bytes == "90" * STUB_SIZE)
    expect(rec.original_bytes != "00" * STUB_SIZE)


def test_records_patched_call_sites_in_metadata() -> None:
    rec = _run().get_records()[0]
    sites = rec.metadata.get("patched_call_sites")
    expect(sites and len(sites) == 1)
    expect(sites[0]["address"] == hex(CALL_SITE))
    expect(sites[0]["original_bytes"] == "e800000000")
    expect(sites[0]["patched_bytes"].startswith("e8"))


def test_restores_stub_and_reports_missing_call_sites(caplog) -> None:
    binary = InMemoryAPIHashingBinary(
        base_addr=BASE,
        contents=bytes(_BUF),
        section=SECTION,
        imports=IMPORTS,
        xrefs=[],
    )

    result = APIHashingPass({"api_list": ["MyApi"]}).apply(binary)

    expect(result["imports_hashed"] == 0)
    expect(result["imports_skipped"] == 1)
    expect(binary.read_bytes(BASE + 0x40, STUB_SIZE) == b"\x90" * STUB_SIZE)
    expect("'xref_count': 0" in caplog.text)


def test_reports_xref_lookup_failure_without_exception_text(caplog) -> None:
    binary = InMemoryAPIHashingBinary(
        base_addr=BASE,
        contents=bytes(_BUF),
        section=SECTION,
        imports=IMPORTS,
        xrefs=XREFS,
    )
    original_r2 = binary.r2

    class FailingXrefR2:
        def cmd(self, command: str) -> str:
            return original_r2.cmd(command)

        def cmdj(self, command: str):
            if command.startswith("axtj"):
                raise RuntimeError("Bearer secret-token")
            return original_r2.cmdj(command)

    binary.r2 = FailingXrefR2()
    result = APIHashingPass({"api_list": ["MyApi"]}).apply(binary)

    expect(result["imports_hashed"] == 0)
    expect(result["imports_skipped"] == 1)
    expect("'xref_lookup': 'failed'" in caplog.text)
    expect("'xref_error_type': 'RuntimeError'" in caplog.text)
    expect("secret-token" not in caplog.text)


def test_reports_unsupported_call_opcode_without_logging_instruction_bytes(caplog) -> None:
    binary = InMemoryAPIHashingBinary(
        base_addr=BASE,
        contents=bytes(_BUF),
        section=SECTION,
        imports=IMPORTS,
        xrefs=XREFS,
    )
    binary.write_bytes(CALL_SITE, b"\xff\x25\x00\x00\x00\x00")

    result = APIHashingPass({"api_list": ["MyApi"]}).apply(binary)

    expect(result["imports_skipped"] == 1)
    expect("'xref_count': 1" in caplog.text)
    expect("'unsupported_opcode': 1" in caplog.text)
    expect("'unsupported_first_bytes': {'ff': 1}" in caplog.text)
    expect("ff2500000000" not in caplog.text)


def test_patches_six_byte_indirect_iat_call_and_preserves_instruction_size() -> None:
    binary = InMemoryAPIHashingBinary(
        base_addr=BASE,
        contents=bytes(_BUF),
        section=SECTION,
        imports=IMPORTS,
        xrefs=XREFS,
    )
    original_call = b"\xff\x15\x00\x00\x00\x00"
    binary.write_bytes(CALL_SITE, original_call)
    api_hashing = APIHashingPass({"api_list": ["MyApi"]})

    result = api_hashing.apply(binary)

    expect(result["imports_hashed"] == 1)
    patched_call = binary.read_bytes(CALL_SITE, 6)
    expect(len(patched_call) == len(original_call))
    expect(patched_call[:1] == b"\xe8")
    expect(int.from_bytes(patched_call[1:5], "little", signed=True) == BASE + 0x40 - (CALL_SITE + 5))
    expect(patched_call[-1:] == b"\x90")
    sites = api_hashing.get_records()[0].metadata["patched_call_sites"]
    expect(sites[0]["original_bytes"] == original_call.hex())
    expect(sites[0]["patched_bytes"] == patched_call.hex())
