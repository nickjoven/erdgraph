"""Signature and sweep behaviour on a hand-built in-memory image (no game binary needed)."""
from pathlib import Path

from erdgraph import analysis, sig
from erdgraph.image import Image, Section

BASE = 0x140000000


def make_image(code: bytes, data: bytes = b"") -> Image:
    text = Section(".text", BASE + 0x1000, len(code), code, True)
    rdata = Section(".rdata", BASE + 0x10000, max(len(data), 16), data.ljust(16, b"\0"), False)
    return Image(path=Path("synthetic"), base=BASE, sections=[text, rdata], blake3="0" * 64,
                 pdb_guid=None, pdb_path=None)


# f1: lea rcx,[rip+X]; call rel32; ret     f2: same shape, different operands     f3: unique prologue
F1 = bytes.fromhex("488d0d00f00000" "e800000000" "c3")
F2 = bytes.fromhex("488d0d10f00000" "e810000000" "c3")
F3 = bytes.fromhex("4883ec28" "48c7442420feffffff" "4883c428" "c3")


def test_signature_wildcards_relative_operands():
    img = make_image(F1 + b"\xcc" * 3 + F3)
    s = sig._masked(img, BASE + 0x1000, 13)
    assert sig.to_text(s) == "48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? C3"


def test_signature_not_unique_when_shapes_repeat():
    img = make_image(F1 + F2 + F3)
    assert sig.make(img, BASE + 0x1000, max_bytes=13)["unique"] is False
    f3 = BASE + 0x1000 + len(F1) + len(F2)
    r = sig.make(img, f3, min_bytes=8)
    assert r["unique"] and sig.scan(img, r["signature"]) == [f3]


def test_sweep_resolves_rip_and_calls():
    img = make_image(F1)
    start = BASE + 0x1000
    refs = list(analysis.sweep(img, [(start, start + len(F1), None)]))
    lea_dst = start + 7 + 0xF000
    call_dst = start + 12
    assert (start, start, lea_dst, "lea") in refs
    assert (start + 7, start, call_dst, "call") in refs


def test_strings_ascii_and_wide():
    data = b"\0Hello world\0\0" + "WideText".encode("utf-16-le") + b"\0\0"
    data = data.ljust(64, b"\0")
    img = make_image(b"\xc3", data)
    found = {(enc, t) for _, enc, t in analysis.strings(img)}
    assert ("a", "Hello world") in found
    assert ("w", "WideText") in found
