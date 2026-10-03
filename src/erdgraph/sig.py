"""AOB signatures: wildcard relocatable operands, grow until unique in code sections."""
from __future__ import annotations

import re

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

from .image import Image


def _masked(img: Image, va: int, max_bytes: int) -> list[int | None]:
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    out: list[int | None] = []
    code = img.read(va, max_bytes + 16)
    for insn in md.disasm(code, va):
        b: list[int | None] = list(insn.bytes)
        rel = insn.mnemonic.startswith(("call", "j", "loop")) and insn.imm_size == 4
        if insn.disp_size == 4 and "rip" in insn.op_str:
            for k in range(insn.disp_offset, insn.disp_offset + 4):
                b[k] = None
        if rel:
            for k in range(insn.imm_offset, insn.imm_offset + 4):
                b[k] = None
        out.extend(b)
        if len(out) >= max_bytes or insn.mnemonic in ("ret", "int3"):
            break
    return out[:max_bytes]


def to_text(pat: list[int | None]) -> str:
    return " ".join("??" if x is None else f"{x:02X}" for x in pat)


def parse(text: str) -> list[int | None]:
    return [None if t in ("?", "??") else int(t, 16) for t in text.split()]


def _regex(pat: list[int | None]) -> re.Pattern:
    return re.compile(b"".join(b"." if x is None else re.escape(bytes([x])) for x in pat), re.DOTALL)


def scan(img: Image, text: str, limit: int = 16) -> list[int]:
    pat = parse(text)
    rx = _regex(pat)
    hits: list[int] = []
    for s in img.code_sections():
        for m in rx.finditer(s.raw):
            hits.append(s.va + m.start())
            if len(hits) >= limit:
                return hits
    return hits


def make(img: Image, va: int, min_bytes: int = 12, max_bytes: int = 96) -> dict:
    """Shortest prefix (>= min_bytes, on whole bytes) that matches exactly once."""
    pat = _masked(img, va, max_bytes)
    n = min(min_bytes, len(pat))
    while n <= len(pat):
        text = to_text(pat[:n])
        hits = scan(img, text, limit=2)
        if hits == [va]:
            return {"va": hex(va), "signature": text, "length": n, "unique": True}
        n += 4
    return {"va": hex(va), "signature": to_text(pat), "length": len(pat), "unique": False}
