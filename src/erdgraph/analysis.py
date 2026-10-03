"""Linear sweep of exception-table functions: call/jump edges, RIP-relative refs, strings."""
from __future__ import annotations

import re
import struct
from collections.abc import Iterator

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

from .image import Image

_RIP = re.compile(r"\[rip ([+-]) (0x[0-9a-f]+|\d+)\]")
_WRITE_MN = {"mov", "movss", "movsd", "movaps", "movups", "movdqa", "movdqu", "movq", "movd",
             "inc", "dec", "add", "sub", "and", "or", "xor", "xchg", "lock"}
_ASCII = re.compile(rb"[\x20-\x7e\t\r\n]{5,}\x00")
_WIDE = re.compile(rb"(?:[\x20-\x7e\t\r\n]\x00){4,}\x00\x00")


def root_of(func: tuple[int, int, int | None]) -> int:
    return func[2] if func[2] is not None else func[0]


def sweep(img: Image, funcs: list[tuple[int, int, int | None]]) -> Iterator[tuple[int, int, int, str]]:
    """Yield (insn_va, func_root_va, dst_va, kind) for every reference.

    kind: call | jmp | call_ind | jmp_ind | lea | read | write
    """
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    for f in funcs:
        start, end, _ = f
        root = root_of(f)
        try:
            code = img.read(start, end - start)
        except ValueError:
            continue
        for a, sz, mn, op in md.disasm_lite(code, start):
            if "rip" in op:
                m = _RIP.search(op)
                if not m:
                    continue
                d = int(m.group(2), 0)
                dst = a + sz + (d if m.group(1) == "+" else -d)
                if mn in ("call", "jmp"):
                    kind = mn + "_ind"
                elif mn == "lea":
                    kind = "lea"
                elif mn in _WRITE_MN and op.find("[rip") < op.find(","):
                    kind = "write"
                else:
                    kind = "read"
                yield a, root, dst, kind
            elif (mn == "call" or mn == "jmp") and op.startswith("0x"):
                dst = int(op, 16)
                if mn == "jmp" and start <= dst < end:
                    continue  # intra-function branch
                yield a, root, dst, mn


def strings(img: Image) -> Iterator[tuple[int, str, str]]:
    """(va, enc, text) for NUL-terminated ASCII and UTF-16LE strings in data sections."""
    for s in img.sections:
        if s.executable or s.name in (".pdata", ".reloc", ".rsrc"):
            continue
        for m in _ASCII.finditer(s.raw):
            yield s.va + m.start(), "a", m.group()[:-1].decode("ascii")
        for m in _WIDE.finditer(s.raw):
            if m.start() % 2:
                continue
            yield s.va + m.start(), "w", m.group()[:-2].decode("utf-16-le")


def data_pointers(img: Image) -> Iterator[tuple[int, int, int, str]]:
    """(site_va, 0, target_va, 'ptr') for relocated pointers in data that point into code."""
    for site in img.relocations():
        sec = img.section_of(site)
        if sec is None or sec.executable:
            continue
        try:
            t = img.u64(site)
        except (ValueError, struct.error):
            continue
        if img.is_code(t):
            yield site, 0, t, "ptr"


_TERMINAL = {"ret", "int3", "ud2", "jmp"}


def leaf_end(img: Image, va: int, limit: int = 4096) -> int | None:
    """End of a function without unwind data: decode forward, follow forward branches,
    stop at a terminal instruction no pending branch jumps past."""
    sec = img.section_of(va)
    if sec is None or not sec.executable:
        return None
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    code = img.read(va, min(limit, sec.end - va))
    reach = va
    end = None
    for a, sz, mn, op in md.disasm_lite(code, va):
        nxt = a + sz
        if mn.startswith("j") and op.startswith("0x"):
            t = int(op, 16)
            if va <= t < va + limit:
                reach = max(reach, t)
        if mn in _TERMINAL and nxt > reach:
            end = nxt
            break
    return end


def leaf_functions(img: Image, call_targets: set[int], covered) -> list[tuple[int, int, None]]:
    out = []
    for t in sorted(call_targets):
        if covered(t) or not img.is_code(t):
            continue
        e = leaf_end(img, t)
        if e:
            out.append((t, e, None))
    return out
