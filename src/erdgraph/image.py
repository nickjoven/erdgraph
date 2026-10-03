"""Read-only view of a PE64 image: sections, exception-table functions, exports.

Everything is addressed by virtual address (VA). The image is loaded once into
memory; nothing here ever writes to the source file.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path

import blake3
import pefile

IMAGE_SCN_MEM_EXECUTE = 0x20000000
UNW_FLAG_CHAININFO = 0x4


@dataclass(frozen=True)
class Section:
    name: str
    va: int
    vsize: int
    raw: bytes  # raw bytes, zero-padded to vsize where the file is shorter
    executable: bool

    @property
    def end(self) -> int:
        return self.va + self.vsize

    def contains(self, va: int) -> bool:
        return self.va <= va < self.end


@dataclass
class Image:
    path: Path
    base: int
    sections: list[Section]
    blake3: str
    pdb_guid: str | None
    pdb_path: str | None
    exports: list[tuple[int, str]] = field(default_factory=list)
    imports: list[tuple[int, str, str]] = field(default_factory=list)  # (iat va, dll, name)
    _pe: pefile.PE | None = None

    # ---- address helpers -------------------------------------------------
    def section_of(self, va: int) -> Section | None:
        for s in self.sections:
            if s.contains(va):
                return s
        return None

    def is_code(self, va: int) -> bool:
        s = self.section_of(va)
        return bool(s and s.executable)

    def read(self, va: int, n: int) -> bytes:
        s = self.section_of(va)
        if s is None:
            raise ValueError(f"{va:#x} is not mapped")
        off = va - s.va
        return s.raw[off : off + n]

    def u32(self, va: int) -> int:
        return struct.unpack_from("<I", self.read(va, 4))[0]

    def u64(self, va: int) -> int:
        return struct.unpack_from("<Q", self.read(va, 8))[0]

    def rva(self, va: int) -> int:
        return va - self.base

    def va(self, rva: int) -> int:
        return rva + self.base

    def code_sections(self) -> list[Section]:
        return [s for s in self.sections if s.executable]

    # ---- base relocations ----------------------------------------------
    def relocations(self) -> list[int]:
        """VAs of every IMAGE_REL_BASED_DIR64 fixup, i.e. every absolute pointer in the image."""
        pe = self._pe
        assert pe is not None
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]]
        if not d.Size:
            return []
        blob = self.read(self.va(d.VirtualAddress), d.Size)
        out, off = [], 0
        while off + 8 <= len(blob):
            page, size = struct.unpack_from("<II", blob, off)
            if size < 8:
                break
            for (e,) in struct.iter_unpack("<H", blob[off + 8 : off + size]):
                if e >> 12 == 10:
                    out.append(self.base + page + (e & 0xFFF))
            off += size
        return out

    # ---- exception table -------------------------------------------------
    def functions(self) -> list[tuple[int, int, int | None]]:
        """(start_va, end_va, parent_start_va|None) for every RUNTIME_FUNCTION.

        Chained unwind entries are function fragments (cold paths split out by
        the optimiser); their parent is resolved through the chain.
        """
        pe = self._pe
        assert pe is not None
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]]
        table = self.read(self.va(d.VirtualAddress), d.Size)
        entries = list(struct.iter_unpack("<III", table[: len(table) // 12 * 12]))
        by_begin = {b: (b, e, u) for b, e, u in entries if b}
        out = []
        for begin, end, unwind in entries:
            if not begin:
                continue
            parent = self._chain_root(begin, unwind, by_begin)
            out.append((self.va(begin), self.va(end), None if parent is None else self.va(parent)))
        return out

    def _chain_root(self, begin: int, unwind: int, by_begin: dict, depth: int = 0) -> int | None:
        if unwind & 1 or depth > 32:  # odd = points at another RUNTIME_FUNCTION (rare form)
            return None
        try:
            hdr = self.read(self.va(unwind), 4)
        except ValueError:
            return None
        flags = hdr[0] >> 3
        if not flags & UNW_FLAG_CHAININFO:
            return None
        count = hdr[2]
        off = 4 + ((count + 1) & ~1) * 2
        try:
            pb, _pe_, pu = struct.unpack_from("<III", self.read(self.va(unwind) + off, 12))
        except (ValueError, struct.error):
            return None
        root = self._chain_root(pb, pu, by_begin, depth + 1)
        return pb if root is None else root


def load(path: str | Path) -> Image:
    path = Path(path)
    data = path.read_bytes()
    pe = pefile.PE(data=data, fast_load=True)
    pe.parse_data_directories(
        directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
        ]
    )
    base = pe.OPTIONAL_HEADER.ImageBase
    sections = []
    for s in pe.sections:
        raw = s.get_data()
        vsize = max(s.Misc_VirtualSize, len(raw))
        raw = raw[:vsize].ljust(vsize, b"\0")
        sections.append(
            Section(
                name=s.Name.rstrip(b"\0").decode(errors="replace"),
                va=base + s.VirtualAddress,
                vsize=vsize,
                raw=raw,
                executable=bool(s.Characteristics & IMAGE_SCN_MEM_EXECUTE),
            )
        )
    guid = pdb = None
    for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
        e = dbg.entry
        if e is not None and getattr(e, "CvSignature", b"") == b"RSDS":
            guid = "%08X%04X%04X%s%X" % (
                e.Signature_Data1, e.Signature_Data2, e.Signature_Data3,
                bytes([e.Signature_Data4, e.Signature_Data5]).hex().upper() + e.Signature_Data6.hex().upper(),
                e.Age,
            )
            pdb = e.PdbFileName.rstrip(b"\0").decode(errors="replace")
    img = Image(
        path=path, base=base, sections=sections, blake3=blake3.blake3(data).hexdigest(),
        pdb_guid=guid, pdb_path=pdb, _pe=pe,
    )
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        img.exports = [(base + s.address, s.name.decode(errors="replace")) for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name]
    for imp in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = imp.dll.decode(errors="replace")
        for i in imp.imports:
            name = i.name.decode(errors="replace") if i.name else f"ord_{i.ordinal}"
            img.imports.append((i.address, dll, name))
    return img
