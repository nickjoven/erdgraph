"""MSVC x64 RTTI recovery: type descriptors -> object locators -> vtables -> hierarchy.

Layouts (x64, all pointers are image-relative u32 except TypeDescriptor.pVFTable):
  TypeDescriptor           { u64 pVFTable; u64 spare; char name[] }   name = ".?AV...@@"
  CompleteObjectLocator    { u32 sig=1; u32 offset; u32 cdOffset; u32 pTD; u32 pCHD; u32 pSelf }
  ClassHierarchyDescriptor { u32 sig; u32 attributes; u32 numBases; u32 pBaseClassArray }
  BaseClassDescriptor      { u32 pTD; u32 numContained; i32 mdisp; i32 pdisp; i32 vdisp; u32 attr; u32 pCHD }
A vtable is preceded by a u64 VA of its CompleteObjectLocator.
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field

import numpy as np

from .image import Image
from .undname import undname_type

_TD_NAME = re.compile(rb"\.\?A[VU][\x21-\x7e]{1,1024}?@@\x00")


@dataclass
class VTable:
    va: int
    col_va: int
    offset: int  # this-adjustment of the subobject that uses this vtable
    slots: list[int] = field(default_factory=list)


@dataclass
class RttiClass:
    td_va: int
    mangled: str
    name: str
    bases: list[tuple[str, int]] = field(default_factory=list)  # (mangled, mdisp) excluding self
    vtables: list[VTable] = field(default_factory=list)


def demangle_type(m: str) -> str:
    """'.?AVFoo@Bar@CS@@' -> 'CS::Bar::Foo'; unsupported forms stay mangled."""
    try:
        return undname_type(m)
    except (ValueError, IndexError, KeyError):
        return m


def recover(img: Image) -> dict[int, RttiClass]:
    classes: dict[int, RttiClass] = {}
    for s in img.sections:
        if s.executable:
            continue
        for m in _TD_NAME.finditer(s.raw):
            name_va = s.va + m.start()
            td_va = name_va - 16
            mangled = m.group()[:-1].decode()
            classes[td_va] = RttiClass(td_va=td_va, mangled=mangled, name=demangle_type(mangled))
    if not classes:
        return classes
    td_rvas = {img.rva(v) for v in classes}

    # CompleteObjectLocators: sig==1 and pSelf == own rva, pTD known.
    cols: dict[int, tuple[int, int, int]] = {}  # col_va -> (td_va, offset, chd_va)
    for s in img.sections:
        if s.executable or s.vsize < 24:
            continue
        n = len(s.raw) // 4 * 4
        a = np.frombuffer(s.raw[:n], dtype="<u4")
        if len(a) < 6:
            continue
        idx = np.arange(len(a) - 5)
        self_rva = (img.rva(s.va) + idx * 4).astype(np.uint64)
        hit = (a[:-5] == 1) & (a[5:].astype(np.uint64) == self_rva)
        for i in np.nonzero(hit)[0]:
            sig, off, cd, ptd, pchd, pself = struct.unpack_from("<IIIIII", s.raw, int(i) * 4)
            if ptd in td_rvas:
                cols[s.va + int(i) * 4] = (img.va(ptd), off, img.va(pchd))

    # Hierarchy from the CHD of any COL of the class.
    for col_va, (td_va, off, chd_va) in cols.items():
        c = classes[td_va]
        if c.bases:
            continue
        try:
            _sig, _attr, nbases, pbca = struct.unpack("<IIII", img.read(chd_va, 16))
            for k in range(1, min(nbases, 256)):  # [0] is the class itself
                bcd = img.va(img.u32(img.va(pbca) + 4 * k))
                ptd, _nc, mdisp = struct.unpack("<IIi", img.read(bcd, 12))
                b = classes.get(img.va(ptd))
                if b:
                    c.bases.append((b.mangled, mdisp))
        except (ValueError, struct.error):
            pass

    # Vtables: u64 slot holding a COL VA, followed by code pointers.
    col_set = set(cols)
    for s in img.sections:
        if s.executable:
            continue
        n = len(s.raw) // 8 * 8
        q = np.frombuffer(s.raw[:n], dtype="<u8")
        if not len(q):
            continue
        lo, hi = min(col_set), max(col_set)
        cand = np.nonzero((q >= lo) & (q <= hi))[0]
        for i in cand:
            col_va = int(q[i])
            if col_va not in col_set:
                continue
            vt_va = s.va + (int(i) + 1) * 8
            td_va, off, _ = cols[col_va]
            vt = VTable(va=vt_va, col_va=col_va, offset=off)
            j = int(i) + 1
            while j < len(q) and len(vt.slots) < 4096:
                p = int(q[j])
                if p in col_set or not img.is_code(p):
                    break
                vt.slots.append(p)
                j += 1
            classes[td_va].vtables.append(vt)
    return classes
