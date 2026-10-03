"""Address naming and resolution for one build (cached lookup tables)."""
from __future__ import annotations

import bisect
import re

from .workspace import Build


class Names:
    def __init__(self, b: Build):
        self.b = b
        c = b.con
        rows = c.execute("SELECT va, end_va, parent_va FROM functions ORDER BY va").fetchall()
        self.f_start = [r[0] for r in rows]
        self.f_end = [r[1] for r in rows]
        self.f_parent = [r[2] for r in rows]
        self.f_set = set(self.f_start)
        self.exports = {r[0]: r[1] for r in c.execute("SELECT va, name FROM exports")}
        self.imports = {r[0]: f"{r[1]}!{r[2]}" for r in c.execute("SELECT iat_va, dll, name FROM imports")}
        self.vt_names = {r[0]: r[1] for r in c.execute(
            "SELECT v.va, c.name || CASE WHEN v.offset THEN '@+' || printf('%x', v.offset) ELSE '' END "
            "FROM vtables v JOIN classes c ON c.td_va=v.td_va")}
        self.slots: dict[int, list[str]] = {}
        for vt, idx, tgt in c.execute("SELECT vtable_va, idx, target FROM vtable_slots"):
            self.slots.setdefault(tgt, []).append(f"{self.vt_names.get(vt, hex(vt))}::vf{idx}")
        self.strings = {r[0]: r[1] for r in c.execute("SELECT va, text FROM strings")}
        self.reload_labels()

    def reload_labels(self) -> None:
        rank = {"confirmed": 0, "ported": 1, "proposed": 2}
        best: dict[int, tuple[int, str]] = {}
        for va, name, st in self.b.con.execute(
                "SELECT va, name, status FROM labels WHERE status IN ('confirmed','ported','proposed') ORDER BY id"):
            r = rank[st]
            if va not in best or r <= best[va][0]:
                best[va] = (r, name + ("" if st == "confirmed" else "?"))
        self.labels = {va: n for va, (_, n) in best.items()}

    def function_of(self, va: int) -> tuple[int, int, int | None] | None:
        i = bisect.bisect_right(self.f_start, va) - 1
        if i >= 0 and va < self.f_end[i]:
            return self.f_start[i], self.f_end[i], self.f_parent[i]
        return None

    def name(self, va: int) -> str | None:
        if va in self.labels:
            return self.labels[va]
        if va in self.exports:
            return self.exports[va]
        if va in self.imports:
            return self.imports[va]
        if va in self.vt_names:
            return f"{self.vt_names[va]}::vftable"
        if va in self.slots:
            s = self.slots[va]
            return s[0] + (f" (+{len(s) - 1} more)" if len(s) > 1 else "")
        if va in self.strings:
            t = self.strings[va]
            return repr(t if len(t) <= 80 else t[:77] + "...")
        f = self.function_of(va)
        if va in self.f_set and not (f and f[2]):
            return f"sub_{va:X}"
        if f:
            root = f[2] or f[0]
            return f"{self.name(root)}+{va - root:#x}"
        return None

    def resolve(self, s: str | int) -> int:
        """Hex/decimal address, label, export, class name (primary vftable) or Class::vfN."""
        if isinstance(s, int):
            return s
        s = s.strip()
        if re.fullmatch(r"(0x)?[0-9a-fA-F]{6,16}", s):
            return int(s, 16)
        if s.isdigit():
            return int(s)
        if s.startswith("sub_"):
            return int(s[4:], 16)
        m = re.fullmatch(r"(.+)::vf(\d+)", s)
        if m:
            r = self.b.con.execute(
                "SELECT s.target FROM classes c JOIN vtables v ON v.td_va=c.td_va JOIN vtable_slots s "
                "ON s.vtable_va=v.va WHERE c.name=? AND s.idx=? ORDER BY v.offset LIMIT 1",
                (m.group(1), int(m.group(2)))).fetchone()
            if r:
                return r[0]
        for va, n in self.labels.items():
            if n.rstrip("?") == s:
                return va
        for va, n in self.exports.items():
            if n == s:
                return va
        r = self.b.con.execute(
            "SELECT v.va FROM classes c JOIN vtables v ON v.td_va=c.td_va WHERE c.name=? ORDER BY v.offset LIMIT 1",
            (s,)).fetchone()
        if r:
            return r[0]
        raise ValueError(f"cannot resolve {s!r} to an address")
