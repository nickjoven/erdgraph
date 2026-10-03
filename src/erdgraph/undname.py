"""Minimal MSVC type-name demangler for RTTI TypeDescriptor names.

Covers what game RTTI actually uses: nested names, templates (?$), name and
type back-references, integer template values ($0), pointers/references,
primitives and anonymous namespaces. Anything else raises, and the caller keeps
the mangled form.
"""
from __future__ import annotations

PRIM = {
    "C": "signed char", "D": "char", "E": "unsigned char", "F": "short",
    "G": "unsigned short", "H": "int", "I": "unsigned int", "J": "long",
    "K": "unsigned long", "M": "float", "N": "double", "O": "long double",
    "X": "void", "Z": "...",
}
PRIM_ = {
    "N": "bool", "J": "__int64", "K": "unsigned __int64", "W": "wchar_t",
    "S": "char16_t", "U": "char32_t", "Q": "char8_t",
}


class _P:
    def __init__(self, s: str):
        self.s, self.i = s, 0

    def peek(self, n: int = 1) -> str:
        return self.s[self.i : self.i + n]

    def take(self, n: int = 1) -> str:
        r = self.s[self.i : self.i + n]
        if len(r) < n:
            raise ValueError("eof")
        self.i += n
        return r

    def ident(self) -> str:
        j = self.s.index("@", self.i)
        r = self.s[self.i : j]
        self.i = j + 1
        return r

    def number(self) -> int:
        neg = self.peek() == "?"
        if neg:
            self.take()
        c = self.take()
        if c.isdigit():
            v = int(c) + 1
        else:
            v = 0
            while c != "@":
                v = v * 16 + (ord(c) - ord("A"))
                c = self.take()
        return -v if neg else v

    # qualified name: fragments until '@'
    def qname(self, names: list[str]) -> str:
        parts = []
        while self.peek() != "@":
            parts.append(self.fragment(names))
        self.take()
        return "::".join(reversed(parts))

    def fragment(self, names: list[str]) -> str:
        c = self.peek()
        if c.isdigit():
            self.take()
            return names[int(c)]
        if self.peek(2) == "?$":
            self.take(2)
            inner: list[str] = []
            tname = self.ident()
            inner.append(tname)
            args = self.targs(inner)
            r = f"{tname}<{', '.join(args)}>"
            if len(names) < 10:
                names.append(r)
            return r
        if self.peek(3) == "?A0":
            self.ident()
            r = "`anonymous namespace'"
            if len(names) < 10:
                names.append(r)
            return r
        if c == "?":
            raise ValueError("unsupported special name")
        r = self.ident()
        if len(names) < 10:
            names.append(r)
        return r

    def targs(self, names: list[str]) -> list[str]:
        out: list[str] = []
        types: list[str] = []
        while self.peek() != "@":
            if self.peek(3) in ("$$V", "$$Z"):  # empty parameter pack / pack terminator
                self.take(3)
                continue
            if self.peek(2) == "$0":
                self.take(2)
                out.append(str(self.number()))
                continue
            if self.peek().isdigit():
                out.append(types[int(self.take())])
                continue
            start = self.i
            t = self.type(names)
            if self.i - start > 1 and len(types) < 10:
                types.append(t)
            out.append(t)
        self.take()
        return out

    def type(self, names: list[str]) -> str:
        c = self.take()
        if c in "VUT":
            return self.qname(names)
        if c == "W":
            self.take()  # underlying-type digit
            return self.qname(names)
        if c == "_":
            return PRIM_[self.take()]
        if c in PRIM:
            return PRIM[c]
        if c in "PQAB":
            const = ""
            if self.peek() == "E":
                self.take()
            q = self.take()  # A none, B const, C volatile, D const volatile
            if q in "BD":
                const = "const "
            inner = self.type(names)
            return f"{const}{inner}{'&' if c in 'AB' else ' *'}"
        if c == "$" and self.peek() == "$":
            self.take()
            k = self.take()
            if k == "C":  # cv-qualified type: $$CB<type>
                self.take()
                return "const " + self.type(names)
            if k == "Q":  # rvalue ref
                self.take(2)
                return self.type(names) + "&&"
        raise ValueError(f"unsupported type code {c!r}")


def undname_type(mangled: str) -> str:
    """'.?AVFoo@Bar@@' -> 'Bar::Foo'. Raises ValueError on unsupported input."""
    if not (mangled.startswith(".?A") and len(mangled) > 4):
        raise ValueError("not a type descriptor name")
    p = _P(mangled[4:])
    r = p.qname([])
    if p.i != len(p.s) - 1 and p.i != len(p.s):
        raise ValueError("trailing data")
    return r
