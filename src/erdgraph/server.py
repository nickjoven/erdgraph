"""MCP server: the binary graph as tools. Reads are free; label writes carry ket provenance."""
from __future__ import annotations

import re
import sqlite3

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from mcp.server.mcpserver import MCPServer

from . import db, sig
from .names import Names
from .workspace import Build, Workspace

INSTRUCTIONS = """\
erdgraph serves a static graph of a game executable (Elden Ring by default): exception-table functions,
MSVC RTTI classes/vtables/hierarchy, exports/imports, strings, and call/data cross-references.

Addresses are VAs as hex strings. Most tools accept a name instead: a label, an export, a class name
(resolves to its primary vftable), `Class::vfN` for a virtual slot, or `sub_XXXXXXXX`.

Names in output: confirmed labels plain, unconfirmed labels end with '?', otherwise `Class::vfN`,
export names, `dll!import`, quoted strings, or `sub_XXXX`.

Workflow for naming things: gather evidence (function_info, disassemble, xrefs_to, class_info) ->
propose_label with a rationale and an honest confidence -> a separate verification pass (ideally a
different agent or a runtime check) calls review_label confirms/refutes. Never treat a '?' label as fact.
Every label event is a ket DAG node linked to the build node, so lineage is auditable.
"""


def make_server(ws: Workspace) -> MCPServer:
    srv = MCPServer("erdgraph", instructions=INSTRUCTIONS)
    names_cache: dict[str, Names] = {}

    def B(build: str | None) -> tuple[Build, Names]:
        b = ws.build(build or None)
        if b.key not in names_cache:
            names_cache[b.key] = Names(b)
        return b, names_cache[b.key]

    def h(va: int | None) -> str | None:
        return None if va is None else hex(va)

    def named(n: Names, va: int) -> dict:
        return {"va": hex(va), "name": n.name(va)}

    @srv.tool()
    def builds() -> list[dict]:
        """List ingested builds (newest last) with Steam build id and ket manifest CID."""
        out = []
        for k in ws.build_keys():
            m = ws.build(k).meta
            out.append({k2: m.get(k2) for k2 in ("key", "steam_buildid", "ingested_at", "blake3", "manifest_cid",
                                                  "build_node", "pdb_guid", "counts")})
        return out

    @srv.tool()
    def overview(build: str = "") -> dict:
        """Counts, sections and label status totals for a build (default: newest)."""
        b, _ = B(build)
        secs = [dict(r) for r in b.con.execute("SELECT name, printf('0x%x', va) va, vsize, executable FROM sections")]
        labels = dict(b.con.execute("SELECT status, count(*) FROM labels GROUP BY status").fetchall())
        return {"build": b.key, "steam_buildid": b.meta.get("steam_buildid"), "counts": b.meta["counts"],
                "provenance": "ket" if ws.ket.available else "off (ket not on PATH)",
                "sections": secs, "labels": labels,
                "note": "functions come from .pdata; the second executable section is protection code without unwind data"}

    @srv.tool()
    def find(query: str, kinds: str = "class,label,export,string,import", limit: int = 40, build: str = "") -> list[dict]:
        """Substring search (case-insensitive) across classes, labels, exports, strings and imports."""
        b, n = B(build)
        q = f"%{query}%"
        out: list[dict] = []
        ks = {k.strip() for k in kinds.split(",")}
        if "label" in ks:
            out += [{"kind": "label", "va": hex(r[0]), "name": r[1], "status": r[2]} for r in b.con.execute(
                "SELECT va, name, status FROM labels WHERE name LIKE ? AND status!='superseded' LIMIT ?", (q, limit))]
        if "class" in ks:
            out += [{"kind": "class", "name": r[0], "vtables": r[1]} for r in b.con.execute(
                "SELECT c.name, count(v.va) FROM classes c LEFT JOIN vtables v ON v.td_va=c.td_va "
                "WHERE c.name LIKE ? GROUP BY c.td_va ORDER BY length(c.name) LIMIT ?", (q, limit))]
        if "export" in ks:
            out += [{"kind": "export", "va": hex(r[0]), "name": r[1]} for r in b.con.execute(
                "SELECT va, name FROM exports WHERE name LIKE ? LIMIT ?", (q, limit))]
        if "import" in ks:
            out += [{"kind": "import", "iat": hex(r[0]), "name": f"{r[1]}!{r[2]}"} for r in b.con.execute(
                "SELECT iat_va, dll, name FROM imports WHERE name LIKE ? OR dll LIKE ? LIMIT ?", (q, q, limit))]
        if "string" in ks:
            for va, enc, text in b.con.execute(
                    "SELECT va, enc, text FROM strings WHERE text LIKE ? LIMIT ?", (q, limit)):
                refs = b.con.execute("SELECT DISTINCT func_va FROM xrefs WHERE dst=? LIMIT 8", (va,)).fetchall()
                out.append({"kind": "string", "va": hex(va), "enc": enc, "text": text[:200],
                            "referenced_by": [named(n, r[0]) for r in refs]})
        return out[: limit * len(ks)]

    @srv.tool()
    def class_info(name: str, build: str = "", slot_limit: int = 200) -> dict:
        """RTTI class: bases (with offsets), derived classes, vtables with labelled slots, and
        constructor/destructor candidates (functions that take the vtable's address)."""
        b, n = B(build)
        c = b.con.execute("SELECT * FROM classes WHERE name=? OR mangled=?", (name, name)).fetchone()
        if c is None:
            sims = [r[0] for r in b.con.execute(
                "SELECT name FROM classes WHERE name LIKE ? ORDER BY length(name) LIMIT 10", (f"%{name}%",))]
            raise ValueError(f"no class named {name!r}; similar: {sims}")
        bases = [{"base": n2 or bm, "offset": md} for bm, md, n2 in b.con.execute(
            "SELECT cb.base_mangled, cb.mdisp, c2.name FROM class_bases cb LEFT JOIN classes c2 "
            "ON c2.mangled=cb.base_mangled WHERE cb.td_va=? ORDER BY cb.ord", (c["td_va"],))]
        derived = [r[0] for r in b.con.execute(
            "SELECT c.name FROM class_bases cb JOIN classes c ON c.td_va=cb.td_va WHERE cb.base_mangled=? AND cb.ord=0 "
            "LIMIT 100", (c["mangled"],))]
        vts = []
        for vt in b.con.execute("SELECT * FROM vtables WHERE td_va=? ORDER BY offset", (c["td_va"],)):
            slots = [{"idx": i, "va": hex(t), "name": n.name(t), "shared_with": max(0, len(n.slots.get(t, [])) - 1)}
                     for i, t in b.con.execute("SELECT idx, target FROM vtable_slots WHERE vtable_va=? ORDER BY idx "
                                               "LIMIT ?", (vt["va"], slot_limit))]
            users = [named(n, r[0]) for r in b.con.execute(
                "SELECT DISTINCT func_va FROM xrefs WHERE dst=? AND kind='lea' LIMIT 20", (vt["va"],))]
            vts.append({"va": hex(vt["va"]), "subobject_offset": vt["offset"], "nslots": vt["nslots"],
                        "ctor_dtor_candidates": users, "slots": slots})
        return {"name": c["name"], "mangled": c["mangled"], "type_descriptor": hex(c["td_va"]),
                "bases": bases, "derived": derived, "vtables": vts}

    @srv.tool()
    def function_info(addr: str, build: str = "", limit: int = 60) -> dict:
        """Everything the graph knows about the function containing addr: bounds, fragments,
        labels, vtable slots, callers, callees, imports called, strings and globals touched."""
        b, n = B(build)
        va = n.resolve(addr)
        f = n.function_of(va)
        if f is None:
            raise ValueError(f"{va:#x} is not inside any exception-table function")
        root = f[2] or f[0]
        frags = [(r[0], r[1]) for r in b.con.execute(
            "SELECT va, end_va FROM functions WHERE va=? OR parent_va=? ORDER BY va", (root, root))]
        out_refs = b.con.execute("SELECT insn_va, dst, kind FROM xrefs WHERE func_va=?", (root,)).fetchall()
        callees, imports, strs, globs = {}, {}, {}, {}
        for _insn, dst, kind in out_refs:
            if kind in ("call", "jmp"):
                callees[dst] = kind
            elif kind in ("call_ind", "jmp_ind") and dst in n.imports:
                imports[dst] = n.imports[dst]
            elif dst in n.strings:
                strs[dst] = n.strings[dst][:160]
            elif kind in ("read", "write", "lea") and not b.img.is_code(dst):
                globs.setdefault(dst, set()).add(kind)
        callers = b.con.execute(
            "SELECT DISTINCT func_va FROM xrefs WHERE dst=? AND kind IN ('call','jmp') LIMIT ?", (root, limit)).fetchall()
        ncallers = b.con.execute("SELECT count(DISTINCT func_va) FROM xrefs WHERE dst=? AND kind IN ('call','jmp')",
                                 (root,)).fetchone()[0]
        labels = [dict(r) for r in b.con.execute(
            "SELECT id, name, status, confidence, agent, rationale, ket_cid FROM labels WHERE va=? ORDER BY id", (root,))]
        return {
            "function": named(n, root), "size": sum(e - s for s, e in frags),
            "fragments": [{"start": hex(s), "end": hex(e)} for s, e in frags],
            "labels": labels, "vtable_slots": n.slots.get(root, []),
            "callers_total": ncallers, "callers": [named(n, r[0]) for r in callers],
            "callees": [named(n, d) | {"kind": k} for d, k in list(callees.items())[:limit]],
            "imports": list(imports.values()),
            "strings": [{"va": hex(k), "text": v} for k, v in list(strs.items())[:limit]],
            "globals": [named(n, k) | {"access": sorted(v)} for k, v in list(globs.items())[:limit]],
            "pointer_takers": [named(n, r[0]) for r in b.con.execute(
                "SELECT DISTINCT func_va FROM xrefs WHERE dst=? AND kind='lea' LIMIT 20", (root,))],
            "data_pointers": [{"site": hex(r[0]), "site_name": n.name(r[0])} for r in b.con.execute(
                "SELECT insn_va FROM xrefs WHERE dst=? AND kind='ptr' LIMIT 20", (root,))],
        }

    @srv.tool()
    def disassemble(addr: str, max_insns: int = 200, whole_function: bool = True, build: str = "") -> str:
        """Annotated disassembly. With whole_function, starts at the containing function's start and
        includes its chained fragments; otherwise starts exactly at addr."""
        b, n = B(build)
        va = n.resolve(addr)
        ranges: list[tuple[int, int]]
        f = n.function_of(va)
        if whole_function and f:
            root = f[2] or f[0]
            ranges = [(r[0], r[1]) for r in b.con.execute(
                "SELECT va, end_va FROM functions WHERE va=? OR parent_va=? ORDER BY va", (root, root))]
        else:
            ranges = [(va, va + max_insns * 15)]
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        lines, count = [], 0
        rip = re.compile(r"\[rip ([+-]) (0x[0-9a-f]+|\d+)\]")
        for s, e in ranges:
            lines.append(f"; ---- {n.name(s)} [{s:#x}..{e:#x})")
            for a, sz, mn, op in md.disasm_lite(b.img.read(s, e - s), s):
                note = None
                m = rip.search(op)
                if m:
                    d = int(m.group(2), 0)
                    t = a + sz + (d if m.group(1) == "+" else -d)
                    note = n.name(t) or hex(t)
                elif mn.startswith(("call", "j")) and op.startswith("0x"):
                    t = int(op, 16)
                    if not (s <= t < e):
                        note = n.name(t)
                lab = n.labels.get(a)
                if lab and a != s:
                    lines.append(f"{lab}:")
                lines.append(f"{a:X}  {mn} {op}" + (f"    ; {note}" if note else ""))
                count += 1
                if count >= max_insns:
                    lines.append(f"; ... truncated at {max_insns} instructions")
                    return "\n".join(lines)
        return "\n".join(lines)

    @srv.tool()
    def xrefs_to(addr: str, kinds: str = "", limit: int = 100, build: str = "") -> dict:
        """Code references to an address (function, global, string, vtable, IAT slot)."""
        b, n = B(build)
        va = n.resolve(addr)
        sql, args = "SELECT insn_va, func_va, kind FROM xrefs WHERE dst=?", [va]
        if kinds:
            ks = [k.strip() for k in kinds.split(",")]
            sql += f" AND kind IN ({','.join('?' * len(ks))})"
            args += ks
        total = b.con.execute(sql.replace("insn_va, func_va, kind", "count(*)"), args).fetchone()[0]
        rows = b.con.execute(sql + " LIMIT ?", [*args, limit]).fetchall()
        return {"target": named(n, va), "total": total,
                "refs": [{"at": hex(i), "in": n.name(fv) if fv else n.name(i), "func": hex(fv) if fv else None, "kind": k}
                         for i, fv, k in rows],
                "data_refs": [{"vtable_slot": s} for s in n.slots.get(va, [])]}

    @srv.tool()
    def callgraph(addr: str, direction: str = "callees", depth: int = 2, max_nodes: int = 150, build: str = "") -> dict:
        """Breadth-first call graph around a function. direction: callees | callers."""
        b, n = B(build)
        start = n.resolve(addr)
        f = n.function_of(start)
        start = (f[2] or f[0]) if f else start
        seen, edges, frontier = {start}, [], [start]
        for _ in range(max(1, min(depth, 5))):
            nxt = []
            for v in frontier:
                if direction == "callers":
                    rows = b.con.execute("SELECT DISTINCT func_va FROM xrefs WHERE dst=? AND kind IN ('call','jmp')", (v,))
                    pairs = [(r[0], v) for r in rows]
                else:
                    rows = b.con.execute("SELECT DISTINCT dst FROM xrefs WHERE func_va=? AND kind IN ('call','jmp')", (v,))
                    pairs = [(v, r[0]) for r in rows]
                for a, c in pairs:
                    edges.append((a, c))
                    o = a if direction == "callers" else c
                    if o not in seen and len(seen) < max_nodes:
                        seen.add(o)
                        nxt.append(o)
            frontier = nxt
        return {"root": named(n, start), "nodes": [named(n, v) for v in seen],
                "edges": [[hex(a), hex(c)] for a, c in edges if a in seen and c in seen]}

    @srv.tool()
    def global_info(addr: str, build: str = "", limit: int = 20) -> dict:
        """What lives in a global: writers, readers, and the RTTI classes whose vtables the writers take,
        which usually identifies a singleton pointer's type. Also the nearest qualified-name strings the
        writers reference."""
        b, n = B(build)
        va = n.resolve(addr)
        acc = b.con.execute("SELECT kind, count(*), count(DISTINCT func_va) FROM xrefs WHERE dst=? GROUP BY kind",
                            (va,)).fetchall()
        writers = [r[0] for r in b.con.execute(
            "SELECT DISTINCT func_va FROM xrefs WHERE dst=? AND kind='write' LIMIT ?", (va, limit))]
        votes: dict[str, int] = {}
        for w in writers:
            for (cname,) in b.con.execute(
                    "SELECT c.name FROM xrefs x JOIN vtables v ON v.va=x.dst JOIN classes c ON c.td_va=v.td_va "
                    "WHERE x.func_va=? AND x.kind='lea'", (w,)):
                votes[cname] = votes.get(cname, 0) + 1
            for (callee,) in b.con.execute("SELECT DISTINCT dst FROM xrefs WHERE func_va=? AND kind='call'", (w,)):
                for (cname,) in b.con.execute(
                        "SELECT c.name FROM xrefs x JOIN vtables v ON v.va=x.dst JOIN classes c ON c.td_va=v.td_va "
                        "WHERE x.func_va=? AND x.kind='lea' AND v.offset=0", (callee,)):
                    votes[cname] = votes.get(cname, 0) + 1
        return {
            "global": named(n, va),
            "section": (b.img.section_of(va).name if b.img.section_of(va) else None),
            "access": [{"kind": k, "refs": c, "functions": f} for k, c, f in acc],
            "writers": [named(n, w) for w in writers],
            "readers_sample": [named(n, r[0]) for r in b.con.execute(
                "SELECT DISTINCT func_va FROM xrefs WHERE dst=? AND kind='read' LIMIT 10", (va,))],
            "class_votes": sorted(({"class": c, "votes": v} for c, v in votes.items()), key=lambda x: -x["votes"])[:10],
            "note": "class_votes counts vtables whose address writers (or their direct callees) take; "
                    "a singleton's own class usually tops it, but treat it as evidence, not proof",
        }

    @srv.tool()
    def read_memory(addr: str, size: int = 64, build: str = "") -> dict:
        """Static bytes from the image, with qword interpretation and names for pointer-looking values."""
        b, n = B(build)
        va = n.resolve(addr)
        data = b.img.read(va, max(1, min(size, 4096)))
        qw = []
        for i in range(0, len(data) - 7, 8):
            v = int.from_bytes(data[i:i + 8], "little")
            qw.append({"at": hex(va + i), "value": hex(v), "name": n.name(v) if b.img.section_of(v) else None})
        return {"va": hex(va), "hex": data.hex(" "), "qwords": qw}

    @srv.tool()
    def make_signature(addr: str, build: str = "") -> dict:
        """Shortest unique AOB pattern at addr, with RIP-relative and branch operands wildcarded."""
        b, n = B(build)
        return sig.make(b.img, n.resolve(addr))

    @srv.tool()
    def scan_signature(pattern: str, build: str = "") -> list[dict]:
        """Find an AOB pattern ('48 8B 05 ?? ?? ?? ??') in code sections. Returns up to 16 matches."""
        b, n = B(build)
        return [named(n, v) for v in sig.scan(b.img, pattern)]

    @srv.tool()
    def propose_label(addr: str, name: str, rationale: str, confidence: float, kind: str = "function",
                      agent: str = "claude", build: str = "") -> dict:
        """Record a proposed name with its evidence. Creates a ket node (edge: proposes) under the
        build node and stores a signature so the label can be ported to later builds."""
        b, n = B(build)
        va = n.resolve(addr)
        if kind == "function":
            f = n.function_of(va)
            if f is None:
                raise ValueError(f"{va:#x} is not in a known function; use kind='global' or 'other'")
            va = f[2] or f[0]
        ev = ws.propose_label(b, va, name, kind, rationale, max(0.0, min(1.0, confidence)), agent=agent)
        n.reload_labels()
        return ev

    @srv.tool()
    def review_label(label_id: int, verdict: str, evidence: str, agent: str = "claude-verifier", build: str = "") -> dict:
        """Confirm or refute a label ('confirms' | 'refutes'). Creates a ket node linked to the proposal."""
        b, n = B(build)
        ev = ws.review_label(b, label_id, verdict, evidence, agent)
        n.reload_labels()
        return ev

    @srv.tool()
    def labels(status: str = "", query: str = "", limit: int = 200, build: str = "") -> list[dict]:
        """List labels, filtered by status (proposed|confirmed|refuted|ported|superseded) and name substring."""
        b, _ = B(build)
        sql, args = "SELECT id, printf('0x%x', va) va, name, kind, status, confidence, agent, ket_cid FROM labels WHERE 1", []
        if status:
            sql += " AND status=?"
            args.append(status)
        if query:
            sql += " AND name LIKE ?"
            args.append(f"%{query}%")
        return [dict(r) for r in b.con.execute(sql + " ORDER BY id DESC LIMIT ?", [*args, limit])]

    @srv.tool()
    def port_labels(src_build: str, dst_build: str = "") -> dict:
        """Carry proposed/confirmed labels from one build to another via their signatures."""
        out = ws.port_labels(ws.build(src_build), ws.build(dst_build or None))
        names_cache.pop(ws.build(dst_build or None).key, None)
        return out

    @srv.tool()
    def harvest_names(dry_run: bool = True, build: str = "") -> dict:
        """Propose names from embedded qualified-name strings (e.g. 'CS::FieldArea::IsEnableFastTravel')
        referenced by exactly one function. Labels land as 'proposed' at confidence 0.55 for review."""
        b, n = B(build)
        out = ws.harvest(b, dry_run=dry_run)
        n.reload_labels()
        return out

    @srv.tool()
    def sql(query: str, build: str = "", limit: int = 200) -> list[dict]:
        """Read-only SQL over the build graph. Tables: functions, classes, class_bases, vtables,
        vtable_slots, exports, imports, strings, xrefs(insn_va, func_va, dst, kind), labels, sections, meta."""
        b, _ = B(build)
        con = db.connect(b.dir / "graph.sqlite", readonly=True)
        try:
            cur = con.execute(query)
            return [dict(r) for r in cur.fetchmany(max(1, min(limit, 5000)))]
        except sqlite3.Error as e:
            raise ValueError(str(e)) from e
        finally:
            con.close()

    return srv
