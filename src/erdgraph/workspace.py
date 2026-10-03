"""Workspace: per-build graph databases, the cached image, labels with ket provenance.

Layout under $ERDGRAPH_HOME (default ~/.local/share/erdgraph):
  .ket/                      shared ket store (CAS + DAG) across builds
  labels.log                 append-only JSONL of every label event
  builds/<b3[:16]>/image.bin read-only copy of the analysed executable
  builds/<b3[:16]>/graph.sqlite
  builds/<b3[:16]>/manifest.json
"""
from __future__ import annotations

import bisect
import json
import os
import re
import shutil
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

import blake3

from . import analysis, db, image, rtti, sig
from .ketlink import Ket


def default_home() -> Path:
    return Path(os.environ.get("ERDGRAPH_HOME", Path.home() / ".local/share/erdgraph"))


def _steam_buildid(exe: Path) -> str | None:
    # <lib>/steamapps/common/<Game>/Game/<exe>  ->  <lib>/steamapps/appmanifest_*.acf
    try:
        apps = exe.resolve().parents[3]
    except IndexError:
        return None
    game_dir = exe.resolve().parents[1].name
    for acf in apps.glob("appmanifest_*.acf"):
        t = acf.read_text(errors="replace")
        if f'"installdir"\t\t"{game_dir}"' in t:
            m = re.search(r'"buildid"\s+"(\d+)"', t)
            return m.group(1) if m else None
    return None


@dataclass
class Build:
    key: str
    dir: Path
    meta: dict
    con: sqlite3.Connection
    _img: image.Image | None = None

    @property
    def img(self) -> image.Image:
        if self._img is None:
            img = image.load(self.dir / "image.bin")
            if img.blake3 != self.meta["blake3"]:
                raise RuntimeError(f"cached image for {self.key} fails its blake3 check; re-ingest")
            self._img = img
        return self._img


class Workspace:
    def __init__(self, home: Path | None = None):
        self.home = home or default_home()
        self.home.mkdir(parents=True, exist_ok=True)
        (self.home / "builds").mkdir(exist_ok=True)
        self.ket = Ket(self.home / ".ket")
        self._builds: dict[str, Build] = {}

    # ---- builds -----------------------------------------------------------
    def build_keys(self) -> list[str]:
        ds = [d for d in (self.home / "builds").iterdir() if (d / "manifest.json").exists()]
        ds.sort(key=lambda d: json.loads((d / "manifest.json").read_text())["ingested_at"])
        return [d.name for d in ds]

    def build(self, key: str | None = None) -> Build:
        keys = self.build_keys()
        if not keys:
            raise RuntimeError("no builds ingested; run `erdgraph ingest <path/to/eldenring.exe>`")
        if key is None:
            key = keys[-1]
        else:
            m = [k for k in keys if k.startswith(key)]
            if len(m) != 1:
                raise RuntimeError(f"build prefix {key!r} matches {m or 'nothing'}; known: {keys}")
            key = m[0]
        if key not in self._builds:
            d = self.home / "builds" / key
            con = db.connect(d / "graph.sqlite")
            db.migrate(con)
            self._builds[key] = Build(key, d, json.loads((d / "manifest.json").read_text()), con)
        return self._builds[key]

    # ---- ingest -----------------------------------------------------------
    def ingest(self, exe: Path, log=print) -> dict:
        t0 = time.time()
        img = image.load(exe)
        key = img.blake3[:16]
        bdir = self.home / "builds" / key
        if (bdir / "manifest.json").exists():
            log(f"build {key} already ingested")
            return json.loads((bdir / "manifest.json").read_text())
        tmp = self.home / "builds" / f".{key}.partial"
        if tmp.exists():
            shutil.rmtree(tmp)
        tmp.mkdir()
        shutil.copyfile(exe, tmp / "image.bin")
        os.chmod(tmp / "image.bin", 0o444)
        con = db.create(tmp / "graph.sqlite")
        con.executemany("INSERT INTO sections VALUES (?,?,?,?)",
                        [(s.name, s.va, s.vsize, int(s.executable)) for s in img.sections])
        funcs = img.functions()
        con.executemany("INSERT OR IGNORE INTO functions VALUES (?,?,?,'pdata')", funcs)
        log(f"functions: {len(funcs)}")
        con.executemany("INSERT INTO exports VALUES (?,?)", img.exports)
        con.executemany("INSERT OR IGNORE INTO imports VALUES (?,?,?)", img.imports)
        classes = rtti.recover(img)
        for c in classes.values():
            con.execute("INSERT INTO classes VALUES (?,?,?)", (c.td_va, c.mangled, c.name))
            con.executemany("INSERT INTO class_bases VALUES (?,?,?,?)",
                            [(c.td_va, i, b, md) for i, (b, md) in enumerate(c.bases)])
            for vt in c.vtables:
                con.execute("INSERT OR IGNORE INTO vtables VALUES (?,?,?,?,?)",
                            (vt.va, c.td_va, vt.col_va, vt.offset, len(vt.slots)))
                con.executemany("INSERT INTO vtable_slots VALUES (?,?,?)",
                                [(vt.va, i, t) for i, t in enumerate(vt.slots)])
        log(f"rtti classes: {len(classes)}")
        con.executemany("INSERT OR IGNORE INTO strings VALUES (?,?,?)", analysis.strings(img))
        n = 0
        batch = []
        code_refs = list(analysis.sweep(img, funcs))
        starts = sorted(f[0] for f in funcs)
        ends = dict((f[0], f[1]) for f in funcs)

        def covered(va: int) -> bool:
            i = bisect.bisect_right(starts, va) - 1
            return i >= 0 and va < ends[starts[i]]

        leaves = analysis.leaf_functions(img, {d for _, _, d, k in code_refs if k == "call"}, covered)
        con.executemany("INSERT OR IGNORE INTO functions VALUES (?,?,?,'leaf')", leaves)
        log(f"leaf functions (call targets without unwind data): {len(leaves)}")
        code_refs += list(analysis.sweep(img, leaves))
        for row in code_refs:
            batch.append(row)
            if len(batch) >= 100_000:
                con.executemany("INSERT INTO xrefs VALUES (?,?,?,?)", batch)
                n += len(batch)
                batch.clear()
        con.executemany("INSERT INTO xrefs VALUES (?,?,?,?)", batch)
        n += len(batch)
        ptrs = list(analysis.data_pointers(img))
        con.executemany("INSERT INTO xrefs VALUES (?,?,?,?)", ptrs)
        log(f"xrefs: {n} code, {len(ptrs)} data pointers")
        con.executescript(db.INDEXES)
        meta = {
            "schema_version": db.SCHEMA_VERSION,
            "key": key,
            "blake3": img.blake3,
            "image_base": hex(img.base),
            "pdb_guid": img.pdb_guid,
            "pdb_path": img.pdb_path,
            "steam_buildid": _steam_buildid(exe),
            "source_path": str(exe),
            "ingested_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "counts": {
                t: con.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
                for t in ("functions", "classes", "vtables", "vtable_slots", "exports", "imports", "strings", "xrefs")
            },
        }
        con.executemany("INSERT OR REPLACE INTO meta VALUES (?,?)", [(k, json.dumps(v)) for k, v in meta.items()])
        con.commit()
        con.close()
        meta["graph_blake3"] = blake3.blake3((tmp / "graph.sqlite").read_bytes()).hexdigest()
        (tmp / "manifest.json").write_text(json.dumps(meta, indent=2) + "\n")
        meta["provenance"] = "ket" if self.ket.available else "off"
        if not self.ket.available:
            log("warning: ket not found; this build has no manifest CID or build node")
        try:
            meta["manifest_cid"] = self.ket.put(tmp / "manifest.json")
            meta["build_node"] = self.ket.node(
                json.dumps({"type": "erdgraph.build", "manifest_cid": meta["manifest_cid"], "blake3": img.blake3,
                            "steam_buildid": meta["steam_buildid"]}),
                kind="context", agent="human")
            (tmp / "manifest.json").write_text(json.dumps(meta, indent=2) + "\n")
        except Exception as e:  # ket failure must be visible, not fatal
            log(f"warning: ket provenance skipped: {e}")
        tmp.rename(bdir)
        log(f"ingested {key} in {time.time() - t0:.1f}s")
        return meta

    # ---- labels -----------------------------------------------------------
    def _log(self, event: dict) -> None:
        with open(self.home / "labels.log", "a") as f:
            f.write(json.dumps(event, sort_keys=True) + "\n")

    @staticmethod
    def string_anchor(b: Build, func_va: int) -> str | None:
        """Longest string referenced by this function and by no other function."""
        rows = b.con.execute(
            "SELECT s.text FROM xrefs x JOIN strings s ON s.va=x.dst WHERE x.func_va=? "
            "AND NOT EXISTS (SELECT 1 FROM xrefs y JOIN strings t ON t.va=y.dst "
            "WHERE t.text=s.text AND y.func_va NOT IN (?, 0)) "
            "ORDER BY length(s.text) DESC LIMIT 1", (func_va, func_va)).fetchone()
        return json.dumps({"string": rows[0]}) if rows and len(rows[0]) >= 6 else None

    @staticmethod
    def find_by_anchor(b: Build, anchor: str) -> list[int]:
        a = json.loads(anchor)
        return [r[0] for r in b.con.execute(
            "SELECT DISTINCT x.func_va FROM strings s JOIN xrefs x ON x.dst=s.va WHERE s.text=? AND x.func_va!=0",
            (a["string"],))]

    def propose_label(self, b: Build, va: int, name: str, kind: str, rationale: str,
                      confidence: float, agent: str = "claude", status: str = "proposed",
                      signature: str | None = None, anchor: str | None = None,
                      extra_parents: list[tuple[str, str]] = ()) -> dict:
        if signature is None and b.img.is_code(va):
            s = sig.make(b.img, va)
            signature = s["signature"] if s["unique"] else None
        if anchor is None and kind == "function":
            anchor = self.string_anchor(b, va)
        event = {"type": "erdgraph.label", "build": b.meta["blake3"], "va": hex(va), "name": name, "kind": kind,
                 "status": status, "confidence": confidence, "rationale": rationale, "agent": agent,
                 "signature": signature, "anchor": anchor}
        cid, warn = None, None
        try:
            cid = self.ket.node(json.dumps(event, sort_keys=True), kind="reasoning", agent=agent,
                                parents=[(b.meta.get("build_node"), "proposes"), *extra_parents])
        except Exception as e:
            warn = str(e)
        cur = b.con.execute(
            "INSERT INTO labels (va,name,kind,status,confidence,rationale,agent,signature,anchor,ket_cid) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (va, name, kind, status, confidence, rationale, agent, signature, anchor, cid))
        b.con.commit()
        event.update(id=cur.lastrowid, ket_cid=cid, at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        self._log(event)
        if warn:
            event["warning"] = f"ket provenance skipped: {warn}"
        return event

    def review_label(self, b: Build, label_id: int, verdict: str, evidence: str, agent: str) -> dict:
        if verdict not in ("confirms", "refutes"):
            raise ValueError("verdict must be 'confirms' or 'refutes'")
        row = b.con.execute("SELECT * FROM labels WHERE id=?", (label_id,)).fetchone()
        if row is None:
            raise ValueError(f"no label {label_id}")
        status = "confirmed" if verdict == "confirms" else "refuted"
        event = {"type": "erdgraph.review", "build": b.meta["blake3"], "label_id": label_id, "va": hex(row["va"]),
                 "name": row["name"], "verdict": verdict, "evidence": evidence, "agent": agent}
        cid, warn = None, None
        try:
            cid = self.ket.node(json.dumps(event, sort_keys=True), kind="reasoning", agent=agent,
                                parents=[(row["ket_cid"], verdict)])
        except Exception as e:
            warn = str(e)
        b.con.execute("UPDATE labels SET status=? WHERE id=?", (status, label_id))
        if status == "confirmed":
            b.con.execute("UPDATE labels SET status='superseded' WHERE va=? AND id!=? AND status IN ('proposed','ported')",
                          (row["va"], label_id))
        b.con.commit()
        event.update(status=status, ket_cid=cid, at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        self._log(event)
        if warn:
            event["warning"] = f"ket provenance skipped: {warn}"
        return event

    _QUALIFIED = re.compile(r"^(?:[A-Za-z_]\w*::)+~?[A-Za-z_]\w*$")

    def harvest_candidates(self, b: Build) -> list[tuple[int, str]]:
        """Functions that reference exactly one qualified-name string ('NS::Class::Method') which no
        other function references. FromSoft's profiling/debug macros embed the enclosing function's
        name, so this names the function itself. Registration tables (several names) are excluded."""
        by_text: dict[str, set[int]] = {}
        for text, f in b.con.execute(
                "SELECT s.text, x.func_va FROM strings s JOIN xrefs x ON x.dst=s.va WHERE x.func_va!=0"):
            if self._QUALIFIED.match(text) and not re.search(r"::(STEP|SETP|Step)_", text) and not text.endswith(
                    ("::THIS_CLASS", "::FD4STEPTEMPLATEBASE_CHILD_CLASS")):
                by_text.setdefault(text, set()).add(f)
        per_func: dict[int, list[str]] = {}
        for text, fs in by_text.items():
            if len(fs) == 1:
                per_func.setdefault(next(iter(fs)), []).append(text)
        labelled = {r[0] for r in b.con.execute("SELECT va FROM labels WHERE status!='refuted'")}
        return sorted((f, ts[0]) for f, ts in per_func.items() if len(ts) == 1 and f not in labelled)

    def lua_bindings(self, b: Build) -> list[tuple[int, int, str]]:
        """(registration_fn, handler_fn, lua_name) for static initialisers that bind a native handler
        to a Lua/event name. Shape: takes a DLRF::*MethodInvoker vtable, references exactly one string,
        and takes exactly two code addresses (the handler, then the atexit destructor)."""
        inv = [r[0] for r in b.con.execute(
            "SELECT v.va FROM vtables v JOIN classes c ON c.td_va=v.td_va WHERE c.name LIKE 'DLRF::DL%MethodInvoker%'")]
        if not inv:
            return []
        regs = [r[0] for r in b.con.execute(
            f"SELECT DISTINCT func_va FROM xrefs WHERE kind='lea' AND dst IN ({','.join('?' * len(inv))})", inv)]
        out = []
        for f in regs:
            code = [r[0] for r in b.con.execute(
                "SELECT dst FROM xrefs WHERE func_va=? AND kind='lea' ORDER BY insn_va", (f,)) if b.img.is_code(r[0])]
            strs = {r[0] for r in b.con.execute(
                "SELECT s.text FROM xrefs x JOIN strings s ON s.va=x.dst WHERE x.func_va=?", (f,))}
            if len(code) == 2 and len(strs) == 1:
                out.append((f, code[0], next(iter(strs))))
        handlers = [h for _, h, _ in out]
        dup = {h for h in handlers if handlers.count(h) > 1}
        return [t for t in out if t[1] not in dup]

    def harvest(self, b: Build, dry_run: bool = True) -> dict:
        labelled = {r[0] for r in b.con.execute("SELECT va FROM labels WHERE status!='refuted'")}
        cands = self.harvest_candidates(b)
        lua = [t for t in self.lua_bindings(b) if t[1] not in labelled]
        if not dry_run:
            for va, name in cands:
                self.propose_label(b, va, name, "function",
                                   f"sole qualified-name string {name!r} referenced by this function and no other",
                                   0.55, agent="erdgraph-harvest")
            for reg, handler, name in lua:
                self.propose_label(b, handler, f"lua::{name}", "function",
                                   f"native handler bound to Lua name {name!r} by static initialiser {hex(reg)} "
                                   "(MethodInvoker vtable + this code address)", 0.7, agent="erdgraph-harvest")
                if reg not in labelled:
                    self.propose_label(b, reg, f"luareg::{name}", "function",
                                       f"static initialiser registering Lua name {name!r}", 0.7,
                                       agent="erdgraph-harvest")
        return {"qualified_name_candidates": len(cands), "lua_binding_candidates": len(lua), "applied": not dry_run,
                "sample": [{"va": hex(v), "name": n} for v, n in cands[:10]]
                + [{"va": hex(h), "name": f"lua::{n}"} for _, h, n in lua[:10]]}

    def port_labels(self, src: Build, dst: Build) -> dict:
        """Re-find labelled addresses in another build: signature first, then string anchor.
        Results land as 'ported' and still need review."""
        rows = src.con.execute(
            "SELECT * FROM labels WHERE status IN ('confirmed','proposed') "
            "AND (signature IS NOT NULL OR anchor IS NOT NULL)").fetchall()
        ported, lost = [], []
        for r in rows:
            how, hits = None, []
            if r["signature"]:
                hits = sig.scan(dst.img, r["signature"], limit=2)
                how = "signature"
            if len(hits) != 1 and r["anchor"]:
                hits = self.find_by_anchor(dst, r["anchor"])
                how = "string anchor"
            if len(hits) == 1:
                ev = self.propose_label(dst, hits[0], r["name"], r["kind"],
                                        f"ported from {src.key} {hex(r['va'])} by {how}", r["confidence"] or 0.5,
                                        agent="erdgraph", status="ported", signature=r["signature"],
                                        anchor=r["anchor"], extra_parents=[(r["ket_cid"], "derives")])
                ported.append({"name": r["name"], "from": hex(r["va"]), "to": ev["va"], "by": how})
            else:
                lost.append({"name": r["name"], "from": hex(r["va"]), "matches": len(hits)})
        return {"ported": ported, "lost": lost}
