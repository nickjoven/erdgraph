"""SQLite store for one build's graph. Schema version is monotonic; see schema.changelog."""
from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS sections (name TEXT, va INTEGER, vsize INTEGER, executable INTEGER);
CREATE TABLE IF NOT EXISTS functions (va INTEGER PRIMARY KEY, end_va INTEGER, parent_va INTEGER, source TEXT DEFAULT 'pdata');
CREATE TABLE IF NOT EXISTS classes (td_va INTEGER PRIMARY KEY, mangled TEXT, name TEXT);
CREATE TABLE IF NOT EXISTS class_bases (td_va INTEGER, ord INTEGER, base_mangled TEXT, mdisp INTEGER);
CREATE TABLE IF NOT EXISTS vtables (va INTEGER PRIMARY KEY, td_va INTEGER, col_va INTEGER, offset INTEGER, nslots INTEGER);
CREATE TABLE IF NOT EXISTS vtable_slots (vtable_va INTEGER, idx INTEGER, target INTEGER);
CREATE TABLE IF NOT EXISTS exports (va INTEGER, name TEXT);
CREATE TABLE IF NOT EXISTS imports (iat_va INTEGER PRIMARY KEY, dll TEXT, name TEXT);
CREATE TABLE IF NOT EXISTS strings (va INTEGER PRIMARY KEY, enc TEXT, text TEXT);
CREATE TABLE IF NOT EXISTS xrefs (insn_va INTEGER, func_va INTEGER, dst INTEGER, kind TEXT);
CREATE TABLE IF NOT EXISTS labels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    va INTEGER NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,            -- function | global | class | field | other
    status TEXT NOT NULL,          -- proposed | confirmed | refuted | ported | superseded
    confidence REAL,
    rationale TEXT,
    agent TEXT,
    signature TEXT,                -- AOB pattern at va, for porting across builds
    anchor TEXT,                   -- JSON {"string": text}: a string only this function references
    ket_cid TEXT,                  -- DAG node for this label event
    created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
"""

INDEXES = """
CREATE INDEX IF NOT EXISTS ix_funcs_end ON functions(end_va);
CREATE INDEX IF NOT EXISTS ix_classes_name ON classes(name);
CREATE INDEX IF NOT EXISTS ix_vt_td ON vtables(td_va);
CREATE INDEX IF NOT EXISTS ix_slots_target ON vtable_slots(target);
CREATE INDEX IF NOT EXISTS ix_slots_vt ON vtable_slots(vtable_va, idx);
CREATE INDEX IF NOT EXISTS ix_xrefs_dst ON xrefs(dst);
CREATE INDEX IF NOT EXISTS ix_xrefs_func ON xrefs(func_va);
CREATE INDEX IF NOT EXISTS ix_labels_va ON labels(va);
CREATE INDEX IF NOT EXISTS ix_labels_name ON labels(name);
CREATE INDEX IF NOT EXISTS ix_exports_va ON exports(va);
"""


def connect(path: Path, readonly: bool = False) -> sqlite3.Connection:
    if readonly:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, check_same_thread=False)
    else:
        con = sqlite3.connect(path, check_same_thread=False)
    con.row_factory = sqlite3.Row
    return con


# optional, non-breaking additions (same schema version)
_ADDED_COLUMNS = [("labels", "anchor", "TEXT"), ("functions", "source", "TEXT DEFAULT 'pdata'")]


def migrate(con: sqlite3.Connection) -> None:
    for table, col, typ in _ADDED_COLUMNS:
        cols = {r[1] for r in con.execute(f"PRAGMA table_info({table})")}
        if col not in cols:
            con.execute(f"ALTER TABLE {table} ADD COLUMN {col} {typ}")
    con.commit()


def create(path: Path) -> sqlite3.Connection:
    con = connect(path)
    con.executescript(SCHEMA)
    con.execute("INSERT OR REPLACE INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
    return con
