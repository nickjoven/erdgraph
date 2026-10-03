"""Thin bridge to the ket CLI: CAS puts and DAG nodes for provenance.

ket is optional at runtime: if the binary is missing, callers get None and the
label is still stored locally (marked without a CID). Failures are reported,
never silently swallowed.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

NO_KET = ("erdgraph: ket not found on PATH; provenance is off (labels and builds get no CIDs). "
          "Install ket from https://github.com/nickjoven/ket to enable it.")


class Ket:
    def __init__(self, home: Path):
        self.home = home
        self.bin = shutil.which(os.environ.get("ERDGRAPH_KET", "ket"))
        if self.bin is None:
            print(NO_KET, file=sys.stderr)

    @property
    def available(self) -> bool:
        return self.bin is not None

    def _run(self, *args: str, stdin: str | None = None) -> dict:
        env = {**os.environ, "KET_HOME": str(self.home)}
        p = subprocess.run([self.bin, "--json", *args], input=stdin, capture_output=True, text=True, env=env, timeout=60)
        if p.returncode != 0:
            raise RuntimeError(f"ket {args[0]} failed: {(p.stderr or p.stdout).strip()[:500]}")
        return json.loads(p.stdout)

    def ensure(self) -> None:
        if self.available and not (self.home / "cas").exists():
            self.home.parent.mkdir(parents=True, exist_ok=True)
            env = {**os.environ}
            subprocess.run([self.bin, "--json", "init"], cwd=self.home.parent, env=env, capture_output=True, check=True)

    def put(self, path: Path) -> str | None:
        if not self.available:
            return None
        self.ensure()
        return self._run("put", str(path))["cid"]

    def node(self, content: str, kind: str, agent: str, parents: list[tuple[str, str]] = ()) -> str | None:
        if not self.available:
            return None
        self.ensure()
        args = ["dag", "create", "--kind", kind, "--agent", agent, "--content-file", "-"]
        for cid, edge in parents:
            if cid:
                args += ["--parent", f"{cid}:{edge}"]
        return self._run(*args, stdin=content)["node_cid"]
