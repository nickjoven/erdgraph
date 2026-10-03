from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .workspace import Workspace


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="erdgraph", description="Static graph of a FromSoftware PE64 binary, served over MCP.")
    ap.add_argument("--home", type=Path, help="workspace dir (env ERDGRAPH_HOME)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("ingest", help="analyse an executable into a new build")
    p.add_argument("exe", type=Path, nargs="?", help="default: find eldenring.exe in your Steam libraries")
    sub.add_parser("builds", help="list ingested builds")
    p = sub.add_parser("port", help="carry labels from one build to another by signature")
    p.add_argument("src")
    p.add_argument("dst")
    p = sub.add_parser("harvest", help="propose names from embedded qualified-name strings")
    p.add_argument("--apply", action="store_true", help="write proposals (default: dry run)")
    p.add_argument("--build")
    sub.add_parser("serve", help="run the MCP server on stdio")
    a = ap.parse_args(argv)
    ws = Workspace(a.home)
    if a.cmd == "ingest":
        exe = a.exe
        if exe is None:
            from .steam import find_game
            exe = find_game()
            if exe is None:
                ap.error("could not find eldenring.exe in any Steam library; pass its path")
            print(f"found {exe}", file=sys.stderr)
        print(json.dumps(ws.ingest(exe, log=lambda m: print(m, file=sys.stderr)), indent=2))
    elif a.cmd == "builds":
        for k in ws.build_keys():
            m = ws.build(k).meta
            print(k, m.get("steam_buildid"), m["ingested_at"], m.get("manifest_cid", "-"))
    elif a.cmd == "port":
        print(json.dumps(ws.port_labels(ws.build(a.src), ws.build(a.dst)), indent=2))
    elif a.cmd == "harvest":
        print(json.dumps(ws.harvest(ws.build(a.build), dry_run=not a.apply), indent=2))
    elif a.cmd == "serve":
        from .server import make_server
        make_server(ws).run("stdio")
