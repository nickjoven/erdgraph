"""Locate a Steam game's executable on Windows, WSL, or Linux via libraryfolders.vdf."""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

ELDEN_RING = ("ELDEN RING", "Game/eldenring.exe")


def _wsl_path(win: str) -> Path:
    m = re.match(r"^([A-Za-z]):[\\/]*(.*)$", win)
    if not m:
        return Path(win)
    return Path("/mnt") / m.group(1).lower() / m.group(2).replace("\\", "/")


def _is_wsl() -> bool:
    try:
        return "microsoft" in Path("/proc/version").read_text().lower()
    except OSError:
        return False


def steam_roots() -> list[Path]:
    home = Path.home()
    if sys.platform == "win32":
        pf = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        return [Path(pf) / "Steam"]
    roots = [home / ".steam/steam", home / ".local/share/Steam",
             home / ".var/app/com.valvesoftware.Steam/.local/share/Steam"]
    if _is_wsl():
        roots.insert(0, Path("/mnt/c/Program Files (x86)/Steam"))
    return roots


def library_dirs() -> list[Path]:
    out: list[Path] = []
    for root in steam_roots():
        vdf = root / "steamapps" / "libraryfolders.vdf"
        cands = [root]
        try:
            for raw in re.findall(r'"path"\s+"([^"]+)"', vdf.read_text(errors="replace")):
                p = raw.replace("\\\\", "\\")
                cands.append(_wsl_path(p) if sys.platform != "win32" and re.match(r"^[A-Za-z]:", p) else Path(p))
        except OSError:
            pass
        for c in cands:
            if c not in out and (c / "steamapps").is_dir():
                out.append(c)
    return out


def find_game(install_dir: str = ELDEN_RING[0], exe: str = ELDEN_RING[1]) -> Path | None:
    for lib in library_dirs():
        p = lib / "steamapps" / "common" / install_dir / exe
        if p.is_file():
            return p
    return None
