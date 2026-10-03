from pathlib import Path

from erdgraph import steam


def test_wsl_path_translation():
    assert steam._wsl_path(r"F:\SteamLibrary") == Path("/mnt/f/SteamLibrary")
    assert steam._wsl_path(r"C:\Program Files (x86)\Steam") == Path("/mnt/c/Program Files (x86)/Steam")


def test_library_vdf_parsing(tmp_path, monkeypatch):
    root = tmp_path / "Steam"
    lib = tmp_path / "Lib"
    (root / "steamapps").mkdir(parents=True)
    game = lib / "steamapps/common/ELDEN RING/Game"
    game.mkdir(parents=True)
    (game / "eldenring.exe").write_bytes(b"MZ")
    (root / "steamapps/libraryfolders.vdf").write_text(
        f'"libraryfolders"\n{{\n "0" {{ "path" "{root}" }}\n "1" {{ "path" "{lib}" }}\n}}\n')
    monkeypatch.setattr(steam, "steam_roots", lambda: [root])
    assert steam.find_game() == game / "eldenring.exe"
