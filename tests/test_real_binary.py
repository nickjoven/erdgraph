"""Integration checks against a real executable. Set ERDGRAPH_TEST_EXE to enable."""
import os

import pytest

from erdgraph import image, rtti

EXE = os.environ.get("ERDGRAPH_TEST_EXE")
pytestmark = pytest.mark.skipif(not EXE, reason="ERDGRAPH_TEST_EXE not set")


@pytest.fixture(scope="module")
def img():
    return image.load(EXE)


def test_functions_from_pdata(img):
    fs = img.functions()
    assert len(fs) > 100_000
    assert all(s < e for s, e, _ in fs[:1000])


def test_rtti_recovers_known_classes(img):
    names = {c.name: c for c in rtti.recover(img).values()}
    assert "CS::WorldChrManImp" in names
    assert names["CS::WorldChrManImp"].vtables
    bij = names["CS::BreakInJoinSessionJob"]
    assert [b for b, _ in bij.bases][0] == ".?AVJoinSessionJobBase@CS@@"


def test_lua_bindings_and_harvest(tmp_path):
    from erdgraph.workspace import Workspace
    ws = Workspace(tmp_path)
    ws.ingest(__import__("pathlib").Path(EXE), log=lambda *_: None)
    b = ws.build()
    binds = ws.lua_bindings(b)
    assert len(binds) > 500
    names = {n for _, _, n in binds}
    assert {"HostDead", "OnIrregularLeaveSession", "StartClientLeaveAroundHost"} <= names
    assert len({h for _, h, _ in binds}) == len(binds)
    assert ws.harvest(b)["qualified_name_candidates"] > 300
