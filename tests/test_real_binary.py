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
