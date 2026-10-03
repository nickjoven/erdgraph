import pytest

from erdgraph.undname import undname_type


@pytest.mark.parametrize("mangled,expected", [
    (".?AVWorldChrManImp@CS@@", "CS::WorldChrManImp"),
    (".?AUFoo@@", "Foo"),
    (".?AV?$CSFixedList@VSummonMsgData@CS@@$03@CS@@", "CS::CSFixedList<CS::SummonMsgData, 4>"),
    (".?AV?$_FD4Singleton_Flags@V?$FD4Singleton@VWorldChrManDbg@CS@@VWorldChrManDbgImp@2@@FD4@@$0A@$0A@@FD4@@",
     "FD4::_FD4Singleton_Flags<FD4::FD4Singleton<CS::WorldChrManDbg, CS::WorldChrManDbgImp>, 0, 0>"),
    (".?AV?$CSEzVoidTask@VCSEzTask@CS@@VFieldArea@2@@CS@@", "CS::CSEzVoidTask<CS::CSEzTask, CS::FieldArea>"),
    (".?AV?$Holder@PEAVThing@@_N@@", "Holder<Thing *, bool>"),
])
def test_undname(mangled, expected):
    assert undname_type(mangled) == expected


def test_unsupported_raises():
    with pytest.raises((ValueError, IndexError, KeyError)):
        undname_type(".?AV?$_Binder@U_Unforced@std@@AEAP8X@@EAAXXZ@std@@")
