from __future__ import annotations

import sys
from pathlib import Path

import gdk
import pytest


def test_direct_engine() -> None:
    """Run against the installed engine with: pytest tests/test_direct.py."""
    with gdk.open(sys.executable, mode="fast") as session:
        assert session.backend == "direct"
        info = session.info()
        assert info["bitness"] in (32, 64)
        assert isinstance(info["image_base"], int)
        assert info["entry_point"] is None or isinstance(
            info["entry_point"], int
        )
        function = session.functions[0]
        assert function.address in session.functions
        assert function in session.functions
        assert isinstance(function.is_entry_point, bool)
        assert function.disasm()
        assert function.blocks
        assert function.edges
        assert function.decompile()["lines"]
        for tier in ("c", "cpp", "rust", "llil", "mlil", "hlil"):
            assert function.decompile(tier)["tier"] == tier
        assert function.pseudo_c()["tier"] == "c"
        assert function.pseudo_cpp()["tier"] == "cpp"
        assert function.pseudo_rust()["tier"] == "rust"
        assert (
            len(session.decompile_many([function, session.functions[1]])) == 2
        )
        assert session.read(function, 1)
        assert session.u32(function) == int.from_bytes(
            session.read(function, 4), "little"
        )
        assert session.ptr(function) >= 0
        assert session.find_bytes("48 83")
        assert session.sections
        assert session.sections[0].name
        assert len(session.strings) > 0
        assert len(session.symbols) == len(session.imports) + len(
            session.exports
        )
        assert session.xrefs(function)
        assert isinstance(function.callers(), list)
        assert isinstance(function.callees(), list)
        tools = session.tools()
        assert tools
        tool = tools[0].to_dict()
        assert isinstance(tool["name"], str)
        assert isinstance(tool["is_write"], bool)
        if any(item["name"] == "get_image_summary" for item in tools):
            summary = session.call_tool("get_image_summary")
            assert isinstance(summary, dict)


def test_direct_views_memory_and_edits() -> None:
    with gdk.open(sys.executable, mode="fast") as session:
        function = session.functions[0]
        address = function.address
        original = session.read(address, 4)
        assert original
        session.patch(address, b"\x90" * 4)
        assert session.read(address, 4) == b"\x90" * 4
        assembled = session.assemble(address, "nop; nop; ret")
        assert assembled == b"\x90\x90\xc3"
        session.patch(address, assembled)
        assert address in session.find_bytes("90 90 c3")
        ascii_string = next(
            (
                item
                for item in session.strings
                if item["encoding"] == "ascii" and item["value"]
            ),
            None,
        )
        if ascii_string is not None:
            assert session.cstr(ascii_string) == ascii_string["value"]
        sections = session.sections
        assert sections[".text"].name == ".text"
        assert len(sections.search("text")) >= 1
        assert len(session.functions.search("sub_")) >= 0
        assert len(session.strings.search("")) == len(session.strings)
        assert session.symbols[0].kind in ("import", "export")
        with pytest.raises(gdk.GdkError) as raised:
            _ = session.types
        assert raised.value.code == "unsupported"
        with pytest.raises(gdk.GdkError) as raised:
            _ = session.bookmarks
        assert raised.value.code == "unsupported"
        with pytest.raises(gdk.GdkError) as raised:
            _ = session.ui.current_va
        assert raised.value.code == "unsupported"
        with pytest.raises(gdk.GdkError) as raised:
            session.log.info("example")
        assert raised.value.code == "unsupported"
        with (
            pytest.raises(gdk.GdkError) as raised,
            session.transaction("example") as transaction,
        ):
            transaction.rename(function, "renamed")
        assert raised.value.code == "unsupported"


def test_direct_from_bytes_and_lazy_analysis() -> None:
    data = Path(sys.executable).read_bytes()
    with gdk.open(sys.executable, mode="fast", analyze=False) as session:
        with pytest.raises(gdk.GdkError) as raised:
            _ = session.functions
        assert raised.value.code == "analysis_required"
        session.analyze()
        assert len(session.functions) > 0
    with gdk.from_bytes(data, mode="fast") as session:
        assert session.backend == "direct"
        assert len(session.functions) > 0
        assert session.info()["bitness"] in (32, 64)
    with pytest.raises(gdk.GdkError, match="not supported"):
        gdk.open_project("example.gdkp")
