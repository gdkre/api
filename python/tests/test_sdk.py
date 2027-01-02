from __future__ import annotations

import _thread
import json
import threading
from pathlib import Path
from typing import Any

import gdk
import pytest
from conftest import TOKEN, VA, Desktop, MockServer, Request, Response, serve


def test_functions_and_targets(desktop: tuple[MockServer, Desktop]) -> None:
    server, _ = desktop
    with gdk.connect(addr=server.address, token=TOKEN) as session:
        assert session.backend == "ipc"
        view = session.functions
        assert len(view) == 2
        assert view[0].name == "main"
        assert view[-1].name == "helper"
        assert [entry.name for entry in view[::-1]] == ["helper", "main"]
        by_address = view[VA].address
        by_hex = view[f"{VA:#x}"].address
        by_name = view["main"].address
        assert by_address == by_hex == by_name == VA
        assert VA in view
        assert "main" in view
        assert view[0] in view
        assert view.at(VA + 1000) is None
        assert next(iter(view.search("MAIN"))).name == "main"
        assert json.loads(view[0].to_json()) == view[0].to_dict()
        assert view[0].is_entry_point
        assert not view[0].is_thunk
        assert view[0].is_export
        with pytest.raises(KeyError):
            view["missing"]
        with pytest.raises(IndexError):
            view[-100]
        assert view[0].disasm()[0].address == VA
        assert view[0].callers()[0]["source"] == VA + 16
        assert view[0].llil()["tier"] == "llil"
        symbol = session.exports[0]
        assert isinstance(symbol, gdk.Symbol)
        assert session.decompile(symbol)["source_va"] == [VA]
        results = session.decompile_many(["main", view[0]])
        assert [result["lines"] for result in results] == [["return 0;"]] * 2
    assert session.closed
    assert view[0].name == "main"  # Snapshot metadata survives the session.
    with pytest.raises(gdk.GdkError, match="closed") as raised:
        view[0].disasm()
    assert raised.value.code == "session_closed"


def test_views_and_metadata(desktop: tuple[MockServer, Desktop]) -> None:
    server, _ = desktop
    with gdk.connect(addr=server.address, token=TOKEN) as session:
        info = session.info()
        assert info["bitness"] == 64
        assert info["image_base"] == 0x140000000
        assert info["entry_point"] == VA
        sections = session.sections
        assert len(sections) == 1
        assert ".text" in sections
        assert sections[0].name == ".text"
        assert sections[".text"].address == VA
        assert len(sections.search("TEXT")) == 1
        strings = session.strings
        assert len(strings) == 1
        assert strings[VA + 8]["value"] == "AB"
        assert len(strings.search("ab")) == 1
        assert len(session.symbols) == 1
        assert len(session.exports) == 1
        assert len(session.imports) == 0
        types = session.types
        assert len(types) == 1
        assert types["user:Header"]["kind"] == "c_struct"
        assert len(types.search("header")) == 1
        bookmarks = session.bookmarks
        assert len(bookmarks) == 1
        assert bookmarks["entry"].address == VA
        assert len(bookmarks.search("entry")) == 1
        assert session.tools()[0]["name"] == "example"


def test_memory_tools_and_errors(desktop: tuple[MockServer, Desktop]) -> None:
    server, state = desktop
    with gdk.connect(addr=server.address, token=TOKEN) as session:
        assert session.read("main", 7) == b"example"
        assert session.cstr("main") == "example"
        assert session.utf16(VA + 8) == "AB"
        assert session.u16(VA) == int.from_bytes(b"ex", "little")
        assert session.ptr(VA) == int.from_bytes(b"example\0", "little")
        assert session.find_bytes("48 8B ?? 22") == [VA + 14]
        with pytest.raises(gdk.GdkError, match="Expected"):
            session.find_bytes("zz")
        with pytest.raises(gdk.GdkError) as raised:
            session.patch(VA, b"\x00")
        assert raised.value.code == "read_only"
        assert raised.value.remediation == "Use a writable session."
        arguments = {"items": [1, None, True, 2.5]}
        assert session.call_tool("example", data=arguments) == {
            "data": arguments,
        }
        with pytest.raises(gdk.GdkError, match="finite"):
            session.call_tool("example", value=float("nan"))
        with pytest.raises(gdk.GdkError, match="64-bit"):
            session.call_tool("example", value=1 << 80)
        assert not state.patches


def test_writable_patch_ui_and_log(desktop: tuple[MockServer, Desktop]) -> None:
    server, state = desktop
    state.read_only = False
    with gdk.connect(addr=server.address, token=TOKEN) as session:
        session.patch("main", b"\x90\x90")
        assert state.patches == [
            {"op": "patch_bytes", "target": "main", "hex_bytes": "9090"}
        ]
        assert session.ui.current_va == VA
        selected = session.ui.selected_function
        assert selected is not None
        assert selected.name == "main"
        assert selected.address == VA
        session.ui.goto(selected)
        assert state.gotos[-1]["target"] == hex(VA)
        session.log.info("started")
        session.log.warn("careful")
        session.log.error("failed")
        assert [entry["level"] for entry in state.logs] == [
            "info",
            "warn",
            "error",
        ]
        with pytest.raises(gdk.GdkError) as raised:
            session.assemble(VA, "nop")
        assert raised.value.code == "unsupported"


def test_disassembly_and_decompile_tiers(
    desktop: tuple[MockServer, Desktop],
) -> None:
    server, _ = desktop
    with gdk.connect(addr=server.address, token=TOKEN) as session:
        function = session.functions[0]
        assert function.disasm()[0]["mnemonic"] == "ret"
        for attribute in ("blocks", "edges"):
            with pytest.raises(gdk.GdkError) as raised:
                getattr(function, attribute)
            assert raised.value.code == "unsupported"
        tiers = {
            "decompile": function.decompile,
            "llil": function.llil,
            "mlil": function.mlil,
            "hlil": function.hlil,
            "pseudo_c": function.pseudo_c,
            "pseudo_cpp": function.pseudo_cpp,
            "pseudo_rust": function.pseudo_rust,
        }
        expected = {
            "decompile": "c",
            "llil": "llil",
            "mlil": "mlil",
            "hlil": "hlil",
            "pseudo_c": "c",
            "pseudo_cpp": "cpp",
            "pseudo_rust": "rust",
        }
        for name, method in tiers.items():
            assert method()["tier"] == expected[name]
        xref = session.xrefs(function)[0]
        assert xref["source"] == VA + 16
        assert xref["target"] == VA
        assert xref["containing_function"] == VA + 16
        assert function.callees()[0]["kind"] == "call"
        invalid_direction: Any = "sideways"
        with pytest.raises(gdk.GdkError) as raised:
            session.xrefs(function, invalid_direction)
        assert raised.value.code == "invalid_direction"


def test_scan_overlap(desktop: tuple[MockServer, Desktop]) -> None:
    server, state = desktop
    boundary = 256 * 1024
    state.data = bytearray(boundary + 9)
    state.data[boundary - 1 : boundary + 2] = b"\x48\x8b\x22"
    with gdk.connect(addr=server.address, token=TOKEN) as session:
        assert session.find_bytes("48 ?? 22") == [VA + boundary - 1]


def test_atomic_request_and_exception_rollback(
    desktop: tuple[MockServer, Desktop],
) -> None:
    server, state = desktop
    with gdk.connect(addr=server.address, token=TOKEN) as session:
        with session.transaction("example") as transaction:
            transaction.rename("main", "entry")
            transaction.rename_local(VA, "v1", "count")
            transaction.retype_local(VA, "count", "int")
            transaction.comment(VA, "Example")
            transaction.signature(VA, "int entry(void)")
            transaction.define_types("struct point { int x; int y; };")
            transaction.apply_type(VA + 16, "struct point")
            transaction.bookmark(VA, "entry")
            transaction.remove_bookmark(VA + 16)
            transaction.patch(VA + 1, b"\x00")
            transaction.assemble(VA + 16, "nop; ret", available_size=8)
            assert not state.transactions
        assert len(state.transactions) == 1
        request = state.transactions[0]
        assert request["op"] == "transaction"
        assert request["label"] == "example"
        edits = request["edits"]
        assert [edit["op"] for edit in edits] == [
            "rename_symbol",
            "rename_local",
            "set_local_type",
            "set_comment",
            "set_function_signature",
            "define_types",
            "apply_type",
            "add_bookmark",
            "remove_bookmark",
            "patch_bytes",
            "patch_instruction",
        ]
        assert edits[-1] == {
            "op": "patch_instruction",
            "target": hex(VA + 16),
            "assembly": "nop; ret",
            "available_size": 8,
        }
        with session.transaction() as empty:
            assert empty is not None
        assert len(state.transactions) == 1
        with pytest.raises(gdk.GdkError, match="single-use"):
            transaction.rename(VA, "closed")

        def cancel(pending: gdk.Transaction) -> None:
            with pending:
                pending.bookmark(VA, "cancelled")
                raise RuntimeError("cancel")

        with pytest.raises(RuntimeError, match="cancel"):
            cancel(session.transaction())
        assert len(state.transactions) == 1


def test_discovery_and_daemon_forwarding(
    desktop: tuple[MockServer, Desktop],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server, _ = desktop
    monkeypatch.setenv("GDK_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("GDK_IPC_ADDR", raising=False)
    monkeypatch.delenv("GDK_IPC_TOKEN", raising=False)
    daemon = tmp_path / "daemon"
    daemon.mkdir()
    (daemon / "desktop-1.json").write_text(
        json.dumps({"id": "desktop-1", "addr": server.address, "token": TOKEN})
    )
    (daemon / "desktop-2.json").write_text(
        json.dumps(
            {"id": "desktop-2", "addr": "192.0.2.1:1234", "token": TOKEN}
        )
    )

    def dispatch(request: Request) -> Response:
        if request["op"] == "list_sessions":
            return {
                "status": "ok",
                "data": {"sessions": [{"id": "session-1", "name": "headless"}]},
            }
        assert request["op"] == "forward"
        assert request["session"] == "session-1"
        assert request["worker_request"]["op"] == "functions"
        return {"status": "ok", "data": {"functions": []}}

    with serve(dispatch) as headless:
        (daemon / "state.json").write_text(
            json.dumps({"addr": headless.address, "token": TOKEN})
        )
        listed = gdk.sessions()
        assert [entry["kind"] for entry in listed] == ["desktop", "headless"]
        assert all(TOKEN not in entry.to_json() for entry in listed)
        with pytest.raises(gdk.GdkError) as raised:
            gdk.connect()
        assert raised.value.code == "ambiguous_session"
        with gdk.connect("desktop") as session:
            assert session.functions[0].name == "main"
        with gdk.connect("headless") as session:
            assert len(session.functions) == 0
            with pytest.raises(gdk.GdkError, match="not supported"):
                session.read(VA, 1)
        monkeypatch.setenv("GDK_IPC_ADDR", server.address)
        monkeypatch.setenv("GDK_IPC_TOKEN", TOKEN)
        with gdk.connect() as session:
            assert session.functions[0].name == "main"


def test_connection_authentication_and_loopback(
    desktop: tuple[MockServer, Desktop],
) -> None:
    server, _ = desktop
    with pytest.raises(gdk.GdkError) as raised:
        gdk.connect(addr=server.address, token="example-invalid")
    assert raised.value.code == "auth_required"
    with pytest.raises(gdk.GdkError) as raised:
        gdk.connect(addr="192.0.2.1:1234", token=TOKEN)
    assert raised.value.code == "invalid_endpoint"
    with pytest.raises(gdk.GdkError) as raised:
        gdk.connect("desktop", addr=server.address, token=TOKEN)
    assert raised.value.code == "invalid_endpoint"


def test_signals_interrupt_an_idle_response() -> None:
    release = threading.Event()

    def dispatch(request: Request) -> Response:
        if request["op"] == "info":
            release.wait(5)
        return {"ok": True, "data": {}}

    with (
        serve(dispatch) as server,
        gdk.connect(addr=server.address, token=TOKEN) as session,
    ):
        interrupt = threading.Timer(0.15, _thread.interrupt_main)
        interrupt.start()
        try:
            with pytest.raises(KeyboardInterrupt):
                session.info()
        finally:
            release.set()
            interrupt.cancel()
            interrupt.join()


def test_events_and_script_metadata(capsys: pytest.CaptureFixture[str]) -> None:
    @gdk.script("example", description="Emit a test result")
    def example() -> None:
        gdk.emit_event({"kind": "progress", "percent": 100})
        gdk.emit_result({"answer": 42})

    @gdk.script()
    def default_name() -> None:
        pass

    assert example.__gdk_script__.name == "example"  # type: ignore[attr-defined]
    default_metadata = default_name.__gdk_script__  # type: ignore[attr-defined]
    assert default_metadata.name == "default_name"
    example()
    lines = capsys.readouterr().out.split("\n")[:2]
    assert all(line.startswith("\x1eGDK_EVENT\x1f") for line in lines)
    assert json.loads(lines[1].split("\x1f", 1)[1]) == {
        "kind": "result",
        "payload": {"answer": 42},
    }
