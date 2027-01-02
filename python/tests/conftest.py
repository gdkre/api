from __future__ import annotations

import json
import socketserver
import threading
from collections.abc import Callable, Generator, Iterator
from contextlib import contextmanager, suppress
from typing import Any

import pytest

Request = dict[str, Any]
Response = dict[str, Any]
Dispatch = Callable[[Request], Response]
VA = 0x401000
TOKEN = "example-token"


class MockServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, dispatch: Dispatch) -> None:
        self.dispatch = dispatch
        self.requests: list[Request] = []
        super().__init__(("127.0.0.1", 0), Handler)

    @property
    def address(self) -> str:
        host, port = self.server_address[:2]
        return f"{host!s}:{port}"


class Handler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        server: MockServer = self.server  # type: ignore[assignment]
        frame = json.loads(self.rfile.readline())
        request = frame["request"]
        server.requests.append(request)
        if frame["token"] != TOKEN:
            response = {
                "ok": False,
                "error": {"code": "auth_required", "message": "Bad token"},
            }
        else:
            response = server.dispatch(request)
        # Signal tests deliberately interrupt the client before the response.
        with suppress(OSError):
            self.wfile.write(json.dumps(response).encode() + b"\n")


@contextmanager
def serve(dispatch: Dispatch) -> Generator[MockServer, None, None]:
    with MockServer(dispatch) as server:
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}
        )
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


class Desktop:
    def __init__(self) -> None:
        self.data = bytearray(
            b"example\0A\x00B\x00\0\0\x48\x8b\x10\x22" + bytes(32)
        )
        self.functions = [
            {
                "address": hex(VA),
                "name": "main",
                "size": 16,
                "is_entry_point": True,
                "is_thunk": False,
                "is_import": False,
                "is_export": True,
            },
            {"address": hex(VA + 16), "name": "helper", "size": 8},
        ]
        self.transactions: list[Request] = []
        self.patches: list[Request] = []
        self.logs: list[Request] = []
        self.gotos: list[Request] = []
        self.read_only = True

    def __call__(self, request: Request) -> Response:
        op = request["op"]
        if op == "ping":
            return {
                "ok": True,
                "data": {
                    "name": "example",
                    "binary": "example.exe",
                    "project": None,
                    "read_only": self.read_only,
                    "attachable": True,
                },
            }
        if op == "info":
            return {
                "ok": True,
                "data": {
                    "bitness": 64,
                    "image_base": hex(0x140000000),
                    "entry_point": hex(VA),
                    "function_count": len(self.functions),
                },
            }
        if op == "functions":
            return {"ok": True, "data": {"functions": self.functions}}
        if op == "sections":
            return {
                "ok": True,
                "data": {
                    "sections": [
                        {
                            "name": ".text",
                            "va": hex(VA),
                            "raw_size": len(self.data),
                        }
                    ]
                },
            }
        if op == "symbols":
            if request.get("kind") == "import":
                return {"ok": True, "data": {"symbols": []}}
            return {
                "ok": True,
                "data": {
                    "symbols": [
                        {"address": hex(VA), "name": "main", "kind": "export"}
                    ]
                },
            }
        if op == "strings":
            return {
                "ok": True,
                "data": {
                    "strings": [
                        {
                            "address": hex(VA + 8),
                            "size": 4,
                            "encoding": "utf-16le",
                            "value": "AB",
                        }
                    ]
                },
            }
        if op == "types":
            return {
                "ok": True,
                "data": {
                    "types": [
                        {
                            "id": "user:Header",
                            "kind": "c_struct",
                            "origin": "user",
                            "source": "struct Header { int x; };",
                        }
                    ]
                },
            }
        if op == "bookmark_list":
            return {
                "ok": True,
                "data": {"bookmarks": [{"address": hex(VA), "label": "entry"}]},
            }
        if op == "read_bytes":
            target = request["target"]
            if target == "main":
                va = VA
            elif target == "helper":
                va = VA + 16
            else:
                va = int(target, 16)
            start = va - VA
            raw = self.data[start : start + request["length"]]
            return {
                "ok": True,
                "data": {"address": hex(va), "hex": raw.hex(" ")},
            }
        if op == "decompile":
            return {
                "ok": True,
                "data": {
                    "address": hex(VA),
                    "tier": request["tiers"][0],
                    "signature": None,
                    "lines": ["return 0;"],
                    "source_va": [hex(VA)],
                },
            }
        if op == "disasm":
            return {
                "ok": True,
                "data": {
                    "function_address": hex(VA),
                    "instructions": [{"address": hex(VA), "mnemonic": "ret"}],
                },
            }
        if op == "xrefs":
            return {
                "ok": True,
                "data": {
                    "xrefs": [
                        {
                            "source": hex(VA + 16),
                            "target": hex(VA),
                            "containing_function": hex(VA + 16),
                            "direction": "to",
                            "kind": "call",
                        }
                    ]
                },
            }
        if op == "transaction":
            self.transactions.append(request)
            return {"ok": True}
        if op == "patch_bytes":
            if self.read_only:
                return {
                    "ok": False,
                    "error": {
                        "code": "read_only",
                        "message": "Session is read-only",
                        "remediation": "Use a writable session.",
                    },
                }
            self.patches.append(request)
            return {"ok": True, "data": {"applied": True}}
        if op == "list_tools":
            return {
                "ok": True,
                "data": {
                    "tools": [
                        {
                            "name": "example",
                            "description": "Example tool",
                            "category": "example",
                            "source": "builtin",
                            "is_write": False,
                            "input_schema": {"type": "object"},
                        }
                    ]
                },
            }
        if op == "call_tool":
            return {
                "ok": True,
                "data": {
                    "session_id": "desktop-example",
                    "tool": request["tool"],
                    "source": "builtin",
                    "elapsed_ms": 1,
                    "result": request["args"],
                },
            }
        if op == "ui_current_va":
            return {"ok": True, "data": {"va": hex(VA), "value": VA}}
        if op == "ui_selected_function":
            return {
                "ok": True,
                "data": {"va": hex(VA), "value": VA, "name": "main"},
            }
        if op == "ui_goto":
            self.gotos.append(request)
            return {
                "ok": True,
                "data": {"action": "ui_goto", "address": request["target"]},
            }
        if op == "log":
            self.logs.append(request)
            return {"ok": True, "data": {"logged": True}}
        return {
            "ok": False,
            "error": {
                "code": "read_only",
                "message": "Session is read-only",
                "remediation": "Use a writable session.",
            },
        }


@pytest.fixture
def desktop() -> Iterator[tuple[MockServer, Desktop]]:
    state = Desktop()
    with serve(state) as server:
        yield server, state
