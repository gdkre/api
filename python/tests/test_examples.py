from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from conftest import TOKEN, VA, Desktop, MockServer

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
EVENT_MARKER = "\x1eGDK_EVENT\x1f"


def run_example(
    script: str, arguments: list[str], server: MockServer
) -> subprocess.CompletedProcess[str]:
    environment = os.environ.copy()
    environment["GDK_IPC_ADDR"] = server.address
    environment["GDK_IPC_TOKEN"] = TOKEN
    return subprocess.run(
        [sys.executable, str(EXAMPLES / script), *arguments],
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def result_events(output: str) -> list[object]:
    events: list[object] = []
    for line in output.split("\n"):
        if line.startswith(EVENT_MARKER):
            events.append(json.loads(line[len(EVENT_MARKER) :]))
    return events


def test_xor_decrypt_example(desktop: tuple[MockServer, Desktop]) -> None:
    server, _ = desktop
    completed = run_example(
        "xor_decrypt.py",
        ["--address", "main", "--length", "7", "--key", "0"],
        server,
    )
    assert completed.returncode == 0, completed.stderr
    assert result_events(completed.stdout) == [
        {"kind": "result", "payload": {"decoded_hex": b"example".hex()}}
    ]


def test_call_graph_example(desktop: tuple[MockServer, Desktop]) -> None:
    server, _ = desktop
    completed = run_example("call_graph.py", [], server)
    assert completed.returncode == 0, completed.stderr
    graph = {"main": [str(VA)], "helper": [str(VA)]}
    assert result_events(completed.stdout) == [
        {"kind": "result", "payload": graph}
    ]
    printed = "\n".join(
        line
        for line in completed.stdout.split("\n")
        if not line.startswith(EVENT_MARKER)
    )
    assert json.loads(printed) == graph


def test_batch_decompile_example(
    desktop: tuple[MockServer, Desktop], tmp_path: Path
) -> None:
    server, _ = desktop
    output = tmp_path / "decompilation.json"
    completed = run_example(
        "batch_decompile.py", ["--output", str(output)], server
    )
    assert completed.returncode == 0, completed.stderr
    results = json.loads(output.read_text())
    assert len(results) == 2
    assert all(result["lines"] == ["return 0;"] for result in results)
    assert all(result["tier"] == "c" for result in results)


def test_apply_type_example(desktop: tuple[MockServer, Desktop]) -> None:
    server, state = desktop
    completed = run_example("apply_type.py", ["main", "struct example"], server)
    assert completed.returncode == 0, completed.stderr
    assert len(state.transactions) == 1
    edits = state.transactions[0]["edits"]
    assert [edit["op"] for edit in edits] == ["apply_type", "set_comment"]
    assert edits[0]["target"] == "main"
    assert edits[0]["c_type"] == "struct example"
