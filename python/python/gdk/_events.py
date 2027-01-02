"""Structured script output carried on the worker event stream."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ._gdk import JsonValue

WORKER_EVENT_MARKER = "\x1eGDK_EVENT\x1f"


def emit_event(event: Mapping[str, JsonValue]) -> None:
    """Emit one framed JSON event, distinct from ordinary script output."""
    print(
        WORKER_EVENT_MARKER
        + json.dumps(dict(event), ensure_ascii=False, allow_nan=False),
        flush=True,
    )


def emit_result(payload: JsonValue) -> None:
    """Emit an event with kind ``result`` and the given JSON payload."""
    emit_event({"kind": "result", "payload": payload})
