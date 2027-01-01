"""Structured event helpers shared with the GDK Desktop Python worker."""

from __future__ import annotations

import json
from typing import Any, Mapping

WORKER_EVENT_MARKER = "\x1eGDK_EVENT\x1f"


def emit_event(event: Mapping[str, Any]) -> None:
    """Emit a JSON event to the Desktop worker event stream."""
    print(WORKER_EVENT_MARKER + json.dumps(dict(event), ensure_ascii=False))
