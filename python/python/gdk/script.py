"""Declarative metadata for a Python session entry point."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol, TypeVar, cast

F = TypeVar("F", bound=Callable[..., object])


class ScriptFunction(Protocol):
    """Callable carrying metadata declared by ``@gdk.script``."""

    __gdk_script__: ScriptMetadata


@dataclass(frozen=True)
class ScriptMetadata:
    """Name and description shown for a script entry point."""

    name: str
    description: str


def script(
    name: str | None = None, *, description: str = ""
) -> Callable[[F], F]:
    """Mark an entry point without running it or changing its signature."""

    def decorate(function: F) -> F:
        metadata = ScriptMetadata(name or function.__name__, description)
        cast(ScriptFunction, function).__gdk_script__ = metadata
        return function

    return decorate
