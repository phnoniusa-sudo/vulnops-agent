from __future__ import annotations

from typing import Protocol


class Provider(Protocol):
    """Anything that turns (system, user) prompts into a text completion."""

    name: str

    def complete(self, system: str, user: str) -> str: ...
