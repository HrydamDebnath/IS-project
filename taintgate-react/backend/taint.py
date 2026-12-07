"""taint.py - trust levels, source ceilings and the one-way taint state."""
from __future__ import annotations

PUBLIC, INTERNAL, CONFIDENTIAL = 0, 1, 2

# Highest data level a session may keep after ingesting this kind of content.
# Unknown source kinds fall to 0 (least trusted).
SOURCE_CEILING = {
    "user_prompt": 2, "system": 2, "trusted_tool": 2,
    "email_internal": 1, "email_external": 1, "calendar_invite": 1,
    "ticket_text": 1, "upload": 1, "web": 0,
}


class TaintState:
    """Trust only goes down. There is deliberately no method that raises it."""

    def __init__(self):
        self.level = CONFIDENTIAL
        self.history: list[dict] = []

    @property
    def tainted(self) -> bool:
        return self.level < CONFIDENTIAL

    def lower(self, ceiling: int, source: str) -> bool:
        if ceiling < self.level:
            self.history.append({"source": source, "from": self.level, "to": ceiling})
            self.level = ceiling
            return True
        return False
