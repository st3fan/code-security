"""Conversational V4: context-aware exploration of pinned source."""

from codesec.review_contract import EnginePin, EngineRoute

ROUTE = EngineRoute(
    pin=EnginePin(id="conversation-v4-v4", build="1", contract=1),
    stages=("read", "assess", "observe", "classify", "consolidate", "report"),
)
