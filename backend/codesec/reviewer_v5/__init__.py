"""Conversational V5: one project review over a sealed, paged evidence set."""

from codesec.review_contract import EnginePin, EngineRoute

ROUTE = EngineRoute(
    pin=EnginePin(id="conversation-v4-v5", build="1", contract=1),
    stages=("read", "assess", "observe", "classify", "consolidate", "report"),
)
