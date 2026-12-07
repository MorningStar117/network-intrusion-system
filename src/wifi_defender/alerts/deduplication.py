"""Pure deduplication decisions (plan 8, SRS FR-070). No I/O, fully testable.

Within `cooldown` repeats are silent (just counted). After the cooldown but while the earlier
event is still open and inside `merge_window`, the event is merged as a recurrence (renotifies once).
A higher severity at any time escalates. Otherwise a new event is created.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class OpenEvent:
    event_id: str
    severity_rank: int
    last_ts: float
    last_notified_ts: float
    pending: int = 0              # occurrences not yet written to the database
    last_flush: float = 0.0


def decide(state: OpenEvent | None, severity_rank: int, ts: float, cooldown: float,
           merge_window: float, still_open: bool = True) -> str:
    """Return 'new' | 'silent' | 'escalate' | 'recurred'."""
    if state is None or not still_open or ts - state.last_ts > merge_window:
        return "new"
    if severity_rank > state.severity_rank:
        return "escalate"
    if ts - state.last_notified_ts < cooldown:
        return "silent"
    return "recurred"
