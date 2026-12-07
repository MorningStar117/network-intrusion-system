"""Identity matching policy (plan 6.4). Names, IPs and vendors are never proof of identity."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MatchingPolicy:
    # A MAC that is randomised/"locally administered" may change or be spoofed. When False, such
    # a MAC never matches an existing device automatically (it becomes a new, Unknown device).
    allow_randomized_mac_match: bool = True
    # Controller client IDs are stronger evidence than MAC alone.
    prefer_controller_id: bool = True
