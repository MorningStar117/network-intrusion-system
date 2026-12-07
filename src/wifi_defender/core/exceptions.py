"""Meaningful exception types. Catch these at service boundaries, never bare Exception."""

from __future__ import annotations


class WifiDefenderError(Exception):
    """Base class for all application errors."""


class ConfigError(WifiDefenderError):
    """Settings are invalid. `problems` lists every individual validation failure."""

    def __init__(self, problems: list[str]) -> None:
        self.problems = list(problems)
        super().__init__("; ".join(self.problems))


class DatabaseError(WifiDefenderError):
    """A database operation failed or the database is not usable."""


class MigrationError(DatabaseError):
    """A schema migration failed, was tampered with, or the database is newer than the app."""
