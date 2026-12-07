"""Support bundle: a zip you can attach to a bug report. Contains NO database, packets or credentials."""

from __future__ import annotations

import json
import platform
import sys
import zipfile
from dataclasses import asdict
from pathlib import Path

from .. import __version__
from ..app import AppContext
from ..core.logging_config import redact
from .health_service import run_diagnostics

LOG_TAIL_LINES = 800


def create_support_bundle(ctx: AppContext, dest: Path) -> Path:
    results = run_diagnostics(ctx)
    lines = [f"Wi-Fi Defender {__version__}", f"Python {sys.version.split()[0]} on {platform.platform()}",
             f"Database schema v{ctx.schema_version}", "", "DIAGNOSTICS"]
    lines += [f"[{r.status}] {r.name}: {r.message}" + (f"  -> {r.guidance}" if r.guidance else "") for r in results]
    settings = redact(json.dumps(asdict(ctx.settings), indent=2))
    tail = ""
    if ctx.log_file.exists():
        tail = redact("\n".join(ctx.log_file.read_text(encoding="utf-8", errors="replace").splitlines()[-LOG_TAIL_LINES:]))
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("diagnostics.txt", "\n".join(lines))
        z.writestr("settings.json", settings)
        z.writestr("log_tail.txt", tail)
        z.writestr("README.txt", "Contains diagnostics, settings and the recent (credential-redacted) log. "
                                 "It does not contain the database, packet data or router credentials. "
                                 "Review before sharing: settings may include IP/MAC addresses you entered.")
    return dest
