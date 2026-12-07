"""Diagnostic checks (FR-002, FR-004). Each failure carries actionable guidance."""

from __future__ import annotations

import ctypes
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass

from ..app import AppContext
from ..capture.adapter_manager import AdapterInfo, list_adapters
from ..capture.npcap_check import NpcapStatus, check_npcap


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: str            # "OK" | "WARN" | "FAIL" | "INFO"
    message: str
    guidance: str = ""


def _is_admin() -> bool | None:
    try:
        if sys.platform.startswith("win"):
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return None


def run_diagnostics(ctx: AppContext,
                    adapters_provider: Callable[[], list[AdapterInfo]] | None = None,
                    npcap: NpcapStatus | None = None,
                    is_admin: bool | None | str = "auto") -> list[CheckResult]:
    results: list[CheckResult] = []

    results.append(CheckResult("Python", "OK" if sys.version_info >= (3, 11) else "WARN",
                               f"Python {sys.version.split()[0]}",
                               "" if sys.version_info >= (3, 11) else "Python 3.11 is the target."))

    st = npcap or check_npcap()
    if not st.applicable:
        results.append(CheckResult("Npcap", "INFO", st.detail))
    elif st.installed:
        results.append(CheckResult("Npcap", "OK", st.detail))
    else:
        results.append(CheckResult("Npcap", "FAIL", st.detail, st.guidance))

    admin = _is_admin() if is_admin == "auto" else is_admin
    if admin is None:
        results.append(CheckResult("Privileges", "INFO", "Could not determine privilege level."))
    elif admin:
        results.append(CheckResult("Privileges", "OK", "Running with administrator privileges."))
    else:
        results.append(CheckResult(
            "Privileges", "WARN", "Not running as administrator.",
            "Capture may be refused. If starting capture fails, run Wi-Fi Defender as "
            "administrator or reinstall Npcap allowing non-administrators to capture."))

    try:
        adapters = list_adapters(adapters_provider)
        usable = [a for a in adapters if not a.is_loopback]
        if not usable:
            results.append(CheckResult(
                "Adapters", "FAIL", "No non-loopback network adapter was found.",
                "Connect to a Wi-Fi network and check that the adapter is enabled."))
        elif not any(a.wireless_hint for a in usable):
            results.append(CheckResult(
                "Adapters", "WARN", f"{len(usable)} adapter(s) found, none looks wireless "
                "(name-based guess only).", "Select the Wi-Fi adapter manually."))
        else:
            results.append(CheckResult("Adapters", "OK", f"{len(usable)} usable adapter(s) found."))
    except Exception as exc:
        results.append(CheckResult("Adapters", "FAIL", str(exc),
                                   "Install Npcap and restart the application."))

    problems = ctx.database.integrity_check()
    results.append(CheckResult(
        "Database", "FAIL" if problems else "OK",
        "; ".join(problems[:3]) if problems else f"Healthy (schema v{ctx.schema_version}).",
        "Restore from a backup." if problems else ""))
    for w in ctx.warnings:
        results.append(CheckResult("Settings", "WARN", w))
    return results
