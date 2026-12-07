"""Command-line entry point: `wifi-defender` opens the GUI, `--check` runs headless."""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .app import bootstrap
from .core.exceptions import WifiDefenderError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="wifi-defender")
    parser.add_argument("--version", action="store_true", help="print version and exit")
    parser.add_argument("--demo", action="store_true",
                        help="open the GUI on SIMULATED traffic and a separate demo database")
    parser.add_argument("--check", action="store_true",
                        help="initialise settings/logging/database, report status, exit (no GUI)")
    args = parser.parse_args(argv)
    if args.version:
        print(f"Wi-Fi Defender {__version__}")
        return 0
    if args.demo:
        import os

        from .core import paths
        os.environ[paths.ENV_HOME] = str(paths.app_data_dir() / "demo")
    try:
        ctx = bootstrap()
    except WifiDefenderError as exc:
        print(f"Startup failed: {exc}", file=sys.stderr)
        return 2
    if args.check:
        print(f"OK  schema v{ctx.schema_version}  log={ctx.log_file}")
        for w in ctx.warnings:
            print(f"WARNING: {w}")
        ctx.close()
        return 0
    from .ui.main_window import run_gui  # imported lazily so --check works without Qt
    return run_gui(ctx, demo=args.demo)


if __name__ == "__main__":
    raise SystemExit(main())
