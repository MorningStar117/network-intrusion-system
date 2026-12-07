# Developer guide

Setup: `scripts\dev_setup.ps1` (Windows) or `pip install -e ".[dev]"`. Checks: `pytest`, `ruff check .`, `mypy` (strict; Qt glue in `ui/` has relaxed typing).
Headless GUI tests: `QT_QPA_PLATFORM=offscreen` (set in `tests/conftest.py`). Each test gets its own `WIFI_DEFENDER_HOME`.

## Adding things
* **Detector:** subclass `detection.base.Detector`, return `DetectionEvent`s (category, rule_id, severity, plain-language description that says "possible", `evidence` dict, `limitations`, a stable `dedup_key`), register in `DetectionEngine`. Add positive, negative, boundary, malformed and false-positive tests.
* **Migration:** add `storage/migrations/000N_name.sql` (contiguous numbers; never edit applied files - checksums are verified). Update tests that assert the schema version dynamically.
* **Router connector:** subclass `network_control.base.RouterConnector`; implement `test_connection`, `get_capabilities` and only the operations the device really supports; return `confirmed_blocked=True` only when the router reports the restriction active; raise `ConnectorTimeout` when the outcome is unknown. Add it to `ControllerManager.configure`, document in `ROUTER_SUPPORT.md` with lab evidence.
* **Setting:** add to `Settings` + validation (`core/config.py`); the Settings screen builds itself from the dataclass (add a label in `settings_page.LABELS`). Never add secrets.

## Conventions
UTC ISO-8601 'Z' timestamps in the DB; epoch seconds in memory. Metadata only - never add a payload field to `PacketRecord`. Heavy work never in the capture callback. UI never touches Scapy or vendor code. Status is always text, not colour alone.

## Tools
`python -m wifi_defender --demo` (simulated traffic, separate DB) - `python -m wifi_defender.tools.evaluate` (simulated evaluation) - `scripts\build_windows.ps1`.
`legacy/` keeps the original prototype for reference only; delete it after the Windows acceptance checklist passes.
