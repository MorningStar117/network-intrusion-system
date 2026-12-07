# Architecture

```
 Npcap/Scapy (or Simulator)             Router connector (optional, Tier 2)
        |                                          |
  CaptureService  --bounded queue-->  worker       ControllerManager.sync()
  (callback only counts+enqueues)        |                 |
                                  MonitoringPipeline.on_packet
        +--------------+--------------+----------------+
   ObservationService  DetectionEngine  WindowAggregator
   (devices, DHCP,      ARP/DNS/DoS      1 s network + per-device windows
    ARP/PACKET)            |                  |            |
        |                  |             DeviceActivityStore  ML scorer (Isolation Forest)
   InventoryService        +-------> AlertService <-----------+
   (identity, history)               dedup / lifecycle / evidence
        |                                  |
   TrustService (append-only)       SQLite (migrated schema)  ->  CSV / HTML reports, tray notifications
        \________________  PyQt6 GUI (11 screens, reads services, never captures) ________________/
```

## Threads
* **Capture thread** (Scapy): callback only increments a counter and `put_nowait`s. Full queue => drop + count.
* **capture-worker**: normalise packet -> `MonitoringPipeline.on_packet` (observation, detectors, aggregation). A failing stage is isolated (counted + logged) and never stops the others.
* **pipeline-tick** (1/s): flush windows and alert counters, presence refresh, controller sync, retention, capture-failure and drop events.
* **GUI thread**: Qt widgets only. Blocking work (start/stop capture, adapter list, diagnostics, scan, training, connector calls) runs through `ui/background.py`; alert events cross threads via a Qt signal.
* SQLite: one serialized connection behind an RLock; all multi-row changes use transactions.

## Module map (plan layout)
`core` (config, logging, paths, pipeline) - `storage` (migrations, database, backup, retention) - `capture` (normaliser, service, adapters, Npcap check) - `discovery` (inventory, observation, ARP sweep, OUI) - `trust` - `detection` - `analytics` - `ml` - `alerts` - `network_control` (+ `adapters/mock.py`, `adapters/manual.py`) - `reporting` - `diagnostics` - `ui` - `tools` (simulator, scenarios, evaluation).

## Key invariants (each has tests)
1. Device identity = internal UUID; never IP, name or vendor. Controller id > MAC. No silent merging.
2. `trust_status` (administrative) and `enforcement_status` (controller-confirmed) are separate columns.
3. BLOCKED only after the connector confirms the restriction; failures are FAILED/UNKNOWN.
4. Audit tables (trust history, network actions, action status log) are append-only via triggers.
5. Only metadata is stored; the packet record type has no payload field.
6. Detectors emit evidence-backed *candidates* with limitations text; wording never states proof.
7. Rule detection never depends on ML; ML failure never stops capture or rules.
