# Router-agnostic strategy (decision D-16, owner requirement)

**Requirement:** Wi-Fi Defender must work with any router; it is not built for one model.

**Technical reality:** there is no universal API for listing or blocking clients. Vendors differ, and many
consumer routers expose nothing. "Works on any router" is therefore delivered as three tiers, and the UI always
shows which tier is active.

| Tier | Needs | Provides | Status |
|---|---|---|---|
| 1 Universal | Only this PC on the Wi-Fi | Passive capture; ARP/DHCP observation; **active ARP sweep of the local subnet** (opt-in, rate-limited, own subnet only) for device discovery; ARP/DNS/DoS/ML detection; trust register; alerts | Phases 2-8 |
| 2 Connectors | A router/AP that exposes a client list via some interface | Authoritative inventory/telemetry; disconnect/block/unblock **only where the connector reports the capability** | Framework in Phase 9; individual adapters added as hardware allows |
| 3 Manual Block Assistant | Any router with an admin page | Shows MAC/IP/name + generic MAC-filter steps; logs "administrator applied block manually (unverified)" in the audit trail; optional reachability re-check as *weak* evidence | Phase 9 |

## Rules that do not change
- `enforcement_status` becomes BLOCKED only on controller confirmation. Manual blocks stay UNKNOWN/unverified.
- Capability discovery per connector (inventory, counters, disconnect, block, unblock); unsupported = disabled in UI.
- Explicitly NOT used: ARP poisoning, forged deauthentication/disassociation, DHCP starvation or any technique that
  attacks the network to remove a device (plan 1.2, SRS FR-090).
- Active ARP sweep: only on the interface's own subnet, only with the owner's authorisation, rate-limited, can be
  disabled; results are labelled "observed by active scan".

## Effect on earlier documents
Supersedes plan §10.1/§16 items 1-4 ("select one router first") and SRS OD-01..OD-05 ("one router first").
Replacement: connector framework + generic fallback first; specific adapters are optional later additions.
