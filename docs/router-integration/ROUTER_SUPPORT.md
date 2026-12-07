# Router support

The product is **router-agnostic** (decision D-16): it works with any router in Tier 1 and Tier 3; Tier 2 needs a connector.

| Tier | Works on | Status |
|---|---|---|
| 1 Passive + opt-in active ARP scan, all detection, trust register | Any router/AP | Implemented |
| 3 Manual Block Assistant (shows MAC + generic MAC-filter steps, records an UNVERIFIED manual block) | Any router with an admin page | Implemented |
| 2 Connector framework (`RouterConnector`, capability discovery, audited actions, verification) | Routers a connector exists for | Framework implemented; **mock connector only** |

**No real router adapter exists, and none is claimed.** The only connector is `MockConnector` (always labelled MOCK, used by tests and demos). Adding a real one means subclassing `RouterConnector` in `network_control/adapters/`, implementing only what the device genuinely supports and returning `get_capabilities()` accordingly. Required evidence before listing a router here: model, firmware, interface used, capability matrix, lab test results, reconnect behaviour.

| Router/firmware | Interface | Inventory | Disconnect | Block | Unblock | Evidence |
|---|---|---|---|---|---|---|
| *(none yet)* | | | | | | |

Never used: forged deauthentication, ARP poisoning, DHCP starvation, or any technique that attacks the network.
