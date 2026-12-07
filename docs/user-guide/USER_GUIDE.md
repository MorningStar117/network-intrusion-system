# User guide

## Install (Windows 10/11)
1. Install **Npcap** from https://npcap.com (separate prerequisite; read its licence).
2. Install Wi-Fi Defender (installer) or run from source (`scripts\dev_setup.ps1`).
3. First start shows the scope/privacy notice; tick the box to confirm you are authorised.
Try **Wi-Fi Defender (demo)** first: simulated traffic, separate database, no Npcap needed.

## Daily use
1. **Live monitoring** -> choose your Wi-Fi adapter -> *Start monitoring*. The state must read RUNNING. FAILED shows the reason (missing Npcap, adapter removed...). Dropped > 0 means some traffic was not analysed.
2. **Devices** lists what your computer has *observed*. Click *Scan network (active)* (after enabling it in Settings) to also find quiet devices; it only probes your own private network.
3. **Trust management**: review each Unknown device. *Unknown is not malicious.* Approve what you recognise; mark the rest Untrusted. A trusted device is still monitored.
4. **Alerts / incidents**: each alert explains what happened, why, what to do and its limits. Acknowledge, investigate, resolve or mark false positive; add notes.
5. **Machine learning**: *Start collecting baseline* during normal use (at least 120 busy seconds; 10-30 minutes is better), *Stop*, *Train model*. Raise the margin if you get too many low-severity anomaly alerts.
6. **History and reports**: search, export CSV, create an HTML report.

## Blocking a device (any router)
* **Router connector configured and supporting it**: open the device -> *Network actions* -> request block; review the confirmation. It shows BLOCKED only if the router confirms it.
* **Any router**: use the *Manual Block Assistant* text (MAC filtering steps for your router's admin page), then press *I applied this block manually*. That is recorded as UNVERIFIED. Changing the Wi-Fi password is stronger than a MAC block (randomised/private MACs bypass MAC blocks).

## What the alerts mean
Rule alerts (ARP/DNS/DoS) are *possible* findings. ARP changes can come from DHCP, router restarts or VMs; unmatched DNS replies can be timing; DoS-like rates can be a big download. ML alerts mean "unusual compared with your baseline".

## Limits you should know
A normal Wi-Fi adapter does not see other devices' private traffic; attacks between other devices may be invisible. Encrypted DNS (DoH/DoT) cannot be inspected. IPv6 is not analysed. 802.11 deauthentication attacks are not detected.

## Troubleshooting
Diagnostics screen -> *Run checks*; *Create support bundle* for bug reports (no database or credentials inside). Logs: `%APPDATA%\WiFiDefender\logs`.
