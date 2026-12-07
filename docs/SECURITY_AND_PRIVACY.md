# Security and privacy

**Authorised use only.** Monitor networks you own or have written permission to monitor. Active scanning and any attack-simulation testing belong only in an isolated lab you control.

## Data handled
Stored locally in `%APPDATA%\WiFiDefender`: device records (MAC, IP, hostname, observation history), events + evidence (metadata), activity counters, trust and action audit, model files, logs, settings. **Never stored:** packet payloads, passwords, session tokens, decrypted traffic, router credentials (no connector stores credentials yet).
IP/MAC addresses, hostnames, DNS names and traffic patterns can still be personal data (Zambia Data Protection Act, 2021). Controls: DNS-name privacy switch (`store_dns_names`), retention settings, CSV/report exports that contain metadata only, backup/restore, uninstall option to delete data.

## Safeguards implemented
| Area | Control |
|---|---|
| Secrets | Settings schema has no secret fields (tested). Log redaction of password/token/bearer values (tested). Support bundle excludes database and redacts logs. |
| Models | SHA-256 verified before load; must live inside the model directory; failure reports and keeps rules working. *Limit:* joblib is pickle, so the hash cannot protect against a malicious file the app itself created. |
| Database | Parameterised SQL only (injection test); foreign keys; CHECK constraints; append-only audit triggers; checksummed migrations; refuses newer schema. |
| Exports | CSV formula-injection neutralised; HTML report escapes all content. |
| Active scan | Off by default; private IPv4 only, max 1024 hosts, rate-limited, cancellable, labelled `ARP_SWEEP`. |
| Access control | Explicit confirmation + named administrator + capability check; immutable request record; verification; no ARP poisoning or deauthentication anywhere. The monitoring computer cannot be targeted. |
| Input handling | Packets, controller responses and names are treated as untrusted; bounded state in detectors; names truncated. |
| Least privilege | No elevation is requested by the app; the diagnostics page explains when capture may need administrator rights. |

## Honest limits
* Local files are protected by the Windows user profile, not encrypted. A hardened deployment should add disk encryption.
* No application login: whoever can run the app as the user can approve/untrust devices. The audit trail records the name entered.
* MAC addresses can be spoofed or randomised; trust is a decision about recorded evidence, not proof of identity.
* PyQt6 is GPL: distributing the packaged app requires GPL-compatible terms or a commercial Qt licence.
