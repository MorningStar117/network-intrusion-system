# Evaluation report (template + simulated baseline)

> **Status: laboratory evaluation NOT yet performed.** The only numbers below come from a SIMULATED scenario harness
> (`python -m wifi_defender.tools.evaluate`). They are regression evidence for the detection logic, **not** results to report as
> laboratory findings. Targets from the proposal (>=90% detection, <=5% normal windows flagged, alert <=5 s) are *proposed* and
> need supervisor confirmation of definitions.

## 1. Metric definitions (fix before measuring)
| Metric | Definition |
|---|---|
| Detection rate | repetitions with >=1 event of the expected rule(s) raised between attack start and +30 s / total repetitions (per attack type) |
| Detection delay | time of first expected event minus time of first attack packet (packet time in simulation; wall-clock in the lab) |
| False-positive windows | ML: 1-s windows scored anomalous / all non-empty windows of NORMAL traffic. Rules: alerts per hour of normal use |
| Rules-only vs rules+ML | per attack: detected by rules; by ML window flag within attack interval +-2 s; by either |
| Resource use | CPU % and working set MB of the app during idle, normal use, attack; packets dropped |
| Visibility caveat | report separately what was and was not visible to the monitoring host |

## 2. Simulated baseline (this repository, Linux sandbox, 20 repetitions, 1800 s normal traffic)
| Attack (synthetic) | Rules | ML | Combined | Median delay |
|---|---|---|---|---|
| ARP spoofing (gateway) | 100% | 65% | 100% | 0.00 s |
| DNS spoofing (race) | 100% | 85% | 100% | 0.02 s |
| SYN flood | 100% | 100% | 100% | 0.12 s |
| ICMP flood | 100% | 100% | 100% | 0.50 s |
| UDP flood | 100% | 100% | 100% | 0.75 s |

Normal synthetic traffic (1800 s): **0 rule alerts**. ML flagged fraction of normal windows by margin: 0.05 -> **6.1%** (above the 5% proposal target), 0.10 -> 1.2%, 0.15 -> 0.1%, 0.20 -> 0.0%.
Interpretation: at the default margin 0.05 the ML component exceeds the proposed 5% false-positive target on this synthetic data; margin 0.10 meets it. The margin must be tuned on the *real* baseline and then fixed before final tests (proposal 3.4). Rule detectors needed a prior observation of the gateway binding to flag a change (ARP).
Synthetic data are far more regular than real traffic: do not extrapolate.

Bugs this harness found: fixed-bucket DoS windows missed a flood straddling a second boundary (UDP detected 40%) -> replaced by exact sliding windows.

## 3. Performance measured in the sandbox (Linux, Python 3.12, single thread; NOT Windows)
Packet normalisation 18k-85k pkt/s depending on type; full pipeline (observation + ARP/DNS/DoS + aggregation) ~47k pkt/s; DoS detector alone ~115k pkt/s; peak RSS ~45 MB on a 900 s synthetic run. Repeat on the reference PC with real Npcap capture (Windows capture adds cost) and report drops.

## 4. Laboratory protocol (to complete)
Isolated network (researcher-owned router + 2-3 test devices, no other users). Baseline: several sessions of normal use (browse, stream, download, messaging); keep baseline and test captures separate; train; tune thresholds on baseline; **freeze** before final runs. Each attack repeated >=20 times; record per run: start time, expected rule, first alert time, severity, evidence correctness. Normal-use run >= several hours for false positives. Record CPU/memory/drops. Also: device discovery precision/recall against known devices, identity handling (randomised MAC), trust workflow, manual block assistant, (if a connector exists) action success rate and verification.

| Result table (fill in) | ARP | DNS | SYN | UDP | ICMP |
|---|---|---|---|---|---|
| Runs | | | | | |
| Detected by rules | | | | | |
| Detected by ML | | | | | |
| Median / max delay (s) | | | | | |
| Evidence correct | | | | | |

Limitations section must state: managed-mode visibility, no 802.11 deauth detection, no encrypted-DNS inspection, IPv6 unanalysed, MAC randomisation, ML baseline dependence, single reference machine.
