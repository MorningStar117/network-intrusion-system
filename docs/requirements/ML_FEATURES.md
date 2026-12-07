# Isolation Forest feature specification (SRS FR-056, proposal 3.3) - IMPLEMENTED

Code: `analytics/feature_extraction.py` (`FEATURE_NAMES`, version `net-v1`). Window 1 s (FR-057). Eleven features, fixed order:

| # | Feature | Definition as implemented |
|---|---|---|
| 1 | packet_count | packets in window |
| 2 | byte_count | sum of captured frame lengths (link layer included) |
| 3 | mean_packet_size | bytes / packets |
| 4 | distinct_sources | distinct source IPs (ARP: sender IP) |
| 5 | distinct_destinations | distinct destination IPs (ARP: target IP) |
| 6-9 | arp / dns / tcp / udp share | count / total packets |
| 10 | syn_share | TCP SYN-without-ACK / **total packets** |
| 11 | busiest_source_share | packets from the most active source / total packets |

Empty windows are skipped, not scored. Training and live scoring use the same code. Decision rule: anomalous when `decision_function < -margin`
(larger margin = fewer alerts). Training: StandardScaler + IsolationForest(100 trees, seed 42) on the first 80% of the baseline; the last 20%
(time-ordered, no leakage) gives the reported validation false-positive rate. Per-device set `dev-v1` (8 features) is experimental.
These definitions need supervisor confirmation (OD-10 related).
