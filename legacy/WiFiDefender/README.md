# Wi-Fi Defender

A lightweight Windows desktop **network intrusion detection system (NIDS)**. It watches the
traffic your PC can see on its Wi-Fi adapter and alerts you to:

| Threat | How it is detected |
|---|---|
| **ARP spoofing** | An IP address suddenly claimed by a different MAC (CRITICAL if it is your gateway); one MAC claiming many IPs |
| **DNS anomalies / spoofing** | Conflicting answers to the same DNS query, unsolicited responses, malformed responses, DNS response floods |
| **DoS attempts** | Per-source limits on packets/s, TCP SYN/s (no ACK) and ICMP/s |
| **Unusual traffic** | Isolation Forest (scikit-learn) trained on *your own* network's baseline |

It **detects and logs only** - it never blocks or modifies traffic.

## Quick start (Windows 10/11)

1. Install **Python 3.11+** (tick "Add to PATH") and **Npcap** from <https://npcap.com>
   (during setup tick *"Support raw 802.11 traffic"* only if you need it; the default options work).
2. Open a terminal in this folder:
   ```
   python -m venv venv
   venv\Scripts\activate
   pip install -r requirements.txt
   python main.py --demo        # try it with simulated attacks first
   python main.py               # real monitoring (choose your Wi-Fi adapter)
   ```
3. In the **Settings** tab, enter your router's IP as *Gateway IP*, add your own PC's IP under
   *Trusted sources*, press **Save**, then start monitoring and press **Learn baseline now**
   (5 minutes of normal use) to enable the machine-learning detector.

Console mode: `python main.py --headless --iface "Wi-Fi"` (run without `--iface` to list adapters).

## Run the tests (no Npcap needed)
```
python -m unittest discover -s tests -v
```

## Build the .exe and installer
`build_exe.bat` (PyInstaller, one-folder build) then compile `installer.iss` with Inno Setup.
Npcap is **not** bundled (its licence restricts redistribution) - the installer reminds users to install it.
Test the built .exe on a clean machine; PyInstaller sometimes needs extra `--hidden-import` flags.

## Project layout
```
main.py                     entry point (GUI / --headless / --demo)
wifidefender/sniffer.py     Scapy+Npcap capture -> PacketInfo
wifidefender/detectors/     arp.py, dns.py, dos.py (rule-based)
wifidefender/anomaly.py     traffic windows + Isolation Forest
wifidefender/engine.py      pipeline, baseline learning, alert fan-out
wifidefender/storage.py     SQLite alert log + CSV export
wifidefender/gui/           PyQt6 dashboard, log viewer, settings
wifidefender/simulator.py   synthetic traffic for demos/tests
tests/test_core.py          unit tests
```

## Important limitations (state these in your report)
* **Visibility.** A normal (managed-mode) Wi-Fi adapter only sees traffic to/from your own PC plus
  broadcast/multicast. ARP spoofing aimed at you or the gateway is visible; attacks between *other*
  devices generally are not. On WPA2/WPA3 networks other clients' traffic is encrypted anyway.
* **De-authentication attacks** need 802.11 monitor mode, which most Windows drivers do not support - not covered.
* **Thresholds need tuning.** Defaults (e.g. 3000 packets/s) are conservative; adjust for your network.
* Heuristics produce false positives (e.g. legitimate gateway changes, VMs with several IPs).
* Only monitor networks you own or have permission to monitor, and test attacks only in an isolated lab.
