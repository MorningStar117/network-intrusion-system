"""Wi-Fi Defender - entry point.

  python main.py                 start the GUI
  python main.py --demo          GUI with simulated traffic and attacks
  python main.py --headless      console mode (prints alerts)
  python main.py --headless --demo --seconds 60
"""
import argparse
import sys
import time
from datetime import datetime

from wifidefender.config import Settings
from wifidefender.engine import DetectionEngine
from wifidefender.storage import AlertStore


def run_headless(args):
    settings = Settings.load()
    if args.iface:
        settings.iface = args.iface
    store = AlertStore(settings.db_path)
    engine = DetectionEngine(settings, store)
    engine.on_alert.append(lambda a: print(
        f"[{datetime.fromtimestamp(a.ts):%H:%M:%S}] {a.severity:8} {a.type}: {a.message}"))
    engine.on_status.append(lambda m: print("*", m))
    engine.start()
    if args.demo:
        from wifidefender.simulator import TrafficSimulator
        source = TrafficSimulator(engine.submit, attack_every=8)
    else:
        from wifidefender.sniffer import Sniffer, list_interfaces
        if not settings.iface:
            for name, desc, ip in list_interfaces():
                print(f"  {name!r}  {desc}  {ip}")
            print("Pass --iface NAME to choose an interface.")
            return 1
        source = Sniffer(settings.iface, engine.submit, settings.bpf_filter)
    source.start()
    print("Monitoring... Ctrl+C to stop.")
    try:
        end = time.time() + args.seconds if args.seconds else None
        while end is None or time.time() < end:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    source.stop()
    engine.stop()
    print(f"{engine.packets} packets analysed, {engine.alerts} alerts.")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Wi-Fi Defender")
    ap.add_argument("--headless", action="store_true")
    ap.add_argument("--demo", action="store_true", help="use simulated traffic")
    ap.add_argument("--iface")
    ap.add_argument("--seconds", type=int, default=0)
    args = ap.parse_args()
    if args.headless:
        return run_headless(args)
    from wifidefender.gui.main_window import run_gui
    return run_gui(demo=args.demo)


if __name__ == "__main__":
    sys.exit(main())
