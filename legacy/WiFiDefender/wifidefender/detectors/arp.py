from collections import defaultdict
from ..models import Alert
from .base import Cooldown

_IGNORED_MACS = {"", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}


class ArpDetector:
    """Detects ARP spoofing: an IP address suddenly claimed by a different MAC,
    or one MAC claiming many IPs."""

    def __init__(self, settings):
        self.s = settings
        self.table = {}                      # ip -> last seen mac
        self.mac_ips = defaultdict(set)      # mac -> {ips}
        self.cool = Cooldown(settings.alert_cooldown)

    def reset(self):
        self.table.clear()
        self.mac_ips.clear()

    def process(self, p):
        if p.proto != "ARP" or not p.arp_psrc or p.arp_psrc == "0.0.0.0":
            return []
        ip, mac = p.arp_psrc, p.arp_hwsrc.lower()
        if mac in _IGNORED_MACS:
            return []
        alerts = []
        known = self.table.get(ip)
        if known is not None and known != mac:
            is_gw = ip == self.s.gateway_ip
            if self.cool.ready(("bind", ip, mac), p.ts):
                alerts.append(Alert(
                    p.ts, "ARP spoofing", "CRITICAL" if is_gw else "HIGH", mac, ip,
                    f"IP {ip} changed from MAC {known} to {mac}"
                    + (" (this is the gateway!)" if is_gw else "")))
        self.table[ip] = mac
        ips = self.mac_ips[mac]
        ips.add(ip)
        if len(ips) >= self.s.arp_max_ips_per_mac and self.cool.ready(("multi", mac), p.ts):
            alerts.append(Alert(
                p.ts, "ARP spoofing", "MEDIUM", mac, "",
                f"MAC {mac} is claiming {len(ips)} different IP addresses"))
        return alerts
