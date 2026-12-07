"""Synthetic traffic with injected attacks - for demos and testing only.
Nothing here touches the network."""
import random
import threading
import time
from .models import DnsInfo, PacketInfo

GW_IP, GW_MAC = "192.168.1.1", "aa:aa:aa:00:00:01"
ME_IP = "192.168.1.20"
ATTACKER_MAC, ATTACKER_IP = "de:ad:be:ef:00:66", "192.168.1.66"
DOMAINS = ["example.com", "wikipedia.org", "github.com", "nipa.ac.zm", "python.org"]


def normal_packets(now, txid):
    out = []
    for _ in range(random.randint(1, 4)):
        proto = random.choice(["TCP", "TCP", "UDP"])
        out.append(PacketInfo(now, random.randint(60, 1400), proto, ip_src=random.choice(
            [ME_IP, "142.250.1.10", "151.101.1.5", GW_IP]), ip_dst=ME_IP, sport=443,
            dport=random.randint(40000, 60000), tcp_flags=0x10 if proto == "TCP" else 0))
    if random.random() < 0.05:   # normal ARP chatter from the real gateway
        out.append(PacketInfo(now, 42, "ARP", arp_op=2, arp_psrc=GW_IP, arp_hwsrc=GW_MAC,
                              arp_pdst=ME_IP, eth_src=GW_MAC))
    if random.random() < 0.05:   # a DNS lookup and its matching reply
        dom = random.choice(DOMAINS)
        out.append(PacketInfo(now, 74, "UDP", ip_src=ME_IP, ip_dst=GW_IP, sport=50000, dport=53,
                              dns=DnsInfo(txid, False, dom)))
        out.append(PacketInfo(now, 120, "UDP", ip_src=GW_IP, ip_dst=ME_IP, sport=53, dport=50000,
                              dns=DnsInfo(txid, True, dom, answers=["93.184.216.34"])))
    return out


class TrafficSimulator:
    def __init__(self, on_packet, attacks=True, attack_every=20.0):
        self.on_packet, self.attacks, self.every = on_packet, attacks, attack_every
        self.running, self.thread, self._i, self._k = False, None, 0, 0

    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self._loop, daemon=True, name="simulator")
        self.thread.start()

    def stop(self):
        self.running = False

    def _send(self, p):
        self.on_packet(p)

    def _loop(self):
        nxt = time.time() + 12
        while self.running:
            now = time.time()
            self._i += 1
            for p in normal_packets(now, self._i % 65535):
                self._send(p)
            if self.attacks and now >= nxt:
                [self._arp, self._dns, self._syn][self._k % 3]()
                self._k += 1
                nxt = time.time() + self.every
            time.sleep(0.05)

    def _arp(self):
        self._send(PacketInfo(time.time(), 42, "ARP", arp_op=2, arp_psrc=GW_IP,
                              arp_hwsrc=ATTACKER_MAC, arp_pdst=ME_IP, eth_src=ATTACKER_MAC))

    def _dns(self):
        now, tx, dom = time.time(), random.randint(1, 65000), "bank.example"
        self._send(PacketInfo(now, 74, "UDP", ip_src=ME_IP, ip_dst=GW_IP, sport=50001, dport=53,
                              dns=DnsInfo(tx, False, dom)))
        for ans in ("93.184.216.34", "10.66.66.66"):    # real answer, then forged answer
            self._send(PacketInfo(time.time(), 120, "UDP", ip_src=GW_IP, ip_dst=ME_IP, sport=53,
                                  dport=50001, dns=DnsInfo(tx, True, dom, answers=[ans])))

    def _syn(self):
        for _ in range(300):
            self._send(PacketInfo(time.time(), 60, "TCP", ip_src=ATTACKER_IP, ip_dst=ME_IP,
                                  sport=random.randint(1024, 65000), dport=80, tcp_flags=0x02))
            time.sleep(0.001)
