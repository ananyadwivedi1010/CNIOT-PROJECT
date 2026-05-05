#!/usr/bin/env python3
"""
NetRecon - Intrusion Detection System (IDS)
Detects: ARP spoofing, port scans, SYN floods, DNS tampering
Requires scapy: pip install scapy
"""

import time
import json
import threading
import collections
from datetime import datetime

# ── colour helpers (copy from scanner to keep standalone) ───────────────────
R    = "\033[0m"
BOLD = "\033[1m"
C = {
    "cyan":    "\033[96m",
    "green":   "\033[92m",
    "yellow":  "\033[93m",
    "red":     "\033[91m",
    "magenta": "\033[95m",
    "blue":    "\033[94m",
    "grey":    "\033[90m",
    "white":   "\033[97m",
}

def clr(text, colour, bold=False):
    b = BOLD if bold else ""
    return f"{b}{C[colour]}{text}{R}"

def ts():
    return clr(datetime.now().strftime("%H:%M:%S"), "grey")

def alert(kind, msg, data=None):
    print(f"\n  {ts()}  {clr('⚠ ALERT', 'red', bold=True)}  {clr('['+kind+']', 'yellow')}  {msg}")
    entry = {
        "timestamp": datetime.now().isoformat(),
        "type":      kind,
        "message":   msg,
        "data":      data or {},
    }
    with open("alerts.log", "a") as f:
        f.write(json.dumps(entry) + "\n")
    return entry

def ids_banner():
    print(clr("""
  ╔══════════════════════════════════════════════════╗
  ║          NetRecon IDS — Live Traffic Monitor     ║
  ║          Ctrl+C to stop  ·  Alerts → alerts.log  ║
  ╚══════════════════════════════════════════════════╝
""", "red", bold=True))

# ── detection state ──────────────────────────────────────────────────────────
class IDSState:
    def __init__(self):
        self.arp_table     = {}                        # ip -> mac
        self.syn_tracker   = collections.defaultdict(list)  # src_ip -> [timestamps]
        self.portscan_trk  = collections.defaultdict(set)   # src_ip -> {dst_ports}
        self.dns_responses = collections.defaultdict(set)   # domain -> {IPs seen}
        self.alerts        = []
        self.lock          = threading.Lock()
        self.packet_count  = 0
        self.start_time    = time.time()

    # ── ARP spoofing ──────────────────────────────────────────────────────
    def check_arp(self, pkt):
        from scapy.all import ARP
        if pkt.haslayer(ARP) and pkt[ARP].op == 2:   # is-at (reply)
            ip  = pkt[ARP].psrc
            mac = pkt[ARP].hwsrc
            with self.lock:
                known = self.arp_table.get(ip)
                if known and known != mac:
                    a = alert(
                        "ARP_SPOOF",
                        f"{clr(ip,'cyan')} changed MAC  {clr(known,'green')} → {clr(mac,'red')}",
                        {"ip": ip, "old_mac": known, "new_mac": mac}
                    )
                    self.alerts.append(a)
                self.arp_table[ip] = mac

    # ── port scan & SYN flood ─────────────────────────────────────────────
    def check_tcp(self, pkt):
        from scapy.all import TCP, IP
        if not (pkt.haslayer(TCP) and pkt.haslayer(IP)):
            return
        flags = pkt[TCP].flags
        if flags & 0x02:   # SYN flag
            src = pkt[IP].src
            dst_port = pkt[TCP].dport
            now = time.time()
            with self.lock:
                # Port scan detection — many ports from same src in 10 s
                self.portscan_trk[src].add(dst_port)
                if len(self.portscan_trk[src]) > 15:
                    a = alert(
                        "PORT_SCAN",
                        f"{clr(src,'cyan')} hit {clr(str(len(self.portscan_trk[src])),'red')} distinct ports",
                        {"src": src, "ports_count": len(self.portscan_trk[src])}
                    )
                    self.alerts.append(a)
                    self.portscan_trk[src] = set()   # reset

                # SYN flood detection — >100 SYNs in 3 s
                self.syn_tracker[src].append(now)
                cutoff = now - 3.0
                self.syn_tracker[src] = [t for t in self.syn_tracker[src] if t > cutoff]
                if len(self.syn_tracker[src]) > 100:
                    a = alert(
                        "SYN_FLOOD",
                        f"{clr(src,'cyan')} sent {clr(str(len(self.syn_tracker[src])),'red')} SYNs in 3 s",
                        {"src": src, "count": len(self.syn_tracker[src])}
                    )
                    self.alerts.append(a)
                    self.syn_tracker[src] = []

    # ── DNS tampering ─────────────────────────────────────────────────────
    def check_dns(self, pkt):
        from scapy.all import DNS, DNSRR
        if not pkt.haslayer(DNS):
            return
        dns = pkt[DNS]
        if dns.qr == 1 and dns.an:     # it's a DNS response
            try:
                domain = dns.qd.qname.decode("utf-8", errors="replace").rstrip(".")
                rr = dns.an
                while rr:
                    if hasattr(rr, "rdata"):
                        ip = str(rr.rdata)
                        with self.lock:
                            seen = self.dns_responses[domain]
                            if seen and ip not in seen:
                                a = alert(
                                    "DNS_TAMPER",
                                    f"{clr(domain,'cyan')} resolved to NEW IP {clr(ip,'red')} (prev: {', '.join(list(seen)[:3])})",
                                    {"domain": domain, "new_ip": ip, "prev_ips": list(seen)}
                                )
                                self.alerts.append(a)
                            seen.add(ip)
                    rr = rr.payload if hasattr(rr, "payload") else None
                    if not hasattr(rr, "rdata"):
                        break
            except Exception:
                pass

    def process(self, pkt):
        self.packet_count += 1
        self.check_arp(pkt)
        self.check_tcp(pkt)
        self.check_dns(pkt)

    def stats(self):
        elapsed = time.time() - self.start_time
        pps = self.packet_count / max(elapsed, 1)
        return {
            "packets":  self.packet_count,
            "alerts":   len(self.alerts),
            "elapsed":  round(elapsed, 1),
            "pps":      round(pps, 1),
            "arp_hosts": len(self.arp_table),
        }

# ── stats ticker ─────────────────────────────────────────────────────────────
def ticker(state: IDSState, interval: int = 5):
    while True:
        time.sleep(interval)
        s = state.stats()
        print(
            f"\n  {ts()}  "
            f"{clr('pkts','grey')} {clr(str(s['packets']),'cyan')}  "
            f"{clr('pps','grey')} {clr(str(s['pps']),'cyan')}  "
            f"{clr('arp hosts','grey')} {clr(str(s['arp_hosts']),'cyan')}  "
            f"{clr('alerts','grey')} {clr(str(s['alerts']), 'red' if s['alerts'] else 'green')}"
        )

# ── main ─────────────────────────────────────────────────────────────────────
def run_ids(interface: str = None, count: int = 0):
    try:
        from scapy.all import sniff
    except ImportError:
        print(clr("  ✘  scapy not installed — run: pip install scapy", "red", bold=True))
        return

    ids_banner()
    state = IDSState()

    iface_str = clr(interface or "default", "cyan")
    print(f"  {clr('Interface','grey')}: {iface_str}")
    print(f"  {clr('Log file', 'grey')}: {clr('alerts.log', 'cyan')}")
    print(f"  {clr('Detecting','grey')}: ARP spoof · Port scan · SYN flood · DNS tamper\n")

    # stats ticker thread
    t = threading.Thread(target=ticker, args=(state, 5), daemon=True)
    t.start()

    kwargs = {"prn": state.process, "store": False}
    if interface:
        kwargs["iface"] = interface
    if count > 0:
        kwargs["count"] = count

    print(f"  {clr('Sniffing…', 'green', bold=True)}  (Ctrl+C to stop)\n")
    try:
        sniff(**kwargs)
    except KeyboardInterrupt:
        print(f"\n\n  {clr('IDS stopped.', 'yellow')}  Alerts written to alerts.log\n")
        s = state.stats()
        print(f"  Packets: {clr(str(s['packets']),'cyan')}   Alerts: {clr(str(s['alerts']), 'red' if s['alerts'] else 'green')}\n")

if __name__ == "__main__":
    import sys
    iface = sys.argv[1] if len(sys.argv) > 1 else None
    run_ids(interface=iface)
