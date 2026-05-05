#!/usr/bin/env python3
"""
NetRecon - Network Scanner Module
Discovers hosts, scans ports, fingerprints OS, grabs banners
"""

import asyncio
import socket
import ssl
import json
import time
import struct
import ipaddress
import subprocess
import threading
from datetime import datetime
from typing import Optional

# ── colour helpers ──────────────────────────────────────────────────────────
R  = "\033[0m"
BOLD = "\033[1m"
C  = {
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

def banner():
    print(clr(r"""
  _   _      _   ____
 | \ | | ___| |_|  _ \ ___  ___ ___  _ __
 |  \| |/ _ \ __| |_) / _ \/ __/ _ \| '_ \
 | |\  |  __/ |_|  _ <  __/ (_| (_) | | | |
 |_| \_|\___|\__|_| \_\___|\___\___/|_| |_|
""", "cyan", bold=True))
    print(clr("  Hybrid Network Reconnaissance & IDS Tool", "grey"))
    print(clr("  ─────────────────────────────────────────\n", "grey"))

def hdr(title):
    width = 60
    print(f"\n{clr('╔' + '═'*(width-2) + '╗', 'blue')}")
    pad = (width - 2 - len(title)) // 2
    print(f"{clr('║', 'blue')}{' '*pad}{clr(title, 'cyan', bold=True)}{' '*(width-2-pad-len(title))}{clr('║', 'blue')}")
    print(f"{clr('╚' + '═'*(width-2) + '╝', 'blue')}")

def row(label, value, colour="white"):
    print(f"  {clr(label+':', 'grey')} {clr(str(value), colour)}")

def ok(msg):   print(f"  {clr('✔', 'green')}  {msg}")
def warn(msg): print(f"  {clr('⚠', 'yellow')}  {msg}")
def err(msg):  print(f"  {clr('✘', 'red')}  {msg}")
def info(msg): print(f"  {clr('→', 'cyan')}  {msg}")

# ── common ports & services ─────────────────────────────────────────────────
COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
    143, 443, 445, 993, 995, 1723, 3306, 3389,
    5900, 8080, 8443, 8888, 9200, 27017
]

SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1723: "PPTP", 3306: "MySQL", 3389: "RDP", 5900: "VNC",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 8888: "HTTP-Dev",
    9200: "Elasticsearch", 27017: "MongoDB"
}

# ── OS fingerprint via TTL ──────────────────────────────────────────────────
def guess_os(ttl: int) -> str:
    if ttl <= 0:   return "Unknown"
    if ttl <= 64:  return "Linux / macOS"
    if ttl <= 128: return "Windows"
    return "Network Device / BSD"

def get_ttl(host: str) -> Optional[int]:
    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", "1", host],
            capture_output=True, text=True, timeout=3
        )
        for line in result.stdout.split("\n"):
            if "ttl=" in line.lower():
                for part in line.split():
                    if part.lower().startswith("ttl="):
                        return int(part.split("=")[1])
    except Exception:
        pass
    return None

# ── reverse DNS ─────────────────────────────────────────────────────────────
def reverse_dns(ip: str) -> Optional[str]:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None

# ── GeoIP lookup ────────────────────────────────────────────────────────────
def geoip_lookup(ip: str) -> dict:
    try:
        import requests
        r = requests.get(f"https://ipapi.co/{ip}/json/", timeout=4)
        data = r.json()
        return {
            "city":    data.get("city", ""),
            "country": data.get("country_name", ""),
            "org":     data.get("org", ""),
            "lat":     data.get("latitude", ""),
            "lon":     data.get("longitude", ""),
        }
    except Exception:
        return {}

def is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except Exception:
        return True

# ── traceroute ──────────────────────────────────────────────────────────────
def traceroute(host: str, max_hops: int = 15) -> list:
    hops = []
    try:
        result = subprocess.run(
            ["traceroute", "-m", str(max_hops), "-w", "1", host],
            capture_output=True, text=True, timeout=20
        )
        for line in result.stdout.strip().split("\n")[1:]:
            parts = line.strip().split()
            if not parts:
                continue
            hop_num = parts[0]
            if "*" in parts:
                hops.append({"hop": hop_num, "host": "*", "ms": None})
            else:
                hop_host = parts[1] if len(parts) > 1 else "*"
                ms_vals = [p for p in parts if p.replace(".", "").isdigit()]
                ms = ms_vals[0] if ms_vals else None
                hops.append({"hop": hop_num, "host": hop_host, "ms": ms})
    except Exception:
        pass
    return hops

# ── banner grabbing ──────────────────────────────────────────────────────────
def grab_banner(ip: str, port: int, timeout: float = 2.0) -> Optional[str]:
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.settimeout(timeout)
        try:
            data = s.recv(1024)
            return data.decode("utf-8", errors="replace").strip()[:200]
        except Exception:
            pass
        finally:
            s.close()
    except Exception:
        pass
    return None

def grab_ssl_cert(ip: str, port: int) -> Optional[dict]:
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(socket.socket(), server_hostname=ip) as s:
            s.settimeout(3)
            s.connect((ip, port))
            cert = s.getpeercert()
            return {
                "subject":   dict(x[0] for x in cert.get("subject", [])),
                "issuer":    dict(x[0] for x in cert.get("issuer", [])),
                "notBefore": cert.get("notBefore"),
                "notAfter":  cert.get("notAfter"),
            }
    except Exception:
        return None

# ── async port scanner ───────────────────────────────────────────────────────
async def scan_port(ip: str, port: int, timeout: float = 1.0) -> Optional[int]:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=timeout
        )
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return port
    except Exception:
        return None

async def scan_ports_async(ip: str, ports: list, timeout: float = 1.0) -> list:
    tasks = [scan_port(ip, p, timeout) for p in ports]
    results = await asyncio.gather(*tasks)
    return [p for p in results if p is not None]

# ── ARP-based host discovery ─────────────────────────────────────────────────
def arp_scan(subnet: str) -> list:
    """Discover hosts using ARP (requires scapy or nmap)."""
    hosts = []
    try:
        from scapy.all import ARP, Ether, srp
        arp = ARP(pdst=subnet)
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        result = srp(ether/arp, timeout=2, verbose=False)[0]
        for _, rcv in result:
            hosts.append({"ip": rcv.psrc, "mac": rcv.hwsrc})
    except ImportError:
        # fallback: ping sweep
        warn("scapy not found — falling back to ping sweep")
        net = ipaddress.ip_network(subnet, strict=False)
        for addr in list(net.hosts())[:254]:
            ip = str(addr)
            try:
                r = subprocess.run(
                    ["ping", "-c", "1", "-W", "1", ip],
                    capture_output=True, timeout=2
                )
                if r.returncode == 0:
                    hosts.append({"ip": ip, "mac": "N/A"})
            except Exception:
                pass
    return hosts

# ── full host scan ───────────────────────────────────────────────────────────
def scan_host(ip: str, ports: Optional[list] = None, geo: bool = False) -> dict:
    if ports is None:
        ports = COMMON_PORTS

    hdr(f"Scanning {ip}")

    result = {
        "ip":        ip,
        "timestamp": datetime.now().isoformat(),
        "hostname":  None,
        "os_guess":  "Unknown",
        "ttl":       None,
        "open_ports": [],
        "services":  {},
        "banners":   {},
        "ssl_certs": {},
        "geo":       {},
        "traceroute": [],
    }

    # hostname
    info("Resolving hostname…")
    hostname = reverse_dns(ip)
    result["hostname"] = hostname
    row("Hostname", hostname or "N/A", "yellow" if hostname else "grey")

    # TTL / OS
    info("TTL probe…")
    ttl = get_ttl(ip)
    result["ttl"] = ttl
    os_guess = guess_os(ttl) if ttl else "Unknown"
    result["os_guess"] = os_guess
    row("TTL", ttl or "N/A", "cyan")
    row("OS Guess", os_guess, "magenta")

    # port scan
    info(f"Scanning {len(ports)} ports (async)…")
    open_ports = asyncio.run(scan_ports_async(ip, ports))
    result["open_ports"] = open_ports

    if open_ports:
        print(f"\n  {clr('Open Ports', 'green', bold=True)}")
        for p in open_ports:
            svc = SERVICE_NAMES.get(p, "unknown")
            result["services"][p] = svc
            print(f"    {clr(str(p), 'green')}  {clr(svc, 'grey')}")
    else:
        warn("No open ports found")

    # banners
    if open_ports:
        info("Grabbing banners…")
        for p in open_ports:
            b = grab_banner(ip, p)
            if b:
                result["banners"][p] = b
                print(f"    {clr(str(p), 'yellow')} → {clr(b[:80], 'grey')}")
            if p in (443, 8443):
                cert = grab_ssl_cert(ip, p)
                if cert:
                    result["ssl_certs"][p] = cert
                    ok(f"SSL cert on :{p} — {cert.get('subject', {}).get('commonName','?')}")

    # GeoIP
    if geo and not is_private(ip):
        info("GeoIP lookup…")
        geo_data = geoip_lookup(ip)
        result["geo"] = geo_data
        if geo_data:
            row("Location", f"{geo_data.get('city','?')}, {geo_data.get('country','?')}", "cyan")
            row("Org", geo_data.get("org", "?"), "grey")

    # traceroute
    info("Running traceroute…")
    hops = traceroute(ip)
    result["traceroute"] = hops
    if hops:
        print(f"\n  {clr('Traceroute', 'blue', bold=True)}")
        for h in hops:
            ms_str = f"{h['ms']} ms" if h.get("ms") else "* * *"
            print(f"    {clr(h['hop'].rjust(2), 'grey')}  {clr(h['host'], 'cyan')}  {clr(ms_str, 'yellow')}")

    ok(f"Done scanning {ip}")
    return result

# ── subnet scan ──────────────────────────────────────────────────────────────
def scan_subnet(subnet: str, ports: Optional[list] = None, geo: bool = False, out: str = "scan_results.json") -> list:
    banner()
    hdr(f"Subnet Discovery: {subnet}")
    info("Starting ARP/ping host discovery…")

    hosts = arp_scan(subnet)
    if not hosts:
        warn("No live hosts found.")
        return []

    ok(f"Found {len(hosts)} host(s)")
    results = []
    for h in hosts:
        ip = h["ip"]
        print(f"\n  {clr('MAC', 'grey')}: {clr(h.get('mac','N/A'), 'yellow')}  {clr('IP', 'grey')}: {clr(ip, 'cyan', bold=True)}")
        r = scan_host(ip, ports=ports, geo=geo)
        r["mac"] = h.get("mac", "N/A")
        results.append(r)

    # save JSON
    with open(out, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\n{clr('Results saved →', 'grey')} {clr(out, 'cyan')}\n")
    return results

# ── single host entry point ──────────────────────────────────────────────────
if __name__ == "__main__":
    import sys
    banner()
    target = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    geo    = "--geo" in sys.argv
    result = scan_host(target, geo=geo)
    with open("scan_results.json", "w") as f:
        json.dump([result], f, indent=2)
    print(f"\n{clr('Saved →', 'grey')} {clr('scan_results.json', 'cyan')}\n")
