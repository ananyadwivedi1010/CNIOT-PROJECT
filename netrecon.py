#!/usr/bin/env python3
"""
NetRecon — Main CLI
Usage:
  python3 netrecon.py scan   <ip>           [--geo]
  python3 netrecon.py subnet <cidr>         [--geo]
  python3 netrecon.py ids    [interface]
  python3 netrecon.py attack <cmd> <args…>
  python3 netrecon.py dashboard             (open HTML dashboard)
"""

import sys
import os
import json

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
def clr(t, c, bold=False): return f"{BOLD if bold else ''}{C[c]}{t}{R}"

def main_banner():
    print(clr(r"""
  ███╗   ██╗███████╗████████╗    ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
  ████╗  ██║██╔════╝╚══██╔══╝    ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║
  ██╔██╗ ██║█████╗     ██║       ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║
  ██║╚██╗██║██╔══╝     ██║       ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║
  ██║ ╚████║███████╗   ██║       ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║
  ╚═╝  ╚═══╝╚══════╝   ╚═╝       ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
""", "cyan", bold=True))
    print(clr("  Hybrid Network Reconnaissance & IDS — v1.0", "grey"))
    print(clr("  JIIT B.Tech Project · CNIoT\n", "grey"))

def usage():
    print(clr("""
  COMMANDS
  ────────────────────────────────────────────────────────
  scan      Scan a single host
            python3 netrecon.py scan 192.168.1.1
            python3 netrecon.py scan 8.8.8.8 --geo

  subnet    Discover & scan all hosts in a subnet
            python3 netrecon.py subnet 192.168.1.0/24
            python3 netrecon.py subnet 192.168.1.0/24 --geo

  ids       Start the Intrusion Detection System
            python3 netrecon.py ids
            python3 netrecon.py ids eth0

  attack    Run attack simulations (for IDS testing)
            python3 netrecon.py attack syn_scan 192.168.1.1
            python3 netrecon.py attack syn_flood 192.168.1.1 80 300
            python3 netrecon.py attack dns_tamper 192.168.1.1 example.com 1.2.3.4
            python3 netrecon.py attack arp_spoof 192.168.1.1 192.168.1.254

  dashboard Open the HTML dashboard (reads scan_results.json + alerts.log)
            python3 netrecon.py dashboard

  ────────────────────────────────────────────────────────
  Results are saved to: scan_results.json
  IDS alerts saved to:  alerts.log
""", "grey"))

def open_dashboard():
    import webbrowser
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html")
    if not os.path.exists(path):
        print(clr("  ✘  dashboard.html not found in same directory", "red"))
        return
    webbrowser.open(f"file://{path}")
    print(clr(f"  ✔  Opened dashboard: {path}", "green"))

if __name__ == "__main__":
    main_banner()

    if len(sys.argv) < 2:
        usage()
        sys.exit(0)

    cmd = sys.argv[1].lower()

    if cmd == "scan":
        if len(sys.argv) < 3:
            print(clr("  ✘  Provide a target IP", "red"))
            sys.exit(1)
        from scanner import scan_host
        geo = "--geo" in sys.argv
        r = scan_host(sys.argv[2], geo=geo)
        with open("scan_results.json", "w") as f:
            json.dump([r], f, indent=2)
        print(clr(f"\n  Results → scan_results.json\n", "grey"))

    elif cmd == "subnet":
        if len(sys.argv) < 3:
            print(clr("  ✘  Provide a CIDR subnet", "red"))
            sys.exit(1)
        from scanner import scan_subnet
        geo = "--geo" in sys.argv
        scan_subnet(sys.argv[2], geo=geo)

    elif cmd == "ids":
        from ids import run_ids
        iface = sys.argv[2] if len(sys.argv) > 2 else None
        run_ids(interface=iface)

    elif cmd == "attack":
        # pass remaining args to sim_att
        sys.argv = ["sim_att.py"] + sys.argv[2:]
        import sim_att
        # re-run __main__ block
        import importlib
        importlib.reload(sim_att)

    elif cmd == "dashboard":
        open_dashboard()

    else:
        print(clr(f"  Unknown command: {cmd}", "red"))
        usage()
