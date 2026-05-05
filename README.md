# NetRecon Project

## What this project does

This project is a small network reconnaissance and intrusion detection system (IDS).
It includes tools to:

- scan a single IP or a subnet for open ports and basic service info
- run a dashboard UI to display scan and alert data
- detect suspicious traffic such as ARP spoofing, port scans, SYN floods, and DNS tampering
- simulate attack traffic for IDS testing

## Project files

- `netrecon.py`: main command-line launcher. This is the file you run to scan, open the dashboard, start the IDS, or run attack simulations.
- `scanner.py`: scanning engine used by `netrecon.py` to probe hosts and ports.
- `ids.py`: intrusion detection module used by `netrecon.py ids`.
- `sim_att.py`: attack simulator used to generate test traffic.
- `dashboard.html`: browser-based dashboard UI for loading scan and alert data.
- `scan_results.json`: saved scan output from `netrecon.py scan`.
- `alerts.log`: saved IDS alerts from `netrecon.py ids`.
- `RUN_INSTRUCTIONS.md`: quick run commands for the project.

## How the project works

### 1. Scanning

The `scan` and `subnet` commands use `scanner.py` to probe hosts.
Scan results are written to `scan_results.json`.

This output includes:
- target IP address
- hostname (if discovered)
- OS guess based on TTL
- open ports
- service names
- basic banner/SSL info

### 2. IDS

The `ids` command starts a live packet monitor using `ids.py`.
It inspects network traffic and writes suspicious activity to `alerts.log`.

The IDS detects:
- ARP spoofing
- port scanning behavior
- SYN flood attacks
- DNS response tampering

### 3. Dashboard

`dashboard.html` is a static browser page.
It does not automatically read data from the project folder.
Instead, you must manually load the files:
- `scan_results.json`
- `alerts.log`

This lets the dashboard display hosts, open ports, and IDS alerts.
It also includes a `LOAD DEMO` button for sample data if you want to test the UI quickly.

### 4. Attack simulation

`sim_att.py` can create malicious test traffic.
It supports:
- `syn_scan`
- `syn_flood`
- `dns_tamper`
- `arp_spoof`

These commands are useful for verifying that the IDS detects threats.

## Important behavior

- `python netrecon.py dashboard` only opens the HTML dashboard page.
- It does not auto-load scan or alert files.
- Use the dashboard sidebar buttons to load `scan_results.json` and `alerts.log`.
- If you run `python netrecon.py ids`, that process stays active until you stop it with `Ctrl+C`.
- If you need to run another command while IDS is still active, open a second PowerShell window.

## Quick overview of commands

Open PowerShell in the project folder:

```powershell
cd "C:\Users\Ananya Dwivedi\Downloads\cniotproj"
```

Install required packages:

```powershell
python -m pip install scapy requests
```

Run a scan:

```powershell
python netrecon.py scan 192.168.1.1
```

Open the dashboard:

```powershell
python netrecon.py dashboard
```

Start IDS:

```powershell
python netrecon.py ids
```

Run an attack test:

```powershell
python netrecon.py attack syn_scan 192.168.1.1
```

## Notes

- Use the same terminal for commands unless a command keeps running.
- Start IDS in one terminal and use another terminal for scans or attack tests.
- The dashboard works best after loading saved results manually.
