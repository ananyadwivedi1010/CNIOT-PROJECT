# NetRecon Project

This is a simple network reconnaissance and IDS project.

## Files

- `netrecon.py` - main CLI launcher
- `scanner.py` - network scan module
- `ids.py` - intrusion detection module
- `sim_att.py` - attack simulator module
- `dashboard.html` - browser dashboard UI
- `scan_results.json` - saved scan output
- `alerts.log` - saved IDS alerts

## Requirements

Install Python packages once:

```powershell
python -m pip install scapy requests
```

If `python` is not available, use:

```powershell
python3 -m pip install scapy requests
```

## Run from the project folder

Open PowerShell in the project directory:

```powershell
cd "C:\Users\Ananya Dwivedi\Downloads\cniotproj"
```

## Main commands

### Scan a single host

```powershell
python netrecon.py scan 192.168.1.1
```

This scans the target IP and writes results to `scan_results.json`.

### Scan a subnet

```powershell
python netrecon.py subnet 192.168.1.0/24
```

This scans all hosts in the subnet.

### Open the dashboard

```powershell
python netrecon.py dashboard
```

This opens `dashboard.html` in your browser. Then use the page controls to load `scan_results.json` and `alerts.log`.

### Start IDS

```powershell
python netrecon.py ids
```

This starts the IDS and runs until you stop it with `Ctrl+C`.

If you want to run other commands while the IDS is running, open a second PowerShell window.

## Attack simulation commands

You can run attacks to test the IDS.

### Via the main launcher

```powershell
python netrecon.py attack syn_scan 192.168.1.1
python netrecon.py attack syn_flood 192.168.1.1 80 300
python netrecon.py attack dns_tamper 192.168.1.1 example.com 1.2.3.4
python netrecon.py attack arp_spoof 192.168.1.1 192.168.1.254
```

### Or run the simulator directly

```powershell
python sim_att.py syn_scan 192.168.1.1
python sim_att.py syn_flood 192.168.1.1 80 300
python sim_att.py dns_tamper 192.168.1.1 example.com 1.2.3.4
python sim_att.py arp_spoof 192.168.1.1 192.168.1.254
```

## Notes

- `scanner.py` and `ids.py` are used by `netrecon.py`; you normally do not run them directly.
- `dashboard.html` must be loaded in a browser; it does not automatically read data unless you manually load `scan_results.json` and `alerts.log` or use the demo loader.
- Use the same terminal for install and normal commands.
- Use a second terminal only if one command is still running, such as `python netrecon.py ids`.

## Quick example

```powershell
cd "C:\Users\Ananya Dwivedi\Downloads\cniotproj"
python -m pip install scapy requests
python netrecon.py scan 192.168.1.1
python netrecon.py dashboard
```

Then click `LOAD SCAN` and `LOAD ALERTS` in the dashboard browser.
