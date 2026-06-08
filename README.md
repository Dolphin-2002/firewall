# souts — Firewall Audit & Port Security Scanner

A CLI tool that scans a host for open TCP/UDP ports, explains what each port does, assesses whether it's safe to be open, and gives you specific, actionable recommendations.

```
╔══════════════════════════════════════════════════════╗
║     ███████╗ ██████╗ ██╗   ██╗████████╗███████╗      ║
║     ██╔════╝██╔═══██╗██║   ██║╚══██╔══╝██╔════╝      ║
║     ███████╗██║   ██║██║   ██║   ██║   ███████╗      ║
║     ╚════██║██║   ██║██║   ██║   ██║   ╚════██║      ║
║     ███████║╚██████╔╝╚██████╔╝   ██║   ███████║      ║
║     ╚══════╝ ╚═════╝  ╚═════╝    ╚═╝   ╚══════╝      ║
║         Firewall Audit & Port Security Scanner        ║
╚══════════════════════════════════════════════════════╝
```

## Features

- **Fast multi-threaded scanning** — configurable thread pool for concurrent port checks
- **TCP and UDP support** — scan TCP by default, opt into UDP with a flag
- **70+ port database** — comprehensive entries with service names, descriptions, typical usage, risk levels, and recommendations
- **Risk classification** — ports rated as **safe**, **caution**, **danger**, or **unknown**
- **Actionable advice** — every open port gets a specific, practical recommendation
- **Rich terminal output** — ANSI colors, progress bar, formatted tables, section headers
- **JSON output** — machine-readable format for scripting and automation
- **Flexible port targeting** — scanning presets, ranges, comma-separated lists, or all 65535 ports

## Requirements

- **Python 3.8+** (standard library only — no pip installs needed)
- Linux, macOS, or WSL (raw socket access)

No external dependencies. Uses only `socket`, `concurrent.futures`, `argparse`, `json`, and `sys`.

## Installation

```bash
# Clone or copy the project
cd firewall

# Make the entry point executable
chmod +x main.py
```

That's it. You can run it directly:

```bash
./main.py 127.0.0.1
```

Or symlink it somewhere on your `$PATH`:

```bash
sudo ln -s "$(pwd)/main.py" /usr/local/bin/fwall
fwall 127.0.0.1
```

## Usage

```
usage: main.py [-h] [-p PORTS] [-t TIMEOUT] [-w WORKERS] [--udp] [--no-color] [--json] [--version] host

positional arguments:
  host                  Target host IP address or hostname to scan.

options:
  -h, --help            show this help message and exit
  -p, --ports PORTS     Port range: 'common' (default), 'well-known' (1-1024),
                        'all' (1-65535), or a range like '1-1000', or
                        comma-separated like '22,80,443'.
  -t, --timeout TIMEOUT Socket timeout in seconds per port (default: 1.0).
  -w, --workers WORKERS Number of concurrent scan threads (default: 100).
  --udp                 Also scan UDP ports (significantly slower).
  --no-color            Disable colored output.
  --json                Output results as JSON instead of formatted text.
  --version             show program's version number and exit
```

### Examples

```bash
# Scan localhost for common ports (SSH, HTTP, databases, etc.)
./main.py 127.0.0.1

# Scan a remote host, ports 1–1000
./main.py 192.168.1.1 -p 1-1000

# Scan a specific set of ports
./main.py 10.0.0.1 -p 22,80,443,3306,5432,6379

# Scan all 65535 TCP ports (takes a few minutes)
./main.py 10.0.0.1 -p all

# Include UDP scan (slower — UDP is stateless)
./main.py 10.0.0.1 -p common --udp

# Fast scan with high concurrency and low timeout
./main.py 10.0.0.1 -p 1-1000 -t 0.5 -w 200

# Machine-readable JSON output (for scripts/automation)
./main.py 10.0.0.1 -p common --json > scan-results.json

# Pipe JSON into jq for filtering
./main.py 10.0.0.1 -p all --json | jq '.open_ports[] | select(.risk_level=="danger")'
```

## How It Works

1. **Parse input** — validates the target host and port range
2. **Scan ports** — spawns a thread pool that attempts TCP connections (and optionally UDP datagrams) to each port
3. **Classify results** — matches each open port against the built-in database of 70+ well-known ports
4. **Generate report** — groups open ports by risk level and produces specific recommendations
5. **Display output** — renders everything in a formatted, color-coded terminal view (or JSON)

## Risk Levels

| Level | Color | Meaning | Examples |
|-------|-------|---------|---------|
| **Safe** | 🟢 Green | Encrypted/auth'd, safe when properly configured | SSH (22), HTTPS (443), IMAPS (993), SMTPS (465) |
| **Caution** | 🟡 Yellow | Has valid use but requires careful hardening | FTP (21), SMTP (25), DNS (53), HTTP (80) |
| **Danger** | 🔴 Red | High-risk — databases, remote access, legacy protocols | RDP (3389), MySQL (3306), Telnet (23), Redis (6379), SMB (445) |
| **Unknown** | 🟣 Magenta | Not in the database — you must investigate manually | Custom application ports |

## Port Database Coverage

The tool ships with a database of **70+ ports** including:

- **Web**: HTTP (80), HTTPS (443), HTTP-alt (8080, 8000), HTTPS-alt (8443)
- **Email**: SMTP (25, 465, 587), POP3 (110, 995), IMAP (143, 993)
- **Databases**: MySQL (3306), PostgreSQL (5432), MongoDB (27017), MSSQL (1433), Oracle (1521), Redis (6379)
- **Remote access**: SSH (22), Telnet (23), RDP (3389), VNC (5900)
- **File sharing**: SMB (139, 445), NFS (2049), FTP (20, 21)
- **Infrastructure**: DNS (53), DHCP (67), NTP (123), SNMP (161), LDAP(S) (389, 636)
- **Containers/orchestration**: Docker API (2375, 2376), Kubernetes API (6443)
- **Message queues**: AMQP (5672), MQTT (1883, 8883)
- **Other**: WinRM (5985, 5986), RPCBind (111), NetBIOS (137, 139), mDNS (5353), and more

## JSON Output Schema

```json
{
  "host": "127.0.0.1",
  "summary": {
    "total_scanned": 24,
    "total_open": 2,
    "safe_count": 1,
    "caution_count": 0,
    "danger_count": 1,
    "unknown_count": 0
  },
  "open_ports": [
    {
      "port": 22,
      "protocol": "tcp",
      "service": "SSH",
      "description": "Secure Shell — encrypted remote admin and file transfer.",
      "risk_level": "safe",
      "recommendation": "Safe when using key-based auth and disabling root login. Keep OpenSSH updated."
    },
    {
      "port": 5432,
      "protocol": "tcp",
      "service": "PostgreSQL",
      "description": "PostgreSQL database.",
      "risk_level": "danger",
      "recommendation": "Never expose to internet. Use SSH tunnel or VPN. Restrict to app server IPs only."
    }
  ],
  "recommendations": [
    "CRITICAL: The following dangerous ports should be closed immediately:",
    "  • Port 5432/TCP (PostgreSQL): Never expose to internet. Use SSH tunnel or VPN. Restrict to app server IPs only.",
    "General hardening tips:",
    "  • Use a host firewall (iptables/nftables/ufw) to restrict access by source IP.",
    "  • Run 'nmap -sV <host>' for service version detection.",
    "  • Keep all services patched and up to date.",
    "  • Disable any service you don't actively use."
  ]
}
```

## Limitations

- **TCP scan** uses a full TCP connect — fast and reliable, but not stealthy (it completes the three-way handshake)
- **UDP scan** is best-effort — UDP is stateless, so a lack of response could mean open+filtered or closed
- **No service version detection** — this is a port scanner, not an nmap replacement. Use `nmap -sV` for service fingerprinting
- **Local network only** — designed for auditing your own hosts or hosts you're authorized to scan
- **Python-level sockets** — not as fast as nmap's raw SYN scan, but requires no root privileges

## Security Notes

- **Only scan hosts you own or have explicit permission to test**
- Unauthorized port scanning may violate network policies or laws
- This tool does not exploit vulnerabilities — it only identifies open ports and provides security guidance
- Run this against your own servers to audit your firewall rules and exposed services

## License

MIT — use it, modify it, ship it.

## Contributing

Want to add more ports to the database? Edit `port_database.py` and add entries following the existing `PortInfo` format:

```python
PORT_NUMBER: [
    PortInfo(
        port=PORT_NUMBER,
        protocol="tcp",           # or "udp"
        service="Service Name",
        description="One-line description of what this service does.",
        risk_level="safe",        # safe, caution, danger, or depends
        recommendation="What the user should do about this port.",
        typical_usage="Where this port is commonly found."
    ),
],
```
