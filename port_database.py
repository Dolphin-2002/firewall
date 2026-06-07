"""Port-to-service database with descriptions and security assessments."""

from dataclasses import dataclass
from typing import Optional


@dataclass
class PortInfo:
    port: int
    protocol: str  # "tcp" or "udp"
    service: str
    description: str
    risk_level: str  # "safe", "caution", "danger", "depends"
    recommendation: str
    typical_usage: str


# Comprehensive port database
PORT_DATABASE: dict[int, list[PortInfo]] = {
    20: [
        PortInfo(20, "tcp", "FTP Data", "File Transfer Protocol data channel.", "caution",
                 "Consider SFTP (port 22) instead. FTP sends credentials in cleartext.",
                 "Legacy file transfers, public FTP servers.")
    ],
    21: [
        PortInfo(21, "tcp", "FTP Control", "File Transfer Protocol command channel.", "caution",
                 "Close unless needed. Use SFTP/FTPS instead. Cleartext logins vulnerable to sniffing.",
                 "Legacy file server administration.")
    ],
    22: [
        PortInfo(22, "tcp", "SSH", "Secure Shell — encrypted remote admin and file transfer.", "safe",
                 "Safe when using key-based auth and disabling root login. Keep OpenSSH updated.",
                 "Server administration, SFTP, tunneling.")
    ],
    23: [
        PortInfo(23, "tcp", "Telnet", "Unencrypted remote terminal. All traffic sent in plaintext.", "danger",
                 "Close immediately. Use SSH (port 22) instead. Never expose to internet.",
                 "Obsolete network device management (should be fully replaced).")
    ],
    25: [
        PortInfo(25, "tcp", "SMTP", "Simple Mail Transfer Protocol — sends/relays email.", "caution",
                 "Open if running a mail server. Otherwise close. Ensure anti-spam relay controls configured.",
                 "Mail servers, email relay.")
    ],
    53: [
        PortInfo(53, "tcp", "DNS", "Domain Name System — TCP fallback for large responses/zone transfers.", "safe",
                 "If not a DNS server, close it. Zone transfers should be restricted to trusted IPs.",
                 "DNS servers, domain resolution."),
        PortInfo(53, "udp", "DNS", "Domain Name System — standard name resolution queries.", "safe",
                 "If not a DNS server, close it. Use DoH/DoT if privacy is a concern.",
                 "DNS queries from clients and resolvers.")
    ],
    67: [
        PortInfo(67, "udp", "DHCP Server", "Dynamic Host Configuration Protocol — assigns IP addresses.", "caution",
                 "Only open on LAN-facing DHCP servers. Never expose to WAN/internet.",
                 "DHCP servers on local networks.")
    ],
    80: [
        PortInfo(80, "tcp", "HTTP", "Hypertext Transfer Protocol — unencrypted web traffic.", "caution",
                 "Redirect to HTTPS (443). Plain HTTP leaks data. Use HSTS headers if kept open.",
                 "Web servers, redirect to HTTPS.")
    ],
    110: [
        PortInfo(110, "tcp", "POP3", "Post Office Protocol v3 — downloads email, usually unencrypted.", "danger",
                 "Close or enforce TLS. Credentials transmitted in cleartext by default.",
                 "Legacy email clients — use IMAPS (993) instead.")
    ],
    111: [
        PortInfo(111, "tcp", "RPCBind", "Portmapper for RPC services (NFS, NIS).", "danger",
                 "Close if not using NFS/NIS. When needed, restrict to trusted LAN with firewall rules.",
                 "NFS/NIS infrastructure."),
        PortInfo(111, "udp", "RPCBind", "Portmapper for RPC services.", "danger",
                 "Close if not using NFS/NIS. Highly targeted by DDoS amplification attacks.",
                 "NFS/NIS infrastructure.")
    ],
    123: [
        PortInfo(123, "udp", "NTP", "Network Time Protocol — synchronizes system clocks.", "safe",
                 "Safe if properly configured. Limit to known NTP peers. Block open/public NTP queries to prevent amplification attacks.",
                 "Time synchronization for servers.")
    ],
    135: [
        PortInfo(135, "tcp", "MS RPC", "Microsoft RPC Endpoint Mapper.", "danger",
                 "Close on all internet-facing interfaces. Critical Windows service but highly exploited. Use firewall to restrict to internal LAN only.",
                 "Windows RPC, DCOM services.")
    ],
    137: [
        PortInfo(137, "udp", "NetBIOS-NS", "NetBIOS Name Service — Windows name resolution.", "danger",
                 "Close on internet-facing interfaces. Enables network enumeration. Block at firewall.",
                 "Legacy Windows file sharing on LAN.")
    ],
    139: [
        PortInfo(139, "tcp", "NetBIOS-SSN", "NetBIOS Session Service — Windows SMB over NetBIOS.", "danger",
                 "Close. Use SMB on 445 with proper authentication. Major ransomware vector.",
                 "Legacy Windows file/printer sharing.")
    ],
    143: [
        PortInfo(143, "tcp", "IMAP", "Internet Message Access Protocol — email retrieval, often unencrypted.", "danger",
                 "Close or enforce TLS. Use IMAPS (993) instead for encrypted email access.",
                 "Email clients retrieving mail.")
    ],
    161: [
        PortInfo(161, "udp", "SNMP", "Simple Network Management Protocol — device monitoring.", "caution",
                 "If not managing network devices, close it. Use SNMPv3 with auth/encryption. Change default community strings ('public'/'private').",
                 "Network monitoring and management.")
    ],
    389: [
        PortInfo(389, "tcp", "LDAP", "Lightweight Directory Access Protocol — directory services.", "caution",
                 "Use LDAPS (636) instead. Plain LDAP sends data including credentials in cleartext.",
                 "Active Directory, directory services.")
    ],
    443: [
        PortInfo(443, "tcp", "HTTPS", "HTTP over TLS/SSL — encrypted web traffic.", "safe",
                 "Safe when using modern TLS (1.2+). Keep certificates valid. Use strong cipher suites.",
                 "Secure web servers, APIs.")
    ],
    445: [
        PortInfo(445, "tcp", "SMB", "Server Message Block — Windows file/printer sharing.", "danger",
                 "Close on internet-facing systems. Major target for ransomware (WannaCry, etc.). Restrict to LAN with strong auth.",
                 "Windows file shares and Active Directory.")
    ],
    465: [
        PortInfo(465, "tcp", "SMTPS", "SMTP over TLS — encrypted email submission.", "safe",
                 "Safe with valid TLS cert. Prefer submission port 587 with STARTTLS.",
                 "Email submission from clients.")
    ],
    514: [
        PortInfo(514, "udp", "Syslog", "System logging protocol — receives remote logs.", "caution",
                 "Close unless running a central log server. Use syslog over TLS (6514) for sensitive logs.",
                 "Centralized logging servers.")
    ],
    515: [
        PortInfo(515, "tcp", "LPD/LPR", "Line Printer Daemon — network printing.", "caution",
                 "Close unless print server needed. Many printer vulnerabilities. Restrict to printer VLAN.",
                 "Network print servers.")
    ],
    587: [
        PortInfo(587, "tcp", "SMTP Submission", "Email submission with STARTTLS.", "safe",
                 "Safe when TLS enforced. Standard port for email clients submitting mail.",
                 "Mail submission from MUAs.")
    ],
    631: [
        PortInfo(631, "tcp", "IPP/CUPS", "Internet Printing Protocol — CUPS print server.", "caution",
                 "Close unless running a print server. Restrict to localhost or printer VLAN. CUPS has had critical CVEs.",
                 "CUPS print server web interface.")
    ],
    636: [
        PortInfo(636, "tcp", "LDAPS", "LDAP over TLS — secure directory services.", "safe",
                 "Safe with valid TLS. Preferred over plain LDAP (389).",
                 "Secure directory services, Active Directory.")
    ],
    873: [
        PortInfo(873, "tcp", "Rsync", "Remote file synchronization.", "caution",
                 "Use rsync over SSH instead. Plain rsyncd has no encryption. Restrict to trusted IPs.",
                 "File mirroring and backups.")
    ],
    993: [
        PortInfo(993, "tcp", "IMAPS", "IMAP over TLS — secure email retrieval.", "safe",
                 "Safe with valid TLS cert. Use instead of plain IMAP (143).",
                 "Secure email client access.")
    ],
    995: [
        PortInfo(995, "tcp", "POP3S", "POP3 over TLS — secure email download.", "safe",
                 "Safe with valid TLS cert. Prefer IMAPS (993) for multi-device access.",
                 "Secure legacy email download.")
    ],
    1080: [
        PortInfo(1080, "tcp", "SOCKS Proxy", "SOCKS proxy — relays TCP connections.", "danger",
                 "Close unless intentionally running proxy. Open SOCKS proxies enable anonymous abuse.",
                 "Proxy servers, Tor, VPN tunnels.")
    ],
    1433: [
        PortInfo(1433, "tcp", "MSSQL", "Microsoft SQL Server database.", "danger",
                 "Never expose to internet. Use VPN/SSH tunnel. Restrict to app server IPs only.",
                 "SQL Server database connections.")
    ],
    1521: [
        PortInfo(1521, "tcp", "Oracle DB", "Oracle Database listener.", "danger",
                 "Never expose to internet. Restrict to app server IPs. Use strong SID/password policies.",
                 "Oracle database connections.")
    ],
    1723: [
        PortInfo(1723, "tcp", "PPTP", "Point-to-Point Tunneling Protocol — legacy VPN.", "danger",
                 "Close. PPTP encryption is broken. Use WireGuard, OpenVPN, or IPsec instead.",
                 "Legacy VPN connections — should be fully replaced.")
    ],
    1883: [
        PortInfo(1883, "tcp", "MQTT", "Message Queue Telemetry Transport — IoT messaging.", "caution",
                 "Use MQTT over TLS (8883). Plain MQTT sends data in cleartext. Restrict to IoT VLAN.",
                 "IoT device communication, sensor data.")
    ],
    2049: [
        PortInfo(2049, "tcp", "NFS", "Network File System — Unix file sharing.", "danger",
                 "Never expose to internet. Restrict to internal LAN with Kerberos auth. Major target for data exfiltration.",
                 "Unix/Linux file shares.")
    ],
    2375: [
        PortInfo(2375, "tcp", "Docker API", "Docker daemon API — unencrypted.", "danger",
                 "Close immediately. Enables container escape and host takeover. Use TLS on 2376 or restrict to Unix socket.",
                 "Docker remote API — should never be exposed.")
    ],
    2376: [
        PortInfo(2376, "tcp", "Docker API TLS", "Docker daemon API — TLS encrypted.", "caution",
                 "Use only with mutual TLS auth. Restrict to trusted management IPs. Prefer Unix socket.",
                 "Secure Docker remote management.")
    ],
    3128: [
        PortInfo(3128, "tcp", "Squid Proxy", "Squid web proxy — commonly misconfigured.", "danger",
                 "Close unless running internal proxy. Open proxies enable abuse. Restrict to internal IPs with ACLs.",
                 "Web caching proxy server.")
    ],
    3306: [
        PortInfo(3306, "tcp", "MySQL/MariaDB", "MySQL/MariaDB database.", "danger",
                 "Never expose to internet. Use SSH tunnel or VPN. Restrict to app server IPs only.",
                 "Database connections for web applications.")
    ],
    3389: [
        PortInfo(3389, "tcp", "RDP", "Remote Desktop Protocol — Windows remote access.", "danger",
                 "Never expose to internet. Major ransomware target. Use VPN + RDP, or Apache Guacamole with MFA.",
                 "Windows remote desktop administration.")
    ],
    3478: [
        PortInfo(3478, "udp", "STUN", "Session Traversal Utilities for NAT — WebRTC/VoIP.", "safe",
                 "Safe. Used for NAT traversal in WebRTC. No sensitive data exposure.",
                 "VoIP, WebRTC, video conferencing.")
    ],
    5060: [
        PortInfo(5060, "tcp", "SIP", "Session Initiation Protocol — VoIP signaling.", "caution",
                 "Use SIP over TLS (5061). Restrict to VoIP infrastructure IPs. Plain SIP exposes call metadata.",
                 "VoIP phone systems.")
    ],
    5061: [
        PortInfo(5061, "tcp", "SIP TLS", "SIP over TLS — encrypted VoIP signaling.", "safe",
                 "Safe with valid TLS. Use for VoIP to encrypt call setup and metadata.",
                 "Secure VoIP systems.")
    ],
    5353: [
        PortInfo(5353, "udp", "mDNS", "Multicast DNS — Bonjour/Avahi service discovery.", "caution",
                 "Close on servers. Useful only on LAN for device discovery. Can leak internal hostnames.",
                 "Apple Bonjour, Linux Avahi, printer discovery.")
    ],
    5432: [
        PortInfo(5432, "tcp", "PostgreSQL", "PostgreSQL database.", "danger",
                 "Never expose to internet. Use SSH tunnel or VPN. Restrict to app server IPs only.",
                 "PostgreSQL database connections.")
    ],
    5672: [
        PortInfo(5672, "tcp", "AMQP", "Advanced Message Queuing Protocol — RabbitMQ.", "danger",
                 "Never expose to internet. Use AMQPS (5671) with TLS. Restrict to app server IPs.",
                 "Message queue broker.")
    ],
    5900: [
        PortInfo(5900, "tcp", "VNC", "Virtual Network Computing — remote desktop.", "danger",
                 "Never expose to internet. Use over SSH tunnel or VPN. Many VNC servers lack strong auth.",
                 "Remote desktop access — use with extreme caution.")
    ],
    5985: [
        PortInfo(5985, "tcp", "WinRM HTTP", "Windows Remote Management — PowerShell remoting.", "danger",
                 "Close. Use WinRM over HTTPS (5986). Plain HTTP exposes credentials.",
                 "Windows remote administration.")
    ],
    5986: [
        PortInfo(5986, "tcp", "WinRM HTTPS", "Windows Remote Management over HTTPS.", "caution",
                 "Use with strong auth. Restrict to management IPs. Better than 5985 but still high-value target.",
                 "Secure Windows remote administration.")
    ],
    6379: [
        PortInfo(6379, "tcp", "Redis", "Redis key-value store.", "danger",
                 "Never expose to internet. Redis has no auth by default. Use requirepass and rename-command on dangerous ops.",
                 "Caching, session stores, message queues.")
    ],
    6443: [
        PortInfo(6443, "tcp", "Kubernetes API", "Kubernetes API server.", "danger",
                 "Never expose to internet. Use strong RBAC and mTLS. Restrict to control plane IPs only.",
                 "Kubernetes cluster management.")
    ],
    8000: [
        PortInfo(8000, "tcp", "HTTP Alt", "Commonly used for development servers.", "danger",
                 "Close in production. Dev servers are not hardened. Use proper reverse proxy with TLS.",
                 "Development web servers (Django, Flask, etc.).")
    ],
    8080: [
        PortInfo(8080, "tcp", "HTTP Proxy/Alt", "HTTP alternate port — web servers, proxies.", "caution",
                 "Same risks as port 80. Redirect to HTTPS or close. Commonly used for Jenkins, Tomcat.",
                 "Web applications, CI/CD tools.")
    ],
    8443: [
        PortInfo(8443, "tcp", "HTTPS Alt", "HTTPS alternate port — secure web apps.", "safe",
                 "Safe with valid TLS. Commonly used for admin panels, application servers.",
                 "Application servers, admin consoles.")
    ],
    8883: [
        PortInfo(8883, "tcp", "MQTT TLS", "MQTT over TLS — secure IoT messaging.", "safe",
                 "Safe with valid TLS. Use instead of plain MQTT (1883).",
                 "Secure IoT communication.")
    ],
    9000: [
        PortInfo(9000, "tcp", "PHP-FPM", "PHP FastCGI Process Manager — often misconfigured.", "danger",
                 "Close. PHP-FPM listening on TCP is commonly exploited for code execution. Use Unix socket.",
                 "PHP application serving.")
    ],
    9090: [
        PortInfo(9090, "tcp", "Prometheus", "Prometheus monitoring — metrics collection.", "caution",
                 "Restrict to monitoring infrastructure. Never expose to internet. Metrics can reveal system internals.",
                 "Infrastructure monitoring, metrics scraping.")
    ],
    9200: [
        PortInfo(9200, "tcp", "Elasticsearch", "Elasticsearch REST API.", "danger",
                 "Never expose to internet. No auth by default in older versions. Restrict to app servers. Use X-Pack security.",
                 "Search engine, log analytics.")
    ],
    11211: [
        PortInfo(11211, "tcp", "Memcached", "Memcached — in-memory cache.", "danger",
                 "Never expose to internet. No auth. Used in massive DDoS amplification attacks. Restrict to localhost.",
                 "Caching layer for web applications.")
    ],
    27017: [
        PortInfo(27017, "tcp", "MongoDB", "MongoDB database.", "danger",
                 "Never expose to internet. Enable authentication and TLS. Major target for ransomware (unsecured instances).",
                 "NoSQL database for applications.")
    ],
}


def get_port_info(port: int, protocol: str = "tcp") -> Optional[PortInfo]:
    """Look up port information from the database."""
    entries = PORT_DATABASE.get(port)
    if not entries:
        return None
    for entry in entries:
        if entry.protocol == protocol:
            return entry
    # Return first match if specific protocol not found
    return entries[0]


def get_all_ports() -> list[int]:
    """Return all port numbers in the database."""
    return sorted(PORT_DATABASE.keys())
