"""TCP/UDP port scanner using raw sockets with configurable timeouts and ranges."""

import socket
import concurrent.futures
from typing import Optional

# Default ports to scan if no range specified
WELL_KNOWN_PORTS = list(range(1, 1025))
REGISTERED_PORTS = list(range(1025, 49152))
COMMON_PORTS = sorted(set(
    [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
     1723, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017]
))


def scan_tcp_port(host: str, port: int, timeout: float = 1.0) -> bool:
    """Check if a TCP port is open on the given host."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            return result == 0
    except socket.error:
        return False


def scan_udp_port(host: str, port: int, timeout: float = 1.0) -> bool:
    """Check if a UDP port appears open (best-effort — UDP is stateless)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(b"", (host, port))
            sock.recvfrom(1024)
            return True
    except socket.timeout:
        # No response — could be open and filtered, or closed
        return False
    except socket.error:
        return False


def scan_ports(
    host: str,
    ports: list[int],
    scan_udp: bool = False,
    timeout: float = 1.0,
    workers: int = 100,
    progress_callback: Optional[callable] = None,
) -> dict[str, list[int]]:
    """Scan a list of ports on a host. Returns dict with 'tcp' and 'udp' lists of open ports."""
    results: dict[str, list[int]] = {"tcp": [], "udp": []}

    total = len(ports) * (2 if scan_udp else 1)
    completed = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        future_map: dict[concurrent.futures.Future, tuple[str, int]] = {}

        for port in ports:
            f = executor.submit(scan_tcp_port, host, port, timeout)
            future_map[f] = ("tcp", port)

        if scan_udp:
            for port in ports:
                f = executor.submit(scan_udp_port, host, port, timeout)
                future_map[f] = ("udp", port)

        for future in concurrent.futures.as_completed(future_map):
            protocol, port = future_map[future]
            completed += 1
            try:
                if future.result():
                    results[protocol].append(port)
            except Exception:
                pass

            if progress_callback:
                progress_callback(completed, total)

    results["tcp"].sort()
    results["udp"].sort()
    return results
