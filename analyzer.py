"""Security analyzer that correlates open ports against the port database."""

from dataclasses import dataclass, field
from typing import Optional

from port_database import get_port_info, PortInfo


@dataclass
class PortResult:
    port: int
    protocol: str
    is_open: bool
    info: Optional[PortInfo] = None


@dataclass
class ScanReport:
    host: str
    tcp_results: list[PortResult] = field(default_factory=list)
    udp_results: list[PortResult] = field(default_factory=list)
    unknown_open: list[PortResult] = field(default_factory=list)

    @property
    def all_open(self) -> list[PortResult]:
        return [r for r in self.tcp_results + self.udp_results if r.is_open]

    @property
    def open_by_risk(self) -> dict[str, list[PortResult]]:
        grouped: dict[str, list[PortResult]] = {
            "safe": [], "caution": [], "danger": [], "unknown": []
        }
        for r in self.all_open:
            if r.info:
                grouped[r.info.risk_level].append(r)
            else:
                grouped["unknown"].append(r)
        return grouped

    @property
    def summary(self) -> dict:
        open_ports = [r for r in self.all_open]
        risks = self.open_by_risk
        return {
            "total_scanned": len(self.tcp_results) + len(self.udp_results),
            "total_open": len(open_ports),
            "safe_count": len(risks["safe"]),
            "caution_count": len(risks["caution"]),
            "danger_count": len(risks["danger"]),
            "unknown_count": len(risks["unknown"]),
        }


def analyze_results(
    host: str,
    open_tcp: list[int],
    open_udp: list[int],
    scanned_tcp: list[int],
    scanned_udp: list[int],
) -> ScanReport:
    """Build a full scan report from raw port lists."""
    report = ScanReport(host=host)

    for port in scanned_tcp:
        is_open = port in open_tcp
        info = get_port_info(port, "tcp") if is_open else None
        report.tcp_results.append(PortResult(
            port=port, protocol="tcp", is_open=is_open, info=info,
        ))

    for port in scanned_udp:
        is_open = port in open_udp
        info = get_port_info(port, "udp") if is_open else None
        report.udp_results.append(PortResult(
            port=port, protocol="udp", is_open=is_open, info=info,
        ))

    for port in open_tcp:
        if not get_port_info(port, "tcp"):
            report.unknown_open.append(PortResult(
                port=port, protocol="tcp", is_open=True, info=None,
            ))

    for port in open_udp:
        if not get_port_info(port, "udp"):
            report.unknown_open.append(PortResult(
                port=port, protocol="udp", is_open=True, info=None,
            ))

    return report


def generate_recommendations(report: ScanReport) -> list[str]:
    """Generate actionable recommendations based on scan results."""
    recommendations: list[str] = []
    risks = report.open_by_risk

    if risks["danger"]:
        recommendations.append("CRITICAL: The following dangerous ports should be closed immediately:")
        for r in risks["danger"]:
            service = r.info.service if r.info else "Unknown"
            recom = r.info.recommendation if r.info else "Investigate and close if unnecessary."
            recommendations.append(f"  • Port {r.port}/{r.protocol.upper()} ({service}): {recom}")

    if risks["caution"]:
        recommendations.append("\nWARNING: Review these ports — they carry risk if misconfigured:")
        for r in risks["caution"]:
            service = r.info.service if r.info else "Unknown"
            recom = r.info.recommendation if r.info else "Review configuration."
            recommendations.append(f"  • Port {r.port}/{r.protocol.upper()} ({service}): {recom}")

    if risks["unknown"]:
        recommendations.append("\nINFO: Unknown open ports detected. Investigate what services are running:")
        for r in risks["unknown"]:
            recommendations.append(
                f"  • Port {r.port}/{r.protocol.upper()}: Not in database. "
                f"Run 'lsof -i :{r.port}' or 'ss -tlnp | grep :{r.port}' to identify."
            )

    if not risks["danger"] and not risks["caution"] and not risks["unknown"]:
        recommendations.append("All detected open ports are known-safe services. No action required.")

    recommendations.append("\nGeneral hardening tips:")
    recommendations.append("  • Use a host firewall (iptables/nftables/ufw) to restrict access by source IP.")
    recommendations.append("  • Run 'nmap -sV <host>' for service version detection.")
    recommendations.append("  • Keep all services patched and up to date.")
    recommendations.append("  • Disable any service you don't actively use.")

    return recommendations
