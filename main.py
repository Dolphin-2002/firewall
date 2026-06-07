#!/usr/bin/env python3
"""Firewall Audit & Port Security Scanner — CLI entry point."""

import argparse
import sys
import time

from scanner import scan_ports, COMMON_PORTS, WELL_KNOWN_PORTS
from analyzer import analyze_results, generate_recommendations
from output import (
    print_banner,
    print_summary_table,
    print_port_details,
    print_recommendations,
    print_progress,
    clear_progress_line,
    red,
    yellow,
    bold,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Firewall Audit & Port Security Scanner — scan open ports and assess security risk.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s 127.0.0.1                    Scan localhost (top common ports)
  %(prog)s 192.168.1.1 -p 1-1000       Scan ports 1–1000
  %(prog)s 10.0.0.1 --all-ports         Scan all 1–65535 TCP ports
  %(prog)s 10.0.0.1 -p 22,80,443        Scan specific ports
  %(prog)s 10.0.0.1 --udp               Include UDP scan (slower)
  %(prog)s 10.0.0.1 -t 2.0 -w 200       Custom timeout and concurrency
        """,
    )
    parser.add_argument(
        "host",
        help="Target host IP address or hostname to scan.",
    )
    parser.add_argument(
        "-p", "--ports",
        default="common",
        help="Port range: 'common' (default), 'well-known' (1-1024), 'all' (1-65535), "
             "or a range like '1-1000', or comma-separated like '22,80,443'.",
    )
    parser.add_argument(
        "-t", "--timeout",
        type=float,
        default=1.0,
        help="Socket timeout in seconds per port (default: 1.0).",
    )
    parser.add_argument(
        "-w", "--workers",
        type=int,
        default=100,
        help="Number of concurrent scan threads (default: 100).",
    )
    parser.add_argument(
        "--udp",
        action="store_true",
        help="Also scan UDP ports (significantly slower).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON instead of formatted text.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="fwall v1.0.0",
    )
    return parser.parse_args()


def parse_port_range(port_spec: str) -> list[int]:
    """Parse user-specified port ranges into a list of port numbers."""
    port_spec = port_spec.strip().lower()

    if port_spec == "common":
        return COMMON_PORTS
    elif port_spec == "well-known":
        return list(range(1, 1025))
    elif port_spec == "all":
        return list(range(1, 65536))

    # Comma-separated list or range
    ports: list[int] = []
    for part in port_spec.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            try:
                ports.extend(range(int(start), int(end) + 1))
            except ValueError:
                print(f"{red('Error:')} Invalid port range: {part}", file=sys.stderr)
                sys.exit(1)
        else:
            try:
                ports.append(int(part))
            except ValueError:
                print(f"{red('Error:')} Invalid port: {part}", file=sys.stderr)
                sys.exit(1)

    # Filter valid port range
    ports = [p for p in ports if 1 <= p <= 65535]
    if not ports:
        print(f"{red('Error:')} No valid ports specified.", file=sys.stderr)
        sys.exit(1)
    return sorted(set(ports))


def json_output(report, recommendations: list[str]) -> None:
    """Output scan results as JSON."""
    import json

    result = {
        "host": report.host,
        "summary": report.summary,
        "open_ports": [],
        "recommendations": [
            r for r in recommendations if not r.startswith("\n") and r != ""
        ],
    }
    for r in report.all_open:
        entry = {
            "port": r.port,
            "protocol": r.protocol,
        }
        if r.info:
            entry.update({
                "service": r.info.service,
                "description": r.info.description,
                "risk_level": r.info.risk_level,
                "recommendation": r.info.recommendation,
            })
        else:
            entry.update({
                "service": "unknown",
                "description": "Not in port database",
                "risk_level": "unknown",
                "recommendation": f"Run 'lsof -i :{r.port}' to identify.",
            })
        result["open_ports"].append(entry)

    print(json.dumps(result, indent=2))


def main() -> None:
    args = parse_args()

    if not args.json:
        print_banner()

    ports = parse_port_range(args.ports)
    scan_udp_flag = args.udp

    if not args.json:
        port_desc = f"{args.ports} ({len(ports)} ports)"
        if scan_udp_flag:
            port_desc += " + UDP"
        print(f"  Target: {bold(args.host)}")
        print(f"  Ports:  {port_desc}")
        print(f"  Workers: {args.workers}  |  Timeout: {args.timeout}s")
        print()

    # Progress callback for interactive mode
    def on_progress(completed: int, total: int) -> None:
        if not args.json:
            print_progress(completed, total)

    start_time = time.time()

    raw_results = scan_ports(
        host=args.host,
        ports=ports,
        scan_udp=scan_udp_flag,
        timeout=args.timeout,
        workers=args.workers,
        progress_callback=on_progress,
    )

    clear_progress_line()

    elapsed = time.time() - start_time

    # Build report
    scanned_udp = ports if scan_udp_flag else []
    report = analyze_results(
        host=args.host,
        open_tcp=raw_results["tcp"],
        open_udp=raw_results["udp"],
        scanned_tcp=ports,
        scanned_udp=scanned_udp,
    )

    recommendations = generate_recommendations(report)

    if args.json:
        json_output(report, recommendations)
        return

    # Print results
    print(f"  Scan completed in {elapsed:.1f}s")
    print_summary_table(report.summary)

    if report.all_open:
        print_port_details(report)
    else:
        from output import print_header
        print_header("RESULT")
        print(f"  {yellow('No open ports detected.')} The host appears well-firewalled.")
        print()

    print_recommendations(recommendations)


if __name__ == "__main__":
    main()
