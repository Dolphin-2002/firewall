"""Rich terminal output formatting with colors, tables, and progress indicators."""

import sys
import shutil
from typing import Optional

# Terminal color codes
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
BLUE = "\033[34m"
MAGENTA = "\033[35m"
CYAN = "\033[36m"
WHITE = "\033[37m"
BG_RED = "\033[41m"
BG_GREEN = "\033[42m"
BG_YELLOW = "\033[43m"
BG_BLUE = "\033[44m"


def supports_color() -> bool:
    """Check if the terminal supports ANSI colors."""
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def color(text: str, color_code: str) -> str:
    """Wrap text in ANSI color codes if terminal supports it."""
    if not supports_color():
        return text
    return f"{color_code}{text}{RESET}"


def bold(text: str) -> str:
    return color(text, BOLD)


def dim(text: str) -> str:
    return color(text, DIM)


def red(text: str) -> str:
    return color(text, RED)


def green(text: str) -> str:
    return color(text, GREEN)


def yellow(text: str) -> str:
    return color(text, YELLOW)


def blue(text: str) -> str:
    return color(text, BLUE)


def cyan(text: str) -> str:
    return color(text, CYAN)


def magenta(text: str) -> str:
    return color(text, MAGENTA)


def risk_color(risk: str) -> str:
    """Return color for a risk level."""
    colors = {
        "safe": green,
        "caution": yellow,
        "danger": red,
        "depends": yellow,
    }
    return colors.get(risk, dim)(risk.upper())


def progress_bar(current: int, total: int, width: int = 40) -> str:
    """Draw a terminal progress bar."""
    if total == 0:
        return ""
    pct = current / total
    filled = int(width * pct)
    bar = "█" * filled + "░" * (width - filled)
    return f"[{bar}] {current}/{total} ({pct * 100:.0f}%)"


def print_header(title: str) -> None:
    """Print a bold section header."""
    term_width = shutil.get_terminal_size().columns
    print()
    print(bold("═" * term_width))
    print(bold(f"  {title}"))
    print(bold("═" * term_width))
    print()


def print_banner() -> None:
    """Print the tool banner."""
    banner = r"""
  ╔══════════════════════════════════════════════════════╗
  ║     ███████╗ ██████╗ ██╗   ██╗████████╗███████╗      ║
  ║     ██╔════╝██╔═══██╗██║   ██║╚══██╔══╝██╔════╝      ║
  ║     ███████╗██║   ██║██║   ██║   ██║   ███████╗      ║
  ║     ╚════██║██║   ██║██║   ██║   ██║   ╚════██║      ║
  ║     ███████║╚██████╔╝╚██████╔╝   ██║   ███████║      ║
  ║     ╚══════╝ ╚═════╝  ╚═════╝    ╚═╝   ╚══════╝      ║
  ║                                                      ║
  ║         Firewall Audit & Port Security Scanner        ║
  ╚══════════════════════════════════════════════════════╝
"""
    print(cyan(banner))


def print_summary_table(summary: dict) -> None:
    """Print the scan summary in a formatted table."""
    print_header("SCAN SUMMARY")
    label_total = "Total ports scanned:"
    label_open = "Open ports found:"
    label_safe = "Safe ports:"
    label_caution = "Caution ports:"
    label_danger = "Dangerous ports:"
    print(f"  {label_total:<28} {bold(str(summary['total_scanned']))}")
    print(f"  {label_open:<28} {bold(str(summary['total_open']))}")
    print(f"  {green(label_safe):<28} {green(str(summary['safe_count']))}")
    print(f"  {yellow(label_caution):<28} {yellow(str(summary['caution_count']))}")
    print(f"  {red(label_danger):<28} {red(str(summary['danger_count']))}")
    if summary["unknown_count"] > 0:
        label_unknown = "Unknown ports:"
        print(f"  {magenta(label_unknown):<28} {magenta(str(summary['unknown_count']))}")
    print()


def print_port_details(report) -> None:
    """Print detailed information about each open port."""
    from analyzer import ScanReport
    risks = report.open_by_risk

    for risk_level in ["danger", "caution", "unknown", "safe"]:
        ports = risks[risk_level]
        if not ports:
            continue

        titles = {
            "danger": "DANGEROUS PORTS — ACTION REQUIRED",
            "caution": "PORTS REQUIRING REVIEW",
            "unknown": "UNKNOWN OPEN PORTS",
            "safe": "SAFE OPEN PORTS",
        }
        color_fns = {
            "danger": red,
            "caution": yellow,
            "unknown": magenta,
            "safe": green,
        }

        print_header(titles[risk_level])
        for r in ports:
            info = r.info
            if info:
                print(f"  {bold(f'{r.port}/{r.protocol.upper()}')}  {cyan(info.service)}  [{risk_color(risk_level)}]")
                print(f"    {dim(info.description)}")
                print(f"    {yellow('Usage:')} {info.typical_usage}")
                print(f"    {bold('Recommendation:')} {info.recommendation}")
            else:
                marker = red("⚠") if risk_level == "danger" else yellow("?")
                print(f"  {bold(f'{r.port}/{r.protocol.upper()}')}  {marker}  [{risk_color(risk_level)}]")
                print(f"    {dim('No entry in port database.')}")
                print(f"    {bold('Action:')} Run 'ss -tlnp | grep :{r.port}' to identify the service.")
            print()


def print_recommendations(recommendations: list[str]) -> None:
    """Print security recommendations."""
    print_header("RECOMMENDATIONS")
    for line in recommendations:
        if line.startswith("CRITICAL:"):
            print(f"  {red(bold(line))}")
        elif line.startswith("WARNING:"):
            print(f"  {yellow(bold(line))}")
        elif line.startswith("INFO:"):
            print(f"  {blue(line)}")
        elif line == "":
            print()
        else:
            print(f"  {line}")
    print()


def print_progress(completed: int, total: int) -> None:
    """Update the progress line in-place."""
    if not supports_color():
        return
    bar = progress_bar(completed, total)
    sys.stdout.write(f"\r  {bar}")
    sys.stdout.flush()


def clear_progress_line() -> None:
    """Clear the progress line."""
    if supports_color():
        sys.stdout.write("\r" + " " * 80 + "\r")
        sys.stdout.flush()
