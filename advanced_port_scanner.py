#!/usr/bin/env python3
"""
Advanced Concurrent Port Scanner and Service Identifier

Course-appropriate TCP port scanner with:
- Multithreaded scanning
- Timeouts and retries
- Basic banner grabbing / service identification
- Optional CSV or text reports

Use this only on hosts you own or have explicit permission to scan.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

DEFAULT_TIMEOUT = 1.0
DEFAULT_RETRIES = 1
DEFAULT_WORKERS = 100
SOCKET_READ_SIZE = 1024

COMMON_SERVICES: dict[int, str] = {
    20: "FTP-data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPCbind",
    119: "NNTP",
    123: "NTP",
    135: "MSRPC",
    139: "NetBIOS-SSN",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP Submission",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    2049: "NFS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}

TEXT_BANNER_PORTS = {21, 22, 23, 25, 110, 119, 143, 587}
HTTP_PORTS = {80, 8080, 8000, 8888}
HTTPS_PORTS = {443, 8443, 9443}


@dataclass(slots=True)
class ScanResult:
    port: int
    status: str
    service_guess: str
    identified_service: str
    banner: str
    latency_ms: float
    attempts: int


class ScannerError(Exception):
    """Raised for invalid scanner arguments or runtime setup failures."""


def clean_banner(text: str, max_len: int = 160) -> str:
    cleaned = " ".join(text.replace("\x00", " ").split())
    return cleaned[:max_len]


def parse_ports(spec: str) -> list[int]:
    ports: set[int] = set()
    if not spec.strip():
        raise ScannerError("Port specification cannot be empty.")

    for chunk in spec.split(","):
        item = chunk.strip()
        if not item:
            continue

        if "-" in item:
            start_str, end_str = item.split("-", 1)
            try:
                start = int(start_str)
                end = int(end_str)
            except ValueError as exc:
                raise ScannerError(f"Invalid port range: {item}") from exc
            if not (1 <= start <= 65535 and 1 <= end <= 65535):
                raise ScannerError(f"Port range out of bounds: {item}")
            if start > end:
                raise ScannerError(f"Port range start must be <= end: {item}")
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(item)
            except ValueError as exc:
                raise ScannerError(f"Invalid port: {item}") from exc
            if not (1 <= port <= 65535):
                raise ScannerError(f"Port out of bounds: {item}")
            ports.add(port)

    if not ports:
        raise ScannerError("No valid ports were provided.")
    return sorted(ports)


def validate_target(target: str) -> str:
    target = target.strip()
    if not target:
        raise ScannerError("Target cannot be empty.")

    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        pass

    try:
        socket.getaddrinfo(target, None)
    except socket.gaierror as exc:
        raise ScannerError(f"Could not resolve target: {target}") from exc
    return target


def reverse_dns(ip_or_host: str) -> str:
    try:
        info = socket.getaddrinfo(ip_or_host, None, type=socket.SOCK_STREAM)
        ip = info[0][4][0]
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except (socket.gaierror, socket.herror, OSError, IndexError):
        return ""


def recv_text_banner(sock: socket.socket, timeout: float) -> str:
    sock.settimeout(timeout)
    data = sock.recv(SOCKET_READ_SIZE)
    return clean_banner(data.decode("utf-8", errors="replace"))


def probe_http(sock: socket.socket, host: str, timeout: float) -> tuple[str, str]:
    request = (
        f"HEAD / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: course-port-scanner/1.0\r\n"
        f"Connection: close\r\n\r\n"
    )
    sock.settimeout(timeout)
    sock.sendall(request.encode("ascii", errors="ignore"))
    data = sock.recv(SOCKET_READ_SIZE).decode("utf-8", errors="replace")
    banner = clean_banner(data)
    identified = "HTTP" if data.startswith("HTTP/") else ""
    return identified, banner


def probe_https(host: str, port: int, timeout: float) -> tuple[str, str]:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    with socket.create_connection((host, port), timeout=timeout) as raw_sock:
        with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
            request = (
                f"HEAD / HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"User-Agent: course-port-scanner/1.0\r\n"
                f"Connection: close\r\n\r\n"
            )
            tls_sock.settimeout(timeout)
            tls_sock.sendall(request.encode("ascii", errors="ignore"))
            data = tls_sock.recv(SOCKET_READ_SIZE).decode("utf-8", errors="replace")
            banner = clean_banner(data)
            identified = "HTTPS" if data.startswith("HTTP/") else "TLS"
            return identified, banner


def identify_service(host: str, port: int, timeout: float, enable_banner: bool) -> tuple[str, str]:
    if not enable_banner:
        return "", ""

    if port in HTTPS_PORTS:
        try:
            return probe_https(host, port, timeout)
        except (socket.timeout, TimeoutError, ssl.SSLError, OSError):
            return "TLS/HTTPS (possible)", "TLS handshake or HTTPS probe did not return a readable banner"

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            if port in TEXT_BANNER_PORTS:
                banner = recv_text_banner(sock, timeout)
                return COMMON_SERVICES.get(port, ""), banner

            if port in HTTP_PORTS:
                identified, banner = probe_http(sock, host, timeout)
                return identified, banner

            sock.settimeout(timeout)
            try:
                data = sock.recv(SOCKET_READ_SIZE)
            except socket.timeout:
                return "", ""

            banner = clean_banner(data.decode("utf-8", errors="replace"))
            return "", banner
    except (socket.timeout, TimeoutError, OSError):
        return "", ""


def scan_port(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    enable_banner: bool,
) -> ScanResult:
    attempts = max(1, retries + 1)

    for attempt in range(1, attempts + 1):
        start = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                latency_ms = (time.perf_counter() - start) * 1000
                service_guess = COMMON_SERVICES.get(port, socket.getservbyport(port, "tcp") if _safe_getservbyport(port) else "unknown")
                identified_service, banner = identify_service(host, port, timeout, enable_banner)
                return ScanResult(
                    port=port,
                    status="open",
                    service_guess=service_guess,
                    identified_service=identified_service or service_guess,
                    banner=banner,
                    latency_ms=round(latency_ms, 2),
                    attempts=attempt,
                )
        except (socket.timeout, TimeoutError):
            latency_ms = (time.perf_counter() - start) * 1000
            if attempt == attempts:
                return ScanResult(
                    port=port,
                    status="filtered/timeout",
                    service_guess=COMMON_SERVICES.get(port, "unknown"),
                    identified_service="",
                    banner="",
                    latency_ms=round(latency_ms, 2),
                    attempts=attempt,
                )
        except OSError as exc:
            latency_ms = (time.perf_counter() - start) * 1000
            err = getattr(exc, "errno", None)
            if err in {111, 61, 10061}:
                return ScanResult(
                    port=port,
                    status="closed",
                    service_guess=COMMON_SERVICES.get(port, "unknown"),
                    identified_service="",
                    banner="",
                    latency_ms=round(latency_ms, 2),
                    attempts=attempt,
                )
            if attempt == attempts:
                return ScanResult(
                    port=port,
                    status="filtered/timeout",
                    service_guess=COMMON_SERVICES.get(port, "unknown"),
                    identified_service="",
                    banner="",
                    latency_ms=round(latency_ms, 2),
                    attempts=attempt,
                )

    # Defensive fallback; function should always return from inside the loop.
    return ScanResult(
        port=port,
        status="error",
        service_guess=COMMON_SERVICES.get(port, "unknown"),
        identified_service="",
        banner="",
        latency_ms=0.0,
        attempts=attempts,
    )


def _safe_getservbyport(port: int) -> bool:
    try:
        socket.getservbyport(port, "tcp")
        return True
    except OSError:
        return False


def scan_host(
    host: str,
    ports: Iterable[int],
    timeout: float,
    retries: int,
    workers: int,
    enable_banner: bool,
) -> list[ScanResult]:
    results: list[ScanResult] = []
    with ThreadPoolExecutor(max_workers=workers) as executor:
        future_map = {
            executor.submit(scan_port, host, port, timeout, retries, enable_banner): port
            for port in ports
        }
        for future in as_completed(future_map):
            results.append(future.result())
    return sorted(results, key=lambda item: item.port)


def write_csv(results: Iterable[ScanResult], path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as csvfile:
        writer = csv.DictWriter(
            csvfile,
            fieldnames=[
                "port",
                "status",
                "service_guess",
                "identified_service",
                "banner",
                "latency_ms",
                "attempts",
            ],
        )
        writer.writeheader()
        for result in results:
            writer.writerow(asdict(result))


def write_text_report(target: str, results: Iterable[ScanResult], path: Path, reverse_name: str = "") -> None:
    lines = [f"Scan report for {target}"]
    if reverse_name:
        lines.append(f"Reverse DNS: {reverse_name}")
    lines.append("")
    lines.append(f"{'PORT':<8}{'STATUS':<18}{'SERVICE':<20}{'IDENTIFIED':<22}BANNER")
    lines.append("-" * 100)
    for item in results:
        lines.append(
            f"{item.port:<8}{item.status:<18}{item.service_guess:<20}{item.identified_service:<22}{item.banner}"
        )
    path.write_text("\n".join(lines), encoding="utf-8")


def print_results(target: str, results: list[ScanResult], reverse_name: str = "") -> None:
    print(f"\nScan report for {target}")
    if reverse_name:
        print(f"Reverse DNS: {reverse_name}")
    print()
    print(f"{'PORT':<8}{'STATUS':<18}{'SERVICE':<20}{'IDENTIFIED':<22}BANNER")
    print("-" * 100)
    for item in results:
        print(
            f"{item.port:<8}{item.status:<18}{item.service_guess:<20}{item.identified_service:<22}{item.banner}"
        )


def positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Value must be an integer.") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("Value must be greater than 0.")
    return parsed


def non_negative_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Value must be an integer.") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError("Value cannot be negative.")
    return parsed


def positive_float(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Value must be a number.") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("Value must be greater than 0.")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Advanced concurrent TCP port scanner with banner grabbing and CSV/text reporting."
    )
    parser.add_argument("target", help="Target IPv4/IPv6 address or hostname")
    parser.add_argument(
        "-p",
        "--ports",
        default="1-1024",
        help="Ports to scan, e.g. 22,80,443 or 1-1024 or 20-25,80,443",
    )
    parser.add_argument("-t", "--timeout", type=positive_float, default=DEFAULT_TIMEOUT, help="Socket timeout in seconds")
    parser.add_argument("-r", "--retries", type=non_negative_int, default=DEFAULT_RETRIES, help="Number of retries after the first attempt")
    parser.add_argument("-w", "--workers", type=positive_int, default=DEFAULT_WORKERS, help="Number of worker threads")
    parser.add_argument("--no-banner", action="store_true", help="Disable banner grabbing/service probing")
    parser.add_argument("--open-only", action="store_true", help="Display only open ports")
    parser.add_argument("--csv", help="Write CSV report to this file path")
    parser.add_argument("--txt", help="Write text report to this file path")
    parser.add_argument("--reverse-dns", action="store_true", help="Attempt reverse DNS lookup for the target")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    try:
        host = validate_target(args.target)
        ports = parse_ports(args.ports)
    except ScannerError as exc:
        parser.error(str(exc))

    reverse_name = reverse_dns(host) if args.reverse_dns else ""

    started = time.perf_counter()
    results = scan_host(
        host=host,
        ports=ports,
        timeout=args.timeout,
        retries=args.retries,
        workers=args.workers,
        enable_banner=not args.no_banner,
    )
    elapsed = time.perf_counter() - started

    visible_results = [item for item in results if item.status == "open"] if args.open_only else results
    print_results(host, visible_results, reverse_name=reverse_name)
    print(f"\nScanned {len(ports)} port(s) in {elapsed:.2f} seconds.")

    open_count = sum(1 for item in results if item.status == "open")
    closed_count = sum(1 for item in results if item.status == "closed")
    filtered_count = sum(1 for item in results if item.status == "filtered/timeout")
    print(f"Open: {open_count} | Closed: {closed_count} | Filtered/Timeout: {filtered_count}")

    if args.csv:
        write_csv(visible_results, Path(args.csv))
        print(f"CSV report written to: {args.csv}")

    if args.txt:
        write_text_report(host, visible_results, Path(args.txt), reverse_name=reverse_name)
        print(f"Text report written to: {args.txt}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
