#!/usr/bin/env python3
"""
Async Port Scanner with Banner Grabbing
----------------------------------------
Educational VAPT tool: scans a target host for open TCP ports using asyncio
for concurrency, then attempts to grab a service banner from each open port.

LEGAL NOTE: Only scan hosts you own or have explicit written authorization
to test. Unauthorized port scanning can violate computer misuse laws.

Usage:
    python3 scanner.py -t <target> -p <ports> [-c <concurrency>] [-o output.json]

Examples:
    python3 scanner.py -t scanme.nmap.org -p 1-1000
    python3 scanner.py -t 192.168.1.10 -p 21,22,80,443,3306,8080
    python3 scanner.py -t 127.0.0.1 -p 1-65535 -c 500 -o results.json
"""

import argparse
import asyncio
import json
import socket
import sys
import time
from datetime import datetime


# A small map of common ports to service names, used only as a fallback
# label when banner grabbing doesn't return anything readable.
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}


def parse_ports(port_str):
    """Parse a port spec like '80', '1-1000', or '22,80,443' into a sorted list of ints."""
    ports = set()
    for part in port_str.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            start, end = int(start), int(end)
            if start < 1 or end > 65535 or start > end:
                raise ValueError(f"Invalid port range: {part}")
            ports.update(range(start, end + 1))
        else:
            p = int(part)
            if p < 1 or p > 65535:
                raise ValueError(f"Invalid port: {p}")
            ports.add(p)
    return sorted(ports)


async def grab_banner(reader, writer, port):
    """
    Attempt to read a banner from an open connection.
    Some services (FTP, SSH, SMTP) send data immediately.
    Others (HTTP) require us to send a request first.
    """
    try:
        # Give banner-sending services a brief window to speak first.
        banner = await asyncio.wait_for(reader.read(1024), timeout=1.5)
        if banner:
            return banner.decode(errors="ignore").strip()
    except (asyncio.TimeoutError, ConnectionResetError):
        pass

    # No banner volunteered — try an HTTP-style probe for common web ports.
    if port in (80, 8080, 8000, 8888):
        try:
            writer.write(b"HEAD / HTTP/1.0\r\n\r\n")
            await writer.drain()
            banner = await asyncio.wait_for(reader.read(1024), timeout=1.5)
            if banner:
                return banner.decode(errors="ignore").strip().split("\r\n")[0]
        except (asyncio.TimeoutError, ConnectionResetError):
            pass

    return None


async def scan_port(target, port, timeout, semaphore, results):
    """Attempt a TCP connection to a single port; if open, try to grab a banner."""
    async with semaphore:
        try:
            conn = asyncio.open_connection(target, port)
            reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            return  # closed / filtered / unreachable — skip silently

        banner = await grab_banner(reader, writer, port)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

        service_guess = COMMON_PORTS.get(port, "unknown")
        results.append({
            "port": port,
            "service_guess": service_guess,
            "banner": banner,
        })
        banner_display = f" | {banner[:80]}" if banner else ""
        print(f"[+] {target}:{port:<6} OPEN  ({service_guess}){banner_display}")


async def run_scan(target, ports, concurrency, timeout):
    semaphore = asyncio.Semaphore(concurrency)
    results = []
    tasks = [scan_port(target, p, timeout, semaphore, results) for p in ports]
    await asyncio.gather(*tasks)
    results.sort(key=lambda r: r["port"])
    return results


def resolve_target(target):
    """Resolve hostname to IP up front so errors surface early and clearly."""
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        print(f"[!] Could not resolve host: {target}")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="Async TCP port scanner with banner grabbing")
    parser.add_argument("-t", "--target", required=True, help="Target hostname or IP")
    parser.add_argument("-p", "--ports", default="1-1024", help="Ports: '80', '1-1000', or '22,80,443' (default: 1-1024)")
    parser.add_argument("-c", "--concurrency", type=int, default=200, help="Max concurrent connections (default: 200)")
    parser.add_argument("--timeout", type=float, default=1.0, help="Per-connection timeout in seconds (default: 1.0)")
    parser.add_argument("-o", "--output", help="Save results to a JSON file")
    args = parser.parse_args()

    ports = parse_ports(args.ports)
    ip = resolve_target(args.target)

    print(f"[*] Target:      {args.target} ({ip})")
    print(f"[*] Ports:       {len(ports)} total")
    print(f"[*] Concurrency: {args.concurrency}")
    print(f"[*] Started:     {datetime.now().isoformat(timespec='seconds')}")
    print("-" * 60)

    start = time.time()
    results = asyncio.run(run_scan(ip, ports, args.concurrency, args.timeout))
    elapsed = time.time() - start

    print("-" * 60)
    print(f"[*] Scan complete in {elapsed:.2f}s — {len(results)} open port(s) found")

    if args.output:
        report = {
            "target": args.target,
            "resolved_ip": ip,
            "scanned_ports": len(ports),
            "scan_duration_seconds": round(elapsed, 2),
            "timestamp": datetime.now().isoformat(),
            "open_ports": results,
        }
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"[*] Results saved to {args.output}")


if __name__ == "__main__":
    main()
