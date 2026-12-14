#!/usr/bin/env python3
"""
Defensive Infrastructure Configuration & TLS Verifier for HealthOS Medical Lab.
Checks local loopback lab endpoints for exposed ports and TLS 1.3 compliance.
"""

import socket
import ssl
from typing import List, Tuple

LAB_ENDPOINTS: List[Tuple[str, int, str]] = [
    ("127.0.0.1", 8081, "Patient Portal Staging HTTP"),
    ("127.0.0.1", 8082, "Clinical IoMT Gateway Simulator"),
    ("127.0.0.1", 4450, "Legacy PACS SMB Lab Share"),
]


def check_port(host: str, port: int, timeout: float = 1.5) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((host, port)) == 0


def check_tls_version(host: str, port: int) -> str:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=2.0) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                return tls_sock.version() or "Unknown"
    except Exception as exc:
        return f"Non-TLS or Handshake Failed ({type(exc).__name__})"


def main() -> None:
    print("=== HealthOS Medical Local Lab Infrastructure Audit ===")
    for host, port, label in LAB_ENDPOINTS:
        is_open = check_port(host, port)
        status = "OPEN" if is_open else "CLOSED"
        tls_info = check_tls_version(host, port) if is_open else "N/A"
        print(f"[{status}] {label} ({host}:{port}) -> Transport: {tls_info}")


if __name__ == "__main__":
    main()
