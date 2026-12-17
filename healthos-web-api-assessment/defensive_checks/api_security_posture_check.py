#!/usr/bin/env python3
"""
Defensive HTTP Security Header & TLS Posture Checker (HealthOS Medical Lab).
Performs strictly read-only transport and header checks against a local staging URL.
"""

import socket
import ssl
import urllib.request
from typing import Dict, List

REQUIRED_HEADERS: List[str] = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
]


def inspect_tls(host: str, port: int = 443) -> str:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=3.0) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as wrapped:
                return wrapped.version() or "Unknown"
    except Exception as exc:
        return f"Unavailable ({type(exc).__name__})"


def inspect_headers(url: str) -> Dict[str, str]:
    req = urllib.request.Request(url, method="HEAD")
    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            return {h: resp.headers.get(h, "MISSING") for h in REQUIRED_HEADERS}
    except Exception as exc:
        return {"error": f"Request failed ({type(exc).__name__})"}


if __name__ == "__main__":
    print("=== HealthOS Medical Defensive Web/API Header & TLS Verifier ===")
    print("Configure TARGET_URL to point only at your isolated local staging replica (127.0.0.1).")
    target_host = "127.0.0.1"
    target_url = f"http://{target_host}:8081/"
    print(f"TLS Check ({target_host}:443): {inspect_tls(target_host, 443)}")
    print(f"Header Check ({target_url}): {inspect_headers(target_url)}")
