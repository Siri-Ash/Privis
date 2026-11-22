#!/usr/bin/env python3
"""Launcher for Privis AIOps Observability Dashboard with HTTPS / SSL support."""

import os
import sys
import argparse
from pathlib import Path

# Ensure dashboard directory is in sys.path for uvicorn reloader
DASHBOARD_DIR = Path(__file__).parent.resolve()
if str(DASHBOARD_DIR) not in sys.path:
    sys.path.insert(0, str(DASHBOARD_DIR))

import uvicorn
from ssl_certs import ensure_ssl_certificates, CERT_FILE, KEY_FILE


def main():
    parser = argparse.ArgumentParser(description="Privis Dashboard Launcher")
    parser.add_argument("--port", type=int, default=int(os.getenv("PORT", 8443)), help="Server port (default: 8443 for HTTPS, 8080 for HTTP)")
    parser.add_argument("--host", default=os.getenv("HOST", "0.0.0.0"), help="Host to bind (default: 0.0.0.0)")
    parser.add_argument("--http", action="store_true", help="Force plain HTTP instead of HTTPS")
    parser.add_argument("--reload", action="store_true", default=True, help="Enable auto-reload on file changes")
    args = parser.parse_args()

    use_https = not args.http

    ssl_cert = None
    ssl_key = None
    protocol = "http"

    if use_https:
        cert_path, key_path = ensure_ssl_certificates()
        ssl_cert = cert_path
        ssl_key = key_path
        protocol = "https"

    print("=" * 65)
    print("  PRIVIS AIOPS OBSERVABILITY DASHBOARD")
    print(f"  Security  : {'TLS / HTTPS Active (Encrypted)' if use_https else 'Plain HTTP'}")
    print(f"  Access URL: {protocol}://localhost:{args.port}")
    if use_https:
        print(f"  Cert Path : {ssl_cert}")
    print("  Connected to: PostgreSQL 18 & Ollama Local Model")
    print("=" * 65)

    uvicorn_kwargs = {
        "app": "server:app",
        "host": args.host,
        "port": args.port,
        "reload": args.reload,
    }

    if use_https:
        uvicorn_kwargs["ssl_certfile"] = ssl_cert
        uvicorn_kwargs["ssl_keyfile"] = ssl_key

    uvicorn.run(**uvicorn_kwargs)


if __name__ == "__main__":
    main()
