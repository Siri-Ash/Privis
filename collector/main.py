#!/usr/bin/env python3
"""Main entry point for Privis Local Collector Desktop Application."""

import sys
import argparse
from .gui import main as gui_main
from .config import CollectorConfig
from .daemon import CollectorDaemon


def cli_main():
    parser = argparse.ArgumentParser(description="Privis Local Collector")
    parser.add_argument("--url", default="http://localhost:8080", help="SaaS Platform URL")
    parser.add_argument("--id", help="Collector ID")
    parser.add_argument("--key", help="Collector API Key")
    parser.add_argument("--interval", type=float, default=1.0, help="Transmission interval in seconds")
    parser.add_argument("--headless", action="store_true", help="Run in headless daemon mode without GUI")
    args = parser.parse_args()

    if args.headless:
        config = CollectorConfig()
        if args.url:
            config.saas_base_url = args.url
        if args.id:
            config.collector_id = args.id
        if args.key:
            config.api_key = args.key
        if args.interval:
            config.interval_seconds = args.interval

        print("=" * 60)
        print("Privis Local Collector (Headless CLI Mode)")
        print(f"Target SaaS  : {config.saas_base_url}")
        print(f"Collector ID : {config.collector_id}")
        print(f"Cadence      : {config.interval_seconds}s")
        print("=" * 60)

        daemon = CollectorDaemon(config, on_event_callback=lambda p: print(f"[ACK] Telemetry sent: {p['payload_id'][:8]}"))
        daemon.start()

        import time
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            daemon.stop()
            print("\nCollector daemon stopped.")
    else:
        gui_main()


if __name__ == "__main__":
    cli_main()
