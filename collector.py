"""Compatibility launcher for the SaaS-documented collector run command.

Run directly from source: python collector.py --url ... --id ...
For general CLI commands use: python privis_cli.py --help
"""
import sys
from pathlib import Path

# Ensure imports work when launched by absolute path from any working directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from privis_collector.cli import app

if __name__ == "__main__":
    app(args=["run", *sys.argv[1:]])
