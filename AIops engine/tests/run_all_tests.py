"""Unified Test Runner for Privis AIOps Engine."""

import sys
import os
import traceback

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from tests.test_database_reader import test_telemetry_reader
from tests.test_preprocessing import test_normalization
from tests.test_detection import test_detection_suite
from tests.test_end_to_end_worker import test_end_to_end
from tests.test_api_endpoints import test_api

DIVIDER = "=" * 65

def run_suite(name, test_func):
    print(f"\n{DIVIDER}")
    print(f"  RUNNING SUITE: {name}")
    print(DIVIDER)
    try:
        test_func()
        return 1, 0
    except Exception:
        traceback.print_exc()
        return 0, 1


def main():
    suites = [
        ("Database Retrieval & Checkpoint Mechanism", test_telemetry_reader),
        ("Telemetry Preprocessing & Normalization", test_normalization),
        ("ML & Statistical Anomaly Detection Suite", test_detection_suite),
        ("End-to-End Telemetry-to-Incident Pipeline", test_end_to_end),
        ("AIOps REST API Endpoints", test_api),
    ]

    passed = 0
    failed = 0

    for name, fn in suites:
        p, f = run_suite(name, fn)
        passed += p
        failed += f

    print(f"\n{DIVIDER}")
    print(f"  FINAL SUMMARY:  {passed} suite(s) passed  |  {failed} suite(s) failed")
    print(DIVIDER)

    if failed > 0:
        sys.exit(1)
    else:
        print("\n  ALL AIOPS TEST SUITES PASSED WITH 100% SUCCESS ✓")
        sys.exit(0)


if __name__ == "__main__":
    main()
