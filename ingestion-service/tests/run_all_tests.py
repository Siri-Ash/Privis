"""Run All Test Suites for Privis Ingestion Pipeline Service.

Usage (from ingestion-service directory):
    .venv\\Scripts\\python.exe tests\\run_all_tests.py

Runs all 3 test modules sequentially and prints a final pass/fail summary.
"""

import sys
import os
import traceback

# Add project root directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

# ---- Import test modules ----
try:
    import tests.test_unit_and_pipeline as suite1
except ImportError as e:
    print(f"[IMPORT ERROR] test_unit_and_pipeline: {e}")
    suite1 = None

try:
    import tests.test_auth_and_provisioning as suite2
except ImportError as e:
    print(f"[IMPORT ERROR] test_auth_and_provisioning: {e}")
    suite2 = None

try:
    import tests.test_v2_metrics_and_encryption as suite3
except ImportError as e:
    print(f"[IMPORT ERROR] test_v2_metrics_and_encryption: {e}")
    suite3 = None


DIVIDER = "=" * 65

def run_suite(name: str, module, fn_name: str = "run_pipeline_tests"):
    """Runs a named test suite and returns (passed, failed) counts."""
    print(f"\n{DIVIDER}")
    print(f"  SUITE: {name}")
    print(DIVIDER)

    if module is None:
        print(f"  [SKIP] Module not imported.")
        return 0, 1

    fn = getattr(module, fn_name, None)
    if fn is None:
        # Try alternate names
        for alt in ("run_tests", "main"):
            fn = getattr(module, alt, None)
            if fn:
                break

    if fn is None:
        print(f"  [SKIP] No runnable function found in module.")
        return 0, 1

    try:
        fn()
        return 1, 0  # Suite passed
    except SystemExit as e:
        # Some test suites call sys.exit — treat non-zero as failure
        if e.code == 0:
            return 1, 0
        print(f"  [FAIL] Suite exited with code {e.code}")
        return 0, 1
    except Exception:
        traceback.print_exc()
        return 0, 1


def main():
    suites = [
        ("Unit + Pipeline Tests",         suite1, "run_pipeline_tests"),
        ("Auth + Provisioning Tests",      suite2, "run_tests"),
        ("V2 Metrics + Encryption Tests",  suite3, "run_tests"),
    ]

    total_passed = 0
    total_failed = 0

    for name, module, fn_name in suites:
        passed, failed = run_suite(name, module, fn_name)
        total_passed += passed
        total_failed += failed

    print(f"\n{DIVIDER}")
    print(f"  FINAL RESULTS:  {total_passed} suite(s) passed  |  {total_failed} suite(s) failed")
    print(DIVIDER)

    if total_failed > 0:
        sys.exit(1)
    else:
        print("\n  ALL TESTS PASSED ✓")
        sys.exit(0)


if __name__ == "__main__":
    main()
