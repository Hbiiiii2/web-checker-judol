#!/usr/bin/env python3
"""
TEST RUNNER — Web Checker Judol
Menjalankan seluruh unit test (Model ML, Flask App, Dataset Maker).
"""

import sys
import unittest

def main():
    print("=" * 65)
    print("       WEB CHECKER JUDOL — AUTOMATED TEST RUNNER       ")
    print("=" * 65)

    loader = unittest.TestLoader()
    suite = loader.discover(start_dir="tests", pattern="test_*.py")

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)

    print("\n" + "=" * 65)
    print("                      TEST SUMMARY                       ")
    print("=" * 65)
    print(f"Total Tests Run : {result.testsRun}")
    print(f"Failures        : {len(result.failures)}")
    print(f"Errors          : {len(result.errors)}")
    print(f"Skipped         : {len(result.skipped)}")

    if result.wasSuccessful():
        print("\n>>> ALL TESTS PASSED SUCCESSFULLY! <<<")
        sys.exit(0)
    else:
        print("\n>>> SOME TESTS FAILED! <<<")
        sys.exit(1)

if __name__ == "__main__":
    main()
