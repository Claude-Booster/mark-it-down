"""Entry point for the offline tests of the mark-it-down skill (MIT licensed). Standard library only.

Run from the skill folder:  python -B tests/run_tests.py
Discovers every test_*.py module in this folder (shared fixtures live in _helpers.py).
The skill under test is the folder that contains this tests directory.
Set MARK_IT_DOWN_SKILL_DIR to test a different skill directory.
"""

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))


def main():
    suite = unittest.defaultTestLoader.discover(str(HERE), pattern="test_*.py", top_level_dir=str(HERE))
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
