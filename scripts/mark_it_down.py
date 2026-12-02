"""Thin entry point. Run it yourself from a terminal; the skill itself never executes it.

Usage: python scripts/mark_it_down.py --input notes.txt --output notes.md
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from mark_it_down.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
