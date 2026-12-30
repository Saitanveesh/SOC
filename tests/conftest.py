"""Pytest path setup (unittest uses tests/helpers.py instead)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
