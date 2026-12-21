"""Pytest configuration ensuring `verishield_py` is importable without manual PYTHONPATH."""

from __future__ import annotations

import sys
from pathlib import Path

_REF_ROOT = str(Path(__file__).resolve().parent.parent)
if _REF_ROOT not in sys.path:
    sys.path.insert(0, _REF_ROOT)
