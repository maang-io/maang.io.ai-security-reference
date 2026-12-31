"""Lets each practice test file run against your attempt instead of the reference solution.

Write your answer in `attempt.py` beside a prompt's `solution.py`, then run that prompt's
tests with `IMPL=attempt`:

    IMPL=attempt uv run pytest secrounds/practice/coding/safe_reader -q
"""

import importlib
import os
from types import ModuleType


def load(package: str) -> ModuleType:
    """Import `<package>.<IMPL>`, where IMPL is `solution` unless the environment says otherwise."""
    name = os.environ.get("IMPL", "solution")
    return importlib.import_module(f"{package}.{name}")
