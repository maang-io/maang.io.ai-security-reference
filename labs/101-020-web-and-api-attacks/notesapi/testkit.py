"""Helpers the lab's tests share: which builds exist, and a signed-in client."""

from __future__ import annotations

import importlib
import importlib.util

from notesapi import core, fixed, vulnerable
from notesapi.exploits import Session

# A learner's own build. Copy vulnerable.py to mine.py, fix it, and the tests that the
# fixed build must pass run against it too.
_HAS_MINE = importlib.util.find_spec("notesapi.mine") is not None
MINE = importlib.import_module("notesapi.mine") if _HAS_MINE else None

EVERY_BUILD = [vulnerable, fixed] + ([MINE] if MINE else [])
SAFE_BUILDS = [fixed] + ([MINE] if MINE else [])


def build_name(app) -> str:
    return app.__name__.rsplit(".", 1)[-1]


def as_user(lab: core.Lab, token: str = "alice-token") -> Session:
    return Session(lab.url, token)
