"""Fixtures: start one build of the notes API, with its stubs, on free loopback ports."""

from __future__ import annotations

import pytest
from notesapi import core, vulnerable
from notesapi.testkit import EVERY_BUILD, SAFE_BUILDS, build_name


@pytest.fixture
def start():
    """Start a build; every lab started in a test is shut down when the test ends."""
    labs = []

    def _start(app) -> core.Lab:
        labs.append(core.start_lab(app))
        return labs[-1]

    yield _start
    for lab in labs:
        lab.close()


@pytest.fixture(params=EVERY_BUILD, ids=build_name)
def any_lab(request, start) -> core.Lab:
    return start(request.param)


@pytest.fixture(params=SAFE_BUILDS, ids=build_name)
def safe_lab(request, start) -> core.Lab:
    return start(request.param)


@pytest.fixture
def vulnerable_lab(start) -> core.Lab:
    return start(vulnerable)
