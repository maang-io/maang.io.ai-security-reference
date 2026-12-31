"""The worked review: the properties a reviewer asks for, checked on both versions."""

from __future__ import annotations

import os
import sqlite3
import subprocess
import tarfile

import pytest

from secrounds.worked_review import fixed, sample

BOTH = [fixed, sample]
FIXED_ONLY = [
    fixed,
    pytest.param(sample, marks=pytest.mark.xfail(strict=True, reason="the sample has this flaw")),
]


@pytest.fixture
def setup(tmp_path, monkeypatch):
    def build(module):
        monkeypatch.setattr(module, "EXPORT_DIR", str(tmp_path))
        db = sqlite3.connect(":memory:")
        db.executescript(module.SCHEMA)
        db.execute("INSERT INTO reports VALUES (1, 10, 'Signups', 'week,count\n1,40')")
        db.execute("INSERT INTO reports VALUES (2, 20, 'Revenue', 'week,total\n1,900')")
        return db, module.User(id=7, team_id=10)

    return build


@pytest.mark.parametrize("module", BOTH)
def test_a_user_exports_a_report_of_their_own_team(module, setup):
    db, user = setup(module)
    assert module.list_reports(db, user) == [(1, "Signups")]
    export = module.create_export(db, user, 1)
    with open(export["path"], encoding="utf-8") as handle:
        assert handle.read().startswith("Signups")
    assert len(export["checksum"]) == 64


@pytest.mark.parametrize("module", BOTH)
def test_an_unknown_format_is_refused(module, setup):
    db, user = setup(module)
    with pytest.raises(ValueError):
        module.create_export(db, user, 1, "exe")


@pytest.mark.parametrize("module", FIXED_ONLY)
def test_a_report_of_another_team_is_not_exported(module, setup):
    db, user = setup(module)
    with pytest.raises(LookupError):
        module.create_export(db, user, 2)
    assert os.listdir(module.EXPORT_DIR) == []


@pytest.mark.parametrize("module", FIXED_ONLY)
def test_the_label_never_reaches_a_shell(module, setup, monkeypatch):
    db, user = setup(module)
    module.create_export(db, user, 1)
    shell_calls = []

    def recording(*args, **kwargs):
        if kwargs.get("shell"):
            shell_calls.append(args)
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(subprocess, "run", recording)
    module.archive_exports(db, user, "q3")
    assert shell_calls == []


@pytest.mark.parametrize("module", FIXED_ONLY)
@pytest.mark.parametrize("label", ["q3 report", "../q3", "", "x" * 41, "q3\n"])
def test_a_label_with_other_characters_is_refused(module, setup, monkeypatch, label):
    db, user = setup(module)
    module.create_export(db, user, 1)
    # The sample's command is recorded and never run.
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0))
    with pytest.raises(ValueError):
        module.archive_exports(db, user, label)


def test_the_corrected_archive_holds_the_exports(setup):
    db, user = setup(fixed)
    fixed.create_export(db, user, 1)
    fixed.create_export(db, user, 1, "json")
    archive = fixed.archive_exports(db, user, "q3")
    with tarfile.open(archive) as tar:
        assert sorted(tar.getnames()) == ["report-1-7.csv", "report-1-7.json"]
