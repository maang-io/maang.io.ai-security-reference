"""Run the probe behind a wrapper command and collect its answers. Used by the tests."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]


def run(command: list[str], env: dict, timeout: int = 60) -> subprocess.CompletedProcess:
    """Run a command from the lab folder and capture what it prints."""
    return subprocess.run(
        command, check=False, env=env, cwd=LAB, capture_output=True, text=True, timeout=timeout
    )


def collect(command: list[str], env: dict) -> dict:
    """Run a command that ends in the probe (with ISOLAB_FORMAT=json in env)."""
    done = run(command, env)
    assert done.returncode == 0, done.stderr
    result = json.loads(done.stdout)
    return {
        "answers": {answer["key"]: answer["answer"] for answer in result["answers"]},
        "details": {answer["key"]: answer["detail"] for answer in result["answers"]},
        "context": result["context"],
    }


def run_probe(env: dict, *wrapper: str) -> dict:
    """Run the probe behind a wrapper such as ("unshare", "--uts")."""
    return collect([*wrapper, sys.executable, "-m", "isolab.probe"], env)
