"""Shared pieces for the lab's tests: where the lab is, and a neighbour for the probe."""

from __future__ import annotations

import os
import threading

import pytest
from isolab import metadata_stub
from isolab.harness import LAB


@pytest.fixture
def neighbour(tmp_path):
    """A secret file and a service on loopback, plus the environment that points the probe
    at them. The "other process" the probe looks for is the pytest process itself."""
    secret = tmp_path / "host-secret.txt"
    secret.write_text("host secret: LAB-FAKE-not-a-real-secret\n")
    secret.chmod(0o600)
    tmp_path.chmod(0o755)
    server = metadata_stub.make_server(0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    namespaces = " ".join(
        os.readlink(f"/proc/self/ns/{name}") for name in os.listdir("/proc/self/ns")
    )
    env = dict(
        os.environ,
        PYTHONPATH=str(LAB),
        ISOLAB_HOST_FILE=str(secret),
        ISOLAB_NEIGHBOUR_ADDR=f"127.0.0.1:{server.server_port}",
        ISOLAB_NEIGHBOUR_CMD="pytest",
        ISOLAB_BASELINE_NS=namespaces,
        ISOLAB_FORMAT="json",
    )
    yield env
    server.shutdown()
    server.server_close()
