import os

import pytest
from secrounds.worked.cases import make_workspace


@pytest.fixture
def root(tmp_path) -> str:
    """A workspace on disk. The path is resolved first, as macOS keeps /var behind a link."""
    root = os.path.join(os.path.realpath(tmp_path), "app")
    make_workspace(root)
    return root
