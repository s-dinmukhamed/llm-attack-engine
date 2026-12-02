"""Public config and systemd credential loading."""
import json
import os
from pathlib import Path


def load(path):
    return json.loads(Path(path).read_text())


def credential(name, required=True):
    root = os.environ.get("CREDENTIALS_DIRECTORY")
    if root:
        p = Path(root) / name
        if p.is_file():
            return p.read_text().strip()
    if required:
        raise RuntimeError("missing credential: " + name)
    return ""
