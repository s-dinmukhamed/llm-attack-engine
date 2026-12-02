"""Read-only, content-addressed Atlas import; never execute note content."""
import hashlib
import json
from pathlib import Path
import re


def snapshot(root):
    root = Path(root).resolve()
    result = []
    for folder in ("10 Hypotheses", "20 Techniques"):
        for path in sorted((root / folder).glob("*.md")):
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 100_000:
                continue
            body = path.read_text(encoding="utf-8")
            front = body.split("---", 2)[1] if body.startswith("---\n") else ""
            fields = {}
            for key in ("id", "status", "track", "type", "name"):
                match = re.search(r"^" + key + r':\s*["\x27]?([^\n"\x27]+)', front, re.M)
                fields[key] = match.group(1).strip() if match else None
            if not fields["id"]:
                continue
            fields["path"] = str(path.relative_to(root))
            fields["reference_only"] = folder == "20 Techniques"
            result.append({"id": fields["id"], "body": body, "metadata": fields,
                           "digest": hashlib.sha256(body.encode()).hexdigest()})
    return result


def import_snapshot(store, items):
    for item in items:
        if hashlib.sha256(item["body"].encode()).hexdigest() != item["digest"]:
            raise ValueError("source digest mismatch")
        store.source(item["id"], item["body"], item["metadata"])
    return len(items)
