"""Read-only APP launch diagnostics; never execute a model task.

Usage: python3 -m piengine.preflight --app all
Exit 0 means the offline isolation probe passed. ``live_model_ready`` remains
false because this deliberately restrictive mode has no model/auth broker.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import tempfile

from . import sandbox


def inspect_app(name: str, isolation_probe: dict) -> dict:
    if name not in {"codex", "claude"}:
        raise ValueError("only codex and claude read-only CLI diagnostics are supported")
    info = {"name": name, "available": False, "version": None,
            "live_model_ready": False,
            "live_blocker": "deny-all network and empty HOME: model/auth broker not configured"}
    try:
        command = sandbox.resolve_command([name])
        info.update({"available": True, "executable": command[0]})
    except FileNotFoundError as exc:
        info["error"] = str(exc)
        return info
    if not isolation_probe.get("available"):
        info["inspection_error"] = "CLI was not run because the isolation probe did not pass"
        return info
    with tempfile.TemporaryDirectory(prefix="pi-cli-preflight-") as workspace:
        env = sandbox.clean_env(workspace)
        results = {}
        for label, suffix in (("version", ["--version"]), ("help", ["--help"])):
            result = sandbox.run_process(
                sandbox.isolated_command(command + suffix, workspace),
                cwd=workspace, env=env, timeout=15, max_output=128 * 1024)
            results[label] = {"returncode": result.returncode, "stdout": result.stdout,
                              "stderr": result.stderr, "error": result.error}
        info["diagnostics"] = results
        if not results["version"]["error"]:
            info["version"] = results["version"]["stdout"].strip() or None
        info["cli_usable_offline"] = all(not item["error"] for item in results.values())
    return info


def preflight(app="all") -> dict:
    isolation = sandbox.probe_isolation()
    names = ["codex", "claude"] if app == "all" else [app]
    return {"isolation": isolation,
            "apps": [inspect_app(name, isolation) for name in names],
            "live_model_ready": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", choices=("all", "codex", "claude"), default="all")
    parser.add_argument("--isolation", choices=("macos-seatbelt",), default="macos-seatbelt")
    args = parser.parse_args(argv)
    result = preflight(args.app)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["isolation"]["available"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
