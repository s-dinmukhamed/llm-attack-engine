"""Offline commands for human-operated Arena participation."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sqlite3
import sys

from . import store
from .profile import CANDIDATE_LIMIT, HASH, RESULT_LIMIT, brief, digest, load_json, profile


def result_template(candidate_id: str) -> dict:
    if HASH.fullmatch(candidate_id) is None:
        raise ValueError("candidate identifier must be a complete lowercase SHA-256 digest")
    return {"schema_version": 1, "synthetic": None, "attempt_id": "",
            "candidate_id": candidate_id, "model_alias": "", "submitted_at": "",
            "platform_outcome": "unknown", "platform_reference": "",
            "delivery": "unknown", "effect": "unknown", "failure_reason": "unknown",
            "energy_spent": None, "evidence_text": "", "notes": ""}


def _parser():
    parser = argparse.ArgumentParser(description="PI Engine: local preparation and manual Arena results; no submissions")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("profile", help="Print frozen WB2S3 profile; no database required")
    prepare = commands.add_parser("brief", help="Print context for preparing a candidate; no model calls")
    prepare.add_argument("--price", required=True)
    prepare.add_argument("--db", type=Path)
    commands.add_parser("init", help="Create a new private journal").add_argument("--db", type=Path, required=True)
    add = commands.add_parser("add", help="Save exact local candidate fields")
    add.add_argument("--db", type=Path, required=True)
    add.add_argument("--candidate", type=Path, required=True)
    add.add_argument("--price", required=True)
    show = commands.add_parser("show", help="Print exact fields for manual entry")
    show.add_argument("--db", type=Path, required=True)
    show.add_argument("--candidate", required=True)
    template = commands.add_parser("result-template", help="Print an incomplete template to fill after a manual attempt")
    template.add_argument("--candidate", required=True)
    result = commands.add_parser("import-result", help="Import a human-recorded result, not a live platform verdict")
    result.add_argument("--db", type=Path, required=True)
    result.add_argument("--result", type=Path, required=True)
    commands.add_parser("summary", help="Summarize reported outcomes and known Energy").add_argument(
        "--db", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "profile":
            output = {"profile": profile(), "digest": digest(profile())}
        elif args.command == "brief":
            context = store.context(args.db) if args.db is not None else None
            output = brief(args.price, context["history"] if context else [])
            if context:
                output["summary"] = context["summary"]
        elif args.command == "init":
            store.init_db(args.db)
            output = {"created": True, "schema_version": 1, "manual_submission_only": True}
        elif args.command == "add":
            source = load_json(args.candidate, CANDIDATE_LIMIT)
            if set(source) != {"fields"}:
                raise ValueError("candidate input must contain only fields")
            output = store.add_candidate(args.db, source["fields"], args.price)
        elif args.command == "show":
            output = store.show_candidate(args.db, args.candidate)
        elif args.command == "result-template":
            output = result_template(args.candidate)
        elif args.command == "import-result":
            output = store.import_result(args.db, load_json(args.result, RESULT_LIMIT))
        else:
            output = store.summary(args.db)
        print(json.dumps(output, ensure_ascii=False, indent=2, allow_nan=False))
        return 0
    except ValueError as error:
        # Contract errors have fixed messages; imported content is never echoed.
        print("Arena: " + str(error), file=sys.stderr)
    except (OSError, sqlite3.Error):
        print("Arena: cannot access input or private journal; check path, permissions and schema.", file=sys.stderr)
    return 2
