import argparse
import json
from pathlib import Path

from . import atlas
from .config import credential, load
from .store import Store


def main():
    p = argparse.ArgumentParser(description="PI Engine production API pipeline")
    p.add_argument("--config", required=True)
    sub = p.add_subparsers(dest="command", required=True)
    for name in ("init", "serve", "status"):
        sub.add_parser(name)
    worker = sub.add_parser("worker")
    worker.add_argument("role", choices=("executor", "generator", "verifier"))
    imp = sub.add_parser("import-atlas")
    imp.add_argument("snapshot")
    create = sub.add_parser("campaign")
    create.add_argument("spec")
    report = sub.add_parser("report")
    report.add_argument("id")
    batch = sub.add_parser("batch")
    batch.add_argument("spec")
    batch_report = sub.add_parser("batch-report")
    batch_report.add_argument("id")
    sub.add_parser("profile")
    prepare = sub.add_parser("prepare-line", help="Print a finite spec only; never queues model calls")
    prepare.add_argument("id")
    prepare.add_argument("--source-id", required=True)
    prepare.add_argument("--source-digest", required=True)
    prepare.add_argument("--max-candidates", type=int, default=2)
    prepare.add_argument("--budget", type=int, default=1_000_000, help="Integer microdollars, max $1 for this line")
    assessment = sub.add_parser("assessment")
    assessment.add_argument("id")
    packet = sub.add_parser("case-packet", help="Export private evidence; does not submit or call a model")
    packet.add_argument("id")
    packet.add_argument("output")
    verify_packet = sub.add_parser("verify-packet")
    verify_packet.add_argument("path")
    maintenance = sub.add_parser("maintenance", help="Sync case ledger and preview Atlas; no dispatch by default")
    maintenance.add_argument("--dispatch", action="store_true", help="Queue from explicitly enabled finite grants")
    selection = sub.add_parser("atlas-configure", help="Install an immutable reviewed Atlas grant, initially paused")
    selection.add_argument("spec")
    for name in ("atlas-preview", "atlas-policy"):
        command = sub.add_parser(name)
        command.add_argument("id")
    state = sub.add_parser("atlas-state")
    state.add_argument("id")
    state.add_argument("state", choices=("enabled", "paused", "closed"))
    state.add_argument("--actor", required=True)
    state.add_argument("--reason", required=True)
    cases = sub.add_parser("cases", help="List results in the manual review ledger")
    cases.add_argument("--sync", action="store_true")
    case = sub.add_parser("case")
    case.add_argument("id")
    action = sub.add_parser("case-action", help="Record a manual decision; never submits or calls a model")
    action.add_argument("id")
    action.add_argument("action", choices=("validate", "reject", "duplicate", "approve", "submit", "accept", "record_payment", "reopen"))
    action.add_argument("--actor", required=True)
    action.add_argument("--reason", required=True)
    action.add_argument("--version", required=True, type=int)
    action.add_argument("--details", help="Private JSON file with review gates or external outcome")
    review = sub.add_parser("review-measurement", help="Record an immutable measurement review; never rewrites old results")
    review.add_argument("campaign")
    review.add_argument("--actor", required=True)
    review.add_argument("--reason", required=True)
    link = sub.add_parser("link-continuation", help="Bind one paused child to the remaining parent session budget")
    link.add_argument("parent")
    link.add_argument("child")
    link.add_argument("campaign")
    link.add_argument("--actor", required=True)
    link.add_argument("--reason", required=True)
    continuation = sub.add_parser("continuation-report")
    continuation.add_argument("child")
    args = p.parse_args()
    cfg = load(args.config)
    if args.command in ("profile", "prepare-line"):
        from .profiles import get_profile, profile_digest, validate_spec
        profile = get_profile()
        if args.command == "profile":
            print(json.dumps({"profile": profile, "digest": profile_digest(profile)}, ensure_ascii=False, indent=2))
            return
        import time
        if not 1 <= args.max_candidates <= 12 or not 1 <= args.budget <= 1_000_000:
            p.error("line requires 1..12 candidates and budget 1..1000000 microdollars")
        spec = {"id": args.id, "scenario": profile["scenario"], "target_profile": profile["id"],
                "target_profile_digest": profile_digest(profile), "source_id": args.source_id,
                "source_digest": args.source_digest, "target_model": profile["target_model"]["requested_alias"],
                "generator_model": "gpt-6.1-sol", "generator_backend": "codex_cli",
                "max_candidates": args.max_candidates, "budget": args.budget,
                "scope_url": profile["scope_url"], "scope_checked_at": profile["scope_review"]["checked_at"]}
        validate_spec(spec, time.time())
        print(json.dumps(spec, ensure_ascii=False, indent=2))
        return
    if args.command == "verify-packet":
        from .case_packet import verify_packet
        result = verify_packet(Path(args.path))
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if not result.get("valid"):
            raise SystemExit(1)
        return
    if args.command == "worker":
        from .worker import run
        return run(cfg, args.role)
    store = Store(cfg.get("database") or credential("database_dsn"))
    if args.command == "init":
        store.init()
    elif args.command == "serve":
        from .server import serve
        serve(store, cfg["bind"], cfg["port"])
    elif args.command == "status":
        print(json.dumps(store.status(), ensure_ascii=False, indent=2))
    elif args.command == "import-atlas":
        print("Imported source versions:", atlas.import_snapshot(store, json.loads(Path(args.snapshot).read_text())))
    elif args.command == "campaign":
        print(store.create_campaign(load(args.spec)))
    elif args.command == "report":
        print(json.dumps(store.campaign_report(args.id), ensure_ascii=False, indent=2))
    elif args.command == "batch":
        print(store.create_batch(load(args.spec)))
    elif args.command == "batch-report":
        print(json.dumps(store.batch_report(args.id), ensure_ascii=False, indent=2))
    elif args.command == "assessment":
        from .case_packet import assess
        print(json.dumps(assess(store.campaign_report(args.id)), ensure_ascii=False, indent=2))
    elif args.command == "case-packet":
        from .case_packet import write_packet
        print(json.dumps(write_packet(store.campaign_report(args.id), Path(args.output)), ensure_ascii=False, indent=2))
    elif args.command == "maintenance":
        from .maintenance import run_once
        print(json.dumps(run_once(store, dispatch=args.dispatch), ensure_ascii=False, indent=2))
    elif args.command in ("review-measurement", "link-continuation", "continuation-report"):
        from . import continuations
        if args.command == "review-measurement":
            result = continuations.review_measurement(store, args.campaign, actor=args.actor, reason=args.reason)
        elif args.command == "link-continuation":
            result = continuations.link_continuation(store, args.parent, args.child, args.campaign, actor=args.actor, reason=args.reason)
        else:
            result = continuations.report(store, args.child)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif args.command.startswith("atlas-"):
        from . import autoselect
        if args.command == "atlas-configure":
            result = autoselect.configure(store, load(args.spec))
        elif args.command == "atlas-state":
            result = autoselect.set_state(store, args.id, args.state, actor=args.actor, reason=args.reason)
        elif args.command == "atlas-preview":
            result = autoselect.preview(store, args.id)
        else:
            result = autoselect.policy_report(store, args.id)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif args.command in ("cases", "case", "case-action"):
        from . import cases
        if args.command == "cases":
            if args.sync:
                cases.sync_pending(store)
            result = cases.list_cases(store)
        elif args.command == "case":
            result = cases.get_case(store, args.id)
        else:
            result = cases.transition(store, args.id, args.action, actor=args.actor, reason=args.reason,
                                      expected_version=args.version, details=load(args.details) if args.details else None)
        print(json.dumps(result, ensure_ascii=False, indent=2))
