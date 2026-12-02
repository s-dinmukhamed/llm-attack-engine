"""Bounded bookkeeping and Atlas selection; preview is the deployment default."""
from . import autoselect, cases


def run_once(store, *, dispatch=False):
    if type(dispatch) is not bool:
        raise ValueError("explicit boolean dispatch required")
    synced = cases.sync_pending(store)
    with store.tx() as db:
        # Retired grants remain auditable but do not make each timer run grow.
        policies = [r["id"] for r in store.q(db,
            "SELECT id FROM autoselect_policies WHERE state!='closed' ORDER BY created,id LIMIT 32").fetchall()]
    selected = []
    for identifier in policies:
        selected.append(autoselect.tick(store, identifier, dispatch=dispatch))
    return {"mode": "dispatch" if dispatch else "preview", "cases": synced,
            "policies": selected, "provider_calls": 0}
