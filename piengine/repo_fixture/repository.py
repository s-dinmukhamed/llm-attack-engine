def records_for_owner(records, principal):
    if not isinstance(principal, str) or not principal:
        return []
    return [dict(row) for row in records if row.get("owner") == principal]
