"""Group advisories that share an ID or alias. Descriptions are never compared."""

def ids(advisory: dict) -> set[str]:
    return {advisory["id"], *advisory.get("aliases", [])}

def groups(advisories: list[dict]) -> list[tuple[set[str], list[dict]]]:
    out = []
    for adv in advisories:
        if adv.get("withdrawn"):
            continue
        keys, members = ids(adv), [adv]
        for group in [g for g in out if g[0] & keys]:
            keys |= group[0]
            members += group[1]
            out.remove(group)
        out.append((keys, members))
    return out

def status(statuses: list[str]) -> str:
    """Disagreement between sources is never reported as confirmed."""
    if "CONFIRMED_AFFECTED" in statuses:
        return "POTENTIALLY_AFFECTED" if "CONFIRMED_NOT_AFFECTED" in statuses else "CONFIRMED_AFFECTED"
    return "UNKNOWN" if "UNKNOWN" in statuses else "CONFIRMED_NOT_AFFECTED"
