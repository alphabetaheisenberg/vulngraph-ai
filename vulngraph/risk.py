"""Priority points: CVSS 40, KEV 25, EPSS 20, criticality 10, exposure 5."""

def score(cvss, kev, epss, criticality: float, relation: str) -> dict:
    parts = {
        "cvss": None if cvss is None else round(cvss * 4, 1),
        "kev": None if kev is None else 25 * kev,
        "epss": None if epss is None else round(epss * 20, 1),
        "criticality": round(criticality * 10, 1),
        "exposure": {"direct": 5, "transitive": 3}.get(relation),
    }
    maximum = {"cvss": 40, "kev": 25, "epss": 20, "exposure": 5}
    missing = [k for k, v in parts.items() if v is None]
    low = round(sum(v for v in parts.values() if v is not None), 1)
    high = round(low + sum(maximum[k] for k in missing), 1)
    if low >= 75:
        level = "CRITICAL"
    elif kev or low >= 55 or (cvss or 0) >= 9:
        level = "HIGH"
    elif cvss is None:
        level = "UNKNOWN"
    else:
        level = "MEDIUM" if low >= 35 else "LOW"
    return {"score": low, "score_max": high, "priority": level, "breakdown": parts, "missing": missing}
