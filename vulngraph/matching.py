"""Deterministic OSV-format version matching. Uncertainty is never 'confirmed'."""
import semver
from packaging.version import Version
from .maven import MavenVersion
from .sbom import identity

def key(ecosystem: str, v: str):
    if ecosystem == "PyPI":
        return Version(v)
    if ecosystem in {"npm", "crates.io", "Go"}:
        return semver.Version.parse(v.removeprefix("v"))
    if ecosystem == "Maven":
        return MavenVersion(v)
    raise ValueError(f"No version comparator for {ecosystem}")

def in_range(ecosystem: str, version: str, events: list[dict]) -> bool:
    v = key(ecosystem, version)
    parsed = []
    for event in events:
        (kind, raw), = event.items()
        if kind not in {"introduced", "fixed", "last_affected"}:
            raise ValueError(f"Unsupported event: {kind}")
        zero = kind == "introduced" and raw == "0"
        parsed.append((None if zero else key(ecosystem, raw), kind))
    parsed.sort(key=lambda e: (e[0] is not None, e[0] if e[0] is not None else 0))
    hit = False
    for bound, kind in parsed:
        if kind == "introduced" and (bound is None or v >= bound):
            hit = True
        elif kind == "fixed" and v >= bound:
            hit = False
        elif kind == "last_affected" and v > bound:
            hit = False
    return hit

def match(purl: str, advisory: dict) -> tuple[str, str]:
    eco, name, version = identity(purl)
    entries = []
    for a in advisory.get("affected", []):
        pkg = a.get("package", {})
        other = pkg.get("name", "")
        if eco == "PyPI":
            other = other.lower().replace("_", "-").replace(".", "-")
        if pkg.get("ecosystem") == eco and other == name:
            entries.append(a)
    if advisory.get("withdrawn"):
        return "CONFIRMED_NOT_AFFECTED", "Advisory withdrawn"
    if not entries:
        return "NOT_MAPPED", "No entry for this ecosystem and package"
    if not version:
        return "UNKNOWN", "Component has no version"
    problems, evaluated = [], False
    for a in entries:
        if version in a.get("versions", []):
            return "CONFIRMED_AFFECTED", f"{version} is listed as affected"
        for r in a.get("ranges", []):
            if r.get("type") == "GIT":
                continue
            try:
                if in_range(eco, version, r["events"]):
                    return "CONFIRMED_AFFECTED", f"{version} falls in {r['events']}"
                evaluated = True
            except (ValueError, TypeError) as exc:
                problems.append(str(exc))
    if problems or not evaluated:
        return "UNKNOWN", "; ".join(problems) or "No evaluable range"
    return "CONFIRMED_NOT_AFFECTED", f"{version} is outside all ranges"

def fixed_in(purl: str, advisory: dict) -> list[str]:
    """Fix versions from only those ranges that contain the installed version."""
    eco, name, version = identity(purl)
    out = set()
    for a in advisory.get("affected", []):
        pkg = a.get("package", {})
        if pkg.get("ecosystem") != eco or pkg.get("name", "").lower() != name.lower():
            continue
        for r in a.get("ranges", []):
            try:
                if r.get("type") != "GIT" and in_range(eco, version, r["events"]):
                    out |= {e["fixed"] for e in r["events"] if "fixed" in e}
            except (ValueError, TypeError):
                continue
    return sorted(out)
