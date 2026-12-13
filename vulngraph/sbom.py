"""CycloneDX JSON: components and dependency paths."""
import re
from collections import deque
from packageurl import PackageURL

ECOSYSTEMS = {"pypi": "PyPI", "npm": "npm", "maven": "Maven", "golang": "Go", "cargo": "crates.io"}

def identity(purl: str) -> tuple[str, str, str | None]:
    p = PackageURL.from_string(purl)
    eco = ECOSYSTEMS.get(p.type, p.type)
    sep = ":" if p.type == "maven" else "/"
    name = f"{p.namespace}{sep}{p.name}" if p.namespace else p.name
    if p.type == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    return eco, name, p.version

def parse(bom: dict) -> tuple[dict, dict]:
    if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") not in {"1.4", "1.5", "1.6", "1.7"}:
        raise ValueError("Expected CycloneDX JSON 1.4-1.7")
    components, stack = {}, list(bom.get("components", []))
    while stack:
        c = stack.pop()
        stack.extend(c.get("components", []))
        ref = c.get("bom-ref") or c.get("purl") or f"{c['name']}@{c.get('version')}"
        if ref in components:
            raise ValueError(f"Duplicate bom-ref: {ref}")
        components[ref] = c
    edges = {d["ref"]: d.get("dependsOn", []) for d in bom.get("dependencies", [])}
    return components, edges

def paths(bom: dict, edges: dict) -> dict[str, list[str]]:
    """Shortest path from the root application to each reachable ref."""
    root = bom.get("metadata", {}).get("component", {}).get("bom-ref")
    if not root:
        return {}
    found, queue = {root: [root]}, deque([root])
    while queue:
        node = queue.popleft()
        for child in edges.get(node, []):
            if child not in found:
                found[child] = found[node] + [child]
                queue.append(child)
    return found

def problem(purl: str | None) -> str | None:
    """Why a component cannot be checked, or None if it can."""
    if not purl:
        return "missing PURL"
    try:
        eco, _, version = identity(purl)
    except ValueError:
        return "invalid PURL"
    if eco not in ECOSYSTEMS.values():
        return "unsupported ecosystem"
    return None if version else "missing version"
