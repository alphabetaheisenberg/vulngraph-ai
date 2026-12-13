"""Maven version ordering, a port of the classic ComparableVersion rules."""
import re
from functools import total_ordering

QUALIFIERS = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"]
ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}
SHORT = {"a": "alpha", "b": "beta", "m": "milestone"}

def _qualifier(q):
    return (QUALIFIERS.index(q), "") if q in QUALIFIERS else (len(QUALIFIERS), q)

def _cmp(a, b) -> int:
    if a is None:
        return 0 if b is None else -_cmp(b, None)
    if isinstance(a, int):
        if b is None:
            return int(a > 0)
        return (a > b) - (a < b) if isinstance(b, int) else 1
    if isinstance(a, str):
        if b is None or isinstance(b, str):
            x, y = _qualifier(a), _qualifier(b or "")
            return (x > y) - (x < y)
        return -1
    if b is None:
        return next((r for item in a if (r := _cmp(item, None))), 0)
    if isinstance(b, int):
        return -1
    if isinstance(b, str):
        return 1
    for i in range(max(len(a), len(b))):
        if r := _cmp(a[i] if i < len(a) else None, b[i] if i < len(b) else None):
            return r
    return 0

def _parse(version: str) -> list:
    root = current = []
    lists = [root]
    def nest():
        nonlocal current
        child = []
        current.append(child)
        current = child
        lists.append(child)
    tokens = re.findall(r"\d+|[^\d.\-]+|[.\-]", version.lower())
    previous = "."
    for i, t in enumerate(tokens):
        separator = t in ".-"
        if separator:
            if previous in (".", "-"):
                current.append(0)
            if t == "-":
                nest()
        else:
            if previous not in (".", "-"):
                nest()
            if t.isdigit():
                current.append(int(t))
            else:
                if i + 1 < len(tokens) and tokens[i + 1].isdigit():
                    t = SHORT.get(t, t)
                current.append(ALIASES.get(t, t))
        previous = t if separator else "x"
    for items in reversed(lists):
        for i in range(len(items) - 1, -1, -1):
            if items[i] in (0, "", []):
                del items[i]
            elif not isinstance(items[i], list):
                break
    return root

@total_ordering
class MavenVersion:
    def __init__(self, text: str):
        if not re.fullmatch(r"\d[0-9A-Za-z.\-_+]*", text):
            raise ValueError(f"Unrecognised Maven version: {text}")
        self.items = _parse(text)

    def __eq__(self, other):
        return _cmp(self.items, other.items) == 0

    def __lt__(self, other):
        return _cmp(self.items, other.items) < 0
