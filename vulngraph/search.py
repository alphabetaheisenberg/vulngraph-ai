"""Hybrid ranking over one tenant's findings: BM25 + embeddings, fused with RRF."""
import logging
import math
import os
import re
from collections import Counter
from functools import lru_cache

STOP = set("a an the is are of in on to our my any which what do does have has with about and or for me show "
           "related involving similar search affected dependencies vulnerabilities vulnerability".split())

def tokens(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+(?:-[a-z0-9]+)*", text.lower())

def bm25(query: str, docs: list[str], k1=1.5, b=0.75) -> list[int]:
    bags = [Counter(tokens(d)) for d in docs]
    average = sum(sum(bag.values()) for bag in bags) / max(len(bags), 1) or 1
    scores = [0.0] * len(docs)
    for term in set(tokens(query)) - STOP:
        having = sum(term in bag for bag in bags)
        idf = math.log(1 + (len(docs) - having + 0.5) / (having + 0.5))
        for i, bag in enumerate(bags):
            if tf := bag[term]:
                scores[i] += idf * tf * (k1 + 1) / (tf + k1 * (1 - b + b * sum(bag.values()) / average))
    return sorted((i for i, s in enumerate(scores) if s > 0), key=lambda i: -scores[i])

@lru_cache
def embedder():
    """Returns text -> unit vector, or None if the model is unavailable."""
    try:
        from sentence_transformers import SentenceTransformer
        model = SentenceTransformer(os.getenv("EMBEDDING_MODEL", "sentence-transformers/all-MiniLM-L6-v2"))
    except Exception as exc:
        logging.warning("Semantic search disabled: %s", exc)
        return None
    return lru_cache(maxsize=4096)(lambda text: tuple(model.encode(text, normalize_embeddings=True).tolist()))

def dense(query: str, docs: list[str], embed) -> list[int]:
    q = embed(query)
    scores = [sum(x * y for x, y in zip(q, embed(d))) for d in docs]
    return sorted(range(len(docs)), key=lambda i: -scores[i])

def rrf(*rankings: list[int], k=60) -> list[int]:
    scores: dict[int, float] = {}
    for ranking in rankings:
        for position, item in enumerate(ranking, 1):
            scores[item] = scores.get(item, 0) + 1 / (k + position)
    return sorted(scores, key=lambda i: -scores[i])

def document(row: dict) -> str:
    return " ".join([row["id"], *row["aliases"], row["component"],
                     *(s.get("text") or "" for s in row["sources"]),
                     *(n.get("description") or "" for n in row.get("nvd", {}).values())])

def rank(query: str, rows: list[dict], embed=None) -> tuple[list[dict], str]:
    """Reorders rows; never adds or removes any."""
    docs = [document(r) for r in rows]
    embed = embed or embedder()
    lists = [bm25(query, docs)] + ([dense(query, docs, embed)] if embed and rows else [])
    order = rrf(*lists)
    order += [i for i in range(len(rows)) if i not in order]
    return [rows[i] for i in order], "keyword and semantic" if embed else "keyword only"
