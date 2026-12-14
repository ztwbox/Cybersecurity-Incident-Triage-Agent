#!/usr/bin/env python3
"""
Hybrid retrieval (BM25 keyword + vector) on top of an existing SecurityRAG index.

Why: exact indicators such as IPs, file names, hostnames and signature names
embed poorly, so pure semantic search can miss the one chunk that contains
them. BM25 matches those strings literally; Reciprocal Rank Fusion (RRF)
combines both rankings without having to calibrate their scores.

The paper's pipeline is untouched: mode="vector" reproduces
SecurityRAG.search() exactly (top_k*2 candidates, importance boost).
"""

import math
import re
from collections import Counter
from typing import Dict, List, Tuple

import numpy as np

STOPWORDS = set("""
a an the and or of to in on for by with from at as is are was were be been being this that these those
it its which what who whom whose when where why how any all some there their they them do does did
if so into than then out over under about between during before after above below up down not no
can could would should might may will shall i you we he she our your provide identify likely potentially
""".split())

# Keeps compound indicators intact: 10.1.17.215, desktop-l8c5gsj, 29842.ps1, a.b.com
_COMPOUND = re.compile(r"[a-z0-9]+(?:[.\-_:$/][a-z0-9]+)*")
_PART = re.compile(r"[a-z0-9]+")


def _stem(t: str) -> str:
    return t[:-1] if len(t) > 3 and t.endswith("s") and not t.endswith("ss") else t


def tokenize(text: str) -> List[str]:
    """Compound tokens plus their alphanumeric parts, lightly stemmed."""
    text = text.lower()
    out = []
    for comp in _COMPOUND.findall(text):
        parts = _PART.findall(comp)
        if len(parts) > 1:
            out.append(comp)
        out.extend(_stem(p) for p in parts if p not in STOPWORDS)
    return out


class BM25:
    def __init__(self, docs: List[List[str]], k1: float = 1.5, b: float = 0.75):
        self.k1, self.b = k1, b
        self.tf = [Counter(d) for d in docs]
        self.len = [len(d) for d in docs]
        self.avg = (sum(self.len) / len(docs)) if docs else 0.0
        n = len(docs)
        df = Counter(t for d in self.tf for t in d)
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in df.items()}

    def scores(self, query: List[str]) -> List[float]:
        res = []
        for tf, dl in zip(self.tf, self.len):
            s = 0.0
            for t in set(query):
                f = tf.get(t)
                if f:
                    s += self.idf[t] * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * dl / self.avg))
            res.append(s)
        return res


class HybridRetriever:
    IMPORTANCE_BOOST = {"high": 1.2, "medium": 1.0, "low": 0.8}

    def __init__(self, rag, rrf_k: int = 60, bm25_weight: float = 1.0):
        self.rag = rag
        self.rrf_k = rrf_k
        self.bm25_weight = bm25_weight  # BM25 vote relative to the vector vote in RRF
        self.bm25 = BM25([tokenize(c["text"]) for c in rag.chunks])

    def _vector_scores(self, query: str) -> Dict[int, float]:
        n = len(self.rag.chunks)
        emb = self.rag.embedding_model.encode([query]).astype("float32")
        scores, idx = self.rag.index.search(emb, n)
        out = {}
        for s, i in zip(scores[0], idx[0]):
            if 0 <= i < n:
                imp = self.rag.metadata[i].get("importance", "medium")
                out[int(i)] = float(s) * self.IMPORTANCE_BOOST.get(imp, 1.0)
        return out

    def search(self, query: str, top_k: int = 7, mode: str = "hybrid") -> List[Tuple[int, str, float, Dict]]:
        """Return [(chunk_index, text, score, metadata)], best first."""
        n = len(self.rag.chunks)
        if n == 0:
            return []
        vec = self._vector_scores(query)

        if mode == "vector":
            # Same as SecurityRAG.search: take top_k*2 raw candidates, then boost and re-sort
            n_cand = min(top_k * 2, n)
            emb = self.rag.embedding_model.encode([query]).astype("float32")
            _, idx = self.rag.index.search(emb, n_cand)
            cand = [int(i) for i in idx[0] if 0 <= i < n]
            ranked = sorted(cand, key=lambda i: vec[i], reverse=True)[:top_k]
            return [(i, self.rag.chunks[i]["text"], vec[i], self.rag.metadata[i]) for i in ranked]

        vec_rank = {i: r for r, i in enumerate(sorted(vec, key=vec.get, reverse=True))}
        bm = self.bm25.scores(tokenize(query))
        bm_order = sorted(range(n), key=lambda i: bm[i], reverse=True)
        bm_rank = {i: r for r, i in enumerate(bm_order) if bm[i] > 0}  # no keyword match -> no BM25 vote

        fused = {}
        for i in range(n):
            s = 1.0 / (self.rrf_k + vec_rank.get(i, n))
            if i in bm_rank:
                s += self.bm25_weight / (self.rrf_k + bm_rank[i])
            fused[i] = s
        ranked = sorted(fused, key=fused.get, reverse=True)[:top_k]
        return [(i, self.rag.chunks[i]["text"], fused[i], self.rag.metadata[i]) for i in ranked]
