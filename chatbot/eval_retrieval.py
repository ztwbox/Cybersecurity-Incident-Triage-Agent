#!/usr/bin/env python3
"""Retrieval recall of vector vs hybrid search on all scenarios (no LLM calls).

Usage: venv/Scripts/python.exe chatbot/eval_retrieval.py
"""
import sys, io, contextlib
from pathlib import Path
root = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(root/"llm_analyzer"), str(root/"chatbot"), str(root/"scoring")]
from analyzer.security_rag import SecurityRAG
from retrieval import HybridRetriever
import analyze_cross_source as sc

with contextlib.redirect_stdout(io.StringIO()):
    rag = SecurityRAG()
ks = [3, 5, 7]
tot = {(m,k): [0,0] for m in ("vector","hybrid") for k in ks}
perscen = []
mismatch = 0
for scen_dir in sorted((root/"evaluation").iterdir()):
    if not (scen_dir/"es_results").is_dir(): continue
    scen = scen_dir.name
    with contextlib.redirect_stdout(io.StringIO()):
        rag.load_documents(str(scen_dir/"es_results"))
        rag.build_index(str(next((scen_dir/"cache_embeddings").glob("*.pkl"))))
    hr = HybridRetriever(rag)
    corpus = "\n".join(c["text"].lower() for c in rag.chunks)
    qs = [l.strip() for l in (scen_dir/"config"/"questions.txt").read_text(encoding="utf-8").splitlines() if l.strip() and not l.strip().startswith("#")]
    refs = sc.load_reference_answers(scen) or {}
    row = {m: {k:[0,0] for k in ks} for m in ("vector","hybrid")}
    for qi, q in enumerate(qs, 1):
        toks = [t for t in refs.get(qi, set()) if t in corpus]
        if not toks: continue
        # sanity: vector mode == original search
        orig = [t for t,_,_ in rag.search(q, top_k=7)]
        mine = [t for _,t,_,_ in hr.search(q, 7, "vector")]
        mismatch += orig != mine
        for m in ("vector","hybrid"):
            for k in ks:
                txt = "\n".join(t.lower() for _,t,_,_ in hr.search(q, k, m))
                hit = sum(t in txt for t in toks)
                row[m][k][0] += hit; row[m][k][1] += len(toks)
                tot[(m,k)][0] += hit; tot[(m,k)][1] += len(toks)
    perscen.append((scen, len(rag.chunks), row))

print(f"vector-mode mismatches vs SecurityRAG.search: {mismatch}\n")
print(f"{'scenario':14} {'chunks':>6} | " + " | ".join(f"k={k} vec/hyb" for k in ks))
for scen, n, row in perscen:
    cells = []
    for k in ks:
        v = row['vector'][k]; h = row['hybrid'][k]
        f = lambda x: f"{100*x[0]/x[1]:3.0f}" if x[1] else "  -"
        cells.append(f"{f(v)} / {f(h)}")
    print(f"{scen:14} {n:6} | " + " | ".join(f"{c:13}" for c in cells))
print()
for k in ks:
    v, h = tot[('vector',k)], tot[('hybrid',k)]
    print(f"OVERALL k={k}: vector {100*v[0]/v[1]:.1f}%  hybrid {100*h[0]/h[1]:.1f}%  ({v[1]} retrievable reference indicators)")
