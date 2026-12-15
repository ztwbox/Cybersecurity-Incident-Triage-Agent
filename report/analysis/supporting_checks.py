#!/usr/bin/env python3
"""Supporting numbers quoted in the report text that are not in results.json.

  1. Rank of indicator chunks, vector vs hybrid, k=7 (Sec. V-A)
  2. Vector mode equals the original SecurityRAG.search (Sec. III-B)
  3. Earlier benchmark run in report/analysis/earlier_run (Sec. V-C)
  4. Paper's OpenAI reports with identical per-scenario recall (Sec. IV-E)

Usage: set PYTHONUTF8=1 && venv\\Scripts\\python.exe report\\analysis\\supporting_checks.py
"""
import contextlib
import io
import json

from scipy.stats import wilcoxon

import analyze_results as A

refs = {s: A.sc.load_reference_answers(s) or {} for s in A.SCEN}
quiet = lambda: contextlib.redirect_stdout(io.StringIO())
with quiet():
    rag = A.SecurityRAG()

both = earlier = later = same = total = 0
for s in A.SCEN:
    d = A.ROOT / "evaluation" / s
    with quiet():
        rag.load_documents(str(d / "es_results"))
        rag.build_index(str(next((d / "cache_embeddings").glob("*.pkl"))))
    hr = A.HybridRetriever(rag)
    for qi, q in enumerate(A.load_questions(s), 1):
        vec = [h[1] for h in hr.search(q, 7, "vector")]
        hyb = [h[1] for h in hr.search(q, 7, "hybrid")]
        total += 1
        same += [h[0] for h in rag.search(q, top_k=7)] == vec
        for t in refs[s].get(qi, ()):
            rv = next((i for i, c in enumerate(vec) if t in c.lower()), None)
            rh = next((i for i, c in enumerate(hyb) if t in c.lower()), None)
            if rv is not None and rh is not None:
                both += 1
                earlier += rh < rv
                later += rh > rv
print(f"1. indicators found by both: {both}; earlier in hybrid {earlier}, later {later}")
print(f"2. vector mode identical to SecurityRAG.search: {same}/{total} questions")

for name in ("llama8b", "claude_sonnet55"):
    rows = json.loads((A.ROOT / f"report/analysis/earlier_run/answer_recall_{name}.json").read_text(encoding="utf-8"))
    by = {}
    for r in rows:
        by.setdefault((r["scenario"], r["q"]), {})[r["mode"]] = r["recall"]
    diff = [m["hybrid"] - m["vector"] for m in by.values()]
    v, h = (100 * sum(m[k] for m in by.values()) / len(by) for k in ("vector", "hybrid"))
    print(f"3. earlier run {name}: {v:.1f} -> {h:.1f} ({h - v:+.1f}), better {sum(x > 0 for x in diff)}, "
          f"worse {sum(x < 0 for x in diff)}, Wilcoxon p={wilcoxon(diff).pvalue:.2f}")

identical = 0
for s in A.SCEN:
    vals = set()
    for suf in ("gpt4", "gpt4o", "gpt5mini", "gpt52"):
        text = (A.ROOT / f"evaluation/{s}/llm_reports/{s}_openai_{suf}.md").read_text(encoding="utf-8", errors="replace")
        rec = [A.sc.score(A.sc.extract_fields(b)[0], refs[s][q])[0]
               for q, b in A.sc.split_question_blocks(text).items() if refs[s].get(q)]
        vals.add(round(100 * sum(rec) / len(rec)))
    identical += len(vals) == 1
print(f"4. scenarios where all four OpenAI reports have the same recall: {identical}/{len(A.SCEN)}")
