"""Answer recall: vector vs hybrid retrieval, per model, through the chatbot API.

usage: python -X utf8 bench.py OUT.json MODEL_ID scen1 scen2 ...
Appends results incrementally; skips (scenario, q, model, mode) already done.
"""
import json, sys, time
from pathlib import Path
import requests

ROOT = Path(r"C:\Users\wanch\Desktop\llm-sec-incident-analysis-main\llm-sec-incident-analysis-main")
sys.path.insert(0, str(ROOT / "scoring"))
import analyze_cross_source as a  # noqa: E402

API = "http://127.0.0.1:8765"
out = Path(sys.argv[1]); model = sys.argv[2]; scens = sys.argv[3:]
rows = json.loads(out.read_text()) if out.exists() else []
done = {(r["scenario"], r["q"], r["model"], r["mode"]) for r in rows}

for scen in scens:
    ref = a.load_reference_answers(scen) or {}
    qs = requests.get(f"{API}/api/config", params={"scenario": scen}, timeout=60).json()["questions"]
    for i, q in enumerate(qs, 1):
        if not ref.get(i):
            continue
        for mode in ("vector", "hybrid"):
            if (scen, i, model, mode) in done:
                continue
            t = time.time()
            r = requests.post(f"{API}/api/ask", json={"scenario": scen, "model_id": model,
                                                       "question": q, "retrieval": mode}, timeout=900).json()
            if r.get("error"):
                print(scen, i, mode, "ERROR", r["error"][:120], flush=True)
                continue
            fa = r.get("final_answer") or []
            pred, _, _ = a.extract_fields("FINAL ANSWER = " + json.dumps(fa))
            rec, _ = a.score(pred, ref[i])
            rows.append({"scenario": scen, "q": i, "model": model, "mode": mode,
                         "recall": rec, "final": fa, "elapsed": round(time.time() - t, 1)})
            out.write_text(json.dumps(rows, indent=1))
            print(f"{scen} Q{i} {mode:6s} recall={rec:.2f} {time.time()-t:.0f}s {fa}", flush=True)

for mode in ("vector", "hybrid"):
    rs = [r["recall"] for r in rows if r["model"] == model and r["mode"] == mode]
    if rs:
        print(f"{model} {mode}: {100*sum(rs)/len(rs):.1f}% over {len(rs)} questions")
