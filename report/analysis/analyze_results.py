#!/usr/bin/env python3
"""Recompute every number reported in report/main.tex from saved artifacts.

Inputs (all in the repo):
  evaluation/<scenario>/llm_reports/       paper's released reports (vector, k=7)
  evaluation/<scenario>/llm_reports_cmp/   our runs (chatbot/run_retrieval_comparison.py)
  evaluation/<scenario>/es_results, cache_embeddings, config/

Output: report/analysis/results.json and a printed summary.
Usage (from the repo root):
  set PYTHONUTF8=1
  venv\\Scripts\\python.exe report\\analysis\\analyze_results.py
"""
import contextlib
import io
import json
import random
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

from scipy.stats import binomtest, wilcoxon

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "llm_analyzer"), str(ROOT / "chatbot"), str(ROOT / "scoring")]
import analyze_cross_source as sc  # noqa: E402
from analyzer.prompt_templates import PromptTemplates  # noqa: E402
from analyzer.security_rag import SecurityRAG  # noqa: E402
from retrieval import HybridRetriever  # noqa: E402
with contextlib.redirect_stdout(io.StringIO()):
    import server  # noqa: E402  (parse_answer, verify_answer: the chatbot's own code)

SCEN = sorted(d.name for d in (ROOT / "evaluation").iterdir() if (d / "es_results").is_dir())
MAX_PROMPT = 60000

# run id -> (report subdir, file suffix, retrieval mode, k)
RUNS = {
    "llama8b_vector": ("llm_reports_cmp", "llama8b_vector", "vector", 7),
    "llama8b_hybrid": ("llm_reports_cmp", "llama8b_hybrid", "hybrid", 7),
    "gpt52_vector": ("llm_reports_cmp", "gpt52_vector", "vector", 7),
    "gpt52_hybrid": ("llm_reports_cmp", "gpt52_hybrid", "hybrid", 7),
    "sonnet55_vector": ("llm_reports_cmp", "sonnet55_vector", "vector", 7),
    "sonnet55_hybrid": ("llm_reports_cmp", "sonnet55_hybrid", "hybrid", 7),
    "sonnet55_vector_k9": ("llm_reports_cmp", "sonnet55k9_vector", "vector", 9),
    "sonnet55_vector_k11": ("llm_reports_cmp", "sonnet55k11_vector", "vector", 11),
    "paper_sonnet4": ("llm_reports", "anthropic", "vector", 7),
    "paper_gpt52": ("llm_reports", "openai_gpt52", "vector", 7),
    "paper_llama70b": ("llm_reports", "ollama", "vector", 7),
}
PAIRS = [("llama8b", "Llama 3.1 8B"), ("gpt52", "GPT-5.2"), ("sonnet55", "Claude Sonnet 5.5")]
K_GRID = [1, 3, 5, 7, 9, 11, 14]


def load_questions(s):
    p = ROOT / "evaluation" / s / "config" / "questions.txt"
    return [l.strip() for l in p.read_text(encoding="utf-8").splitlines() if l.strip() and not l.strip().startswith("#")]


def ref_matched(ref_token, pred):
    return sc.score(pred, {ref_token})[0] == 1.0


def main():
    refs = {s: sc.load_reference_answers(s) or {} for s in SCEN}
    n_ref_total = sum(len(v) for r in refs.values() for v in r.values())
    n_q = sum(1 for r in refs.values() for v in r.values() if v)

    # ---------- parse all runs ----------
    runs = {}  # run -> {(s,q): {"recall","pred","final","block"}}
    durations = defaultdict(list)
    for run, (sub, suf, _, _) in RUNS.items():
        per = {}
        for s in SCEN:
            p = ROOT / "evaluation" / s / sub / f"{s}_{suf}.md"
            if not p.exists():
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
            m = re.search(r"\*\*Duration:\*\*\s*([\d.]+)s", text)
            if m:
                durations[run].append((float(m.group(1)), len(load_questions(s))))
            for q, block in sc.split_question_blocks(text).items():
                if not refs[s].get(q):
                    continue
                pred, _, _ = sc.extract_fields(block)
                per[(s, q)] = {"recall": sc.score(pred, refs[s][q])[0], "pred": pred,
                               "final": server.parse_answer(block)["final_answer"]}
        runs[run] = per

    out = {"n_scenarios": len(SCEN), "n_questions": n_q, "n_reference_indicators": n_ref_total, "runs": {}}
    for run, per in runs.items():
        scen_cov = len({s for s, _ in per})
        out["runs"][run] = {"questions": len(per), "scenarios": scen_cov,
                            "recall": 100 * sum(v["recall"] for v in per.values()) / max(1, len(per))}
        if durations[run]:
            tot_s = sum(d for d, _ in durations[run]); tot_q = sum(n for _, n in durations[run])
            out["runs"][run]["sec_per_question"] = tot_s / tot_q

    # per-scenario recall (for the table / figure)
    out["per_scenario"] = {run: {s: 100 * sum(v["recall"] for (ss, _), v in per.items() if ss == s) /
                                 max(1, sum(1 for (ss, _) in per if ss == s)) for s in SCEN}
                           for run, per in runs.items()}

    # ---------- paired vector vs hybrid ----------
    rng = random.Random(0)
    out["paired"] = {}
    for tag, label in PAIRS:
        v, h = runs[f"{tag}_vector"], runs[f"{tag}_hybrid"]
        keys = sorted(set(v) & set(h))
        d = [h[k]["recall"] - v[k]["recall"] for k in keys]
        better, worse = sum(x > 0 for x in d), sum(x < 0 for x in d)
        boots = []
        for _ in range(10000):
            sm = [d[rng.randrange(len(d))] for _ in d]
            boots.append(sum(sm) / len(sm))
        boots.sort()
        sv = out["per_scenario"][f"{tag}_vector"]; sh = out["per_scenario"][f"{tag}_hybrid"]
        out["paired"][tag] = {
            "label": label, "n": len(keys), "mean_diff_pts": 100 * sum(d) / len(d),
            "ci95_pts": [100 * boots[249], 100 * boots[9749]],
            "q_better": better, "q_worse": worse, "q_tie": len(d) - better - worse,
            "sign_test_p": binomtest(better, better + worse, 0.5).pvalue if better + worse else 1.0,
            "wilcoxon_p": wilcoxon(d).pvalue if better + worse else 1.0,
            "scen_better": sum(sh[s] > sv[s] + 1e-9 for s in SCEN),
            "scen_worse": sum(sh[s] < sv[s] - 1e-9 for s in SCEN),
        }

    # ---------- retrieval-level recall over k, and failure decomposition ----------
    with contextlib.redirect_stdout(io.StringIO()):
        rag = SecurityRAG()
    ret = {m: {k: [0, 0] for k in K_GRID} for m in ("vector", "hybrid")}
    fail = {run: Counter() for run in RUNS if not run.startswith("paper_") or run == "paper_sonnet4"}
    verif = {run: defaultdict(Counter) for run in fail}
    absent_tokens = 0
    for s in SCEN:
        d = ROOT / "evaluation" / s
        with contextlib.redirect_stdout(io.StringIO()):
            rag.load_documents(str(d / "es_results"))
            rag.build_index(str(next((d / "cache_embeddings").glob("*.pkl"))))
        hr = HybridRetriever(rag)
        corpus = "\n".join(c["text"].lower() for c in rag.chunks)
        network = (d / "config" / "network.txt").read_text(encoding="utf-8")
        for qi, q in enumerate(load_questions(s), 1):
            toks = refs[s].get(qi, set())
            if not toks:
                continue
            present = [t for t in toks if t in corpus]
            absent_tokens += len(toks) - len(present)
            for mode in ("vector", "hybrid"):
                for k in K_GRID:
                    txt = "\n".join(t.lower() for _, t, _, _ in hr.search(q, k, mode))
                    ret[mode][k][0] += sum(t in txt for t in present)
                    ret[mode][k][1] += len(present)
            # failure decomposition + evidence verification per LLM run
            prompts = {}
            for run in fail:
                _, _, mode, k = RUNS[run]
                key = (s, qi)
                if key not in runs[run]:
                    continue
                if (mode, k) not in prompts:
                    hits = hr.search(q, k, mode)
                    chunks = [(t, sco, meta) for _, t, sco, meta in hits]
                    prompts[(mode, k)] = PromptTemplates.build_analysis_prompt(q, chunks, network, max_length=MAX_PROMPT)
                prompt = prompts[(mode, k)]
                evidence = prompt.replace(q, " ").lower()
                pred = runs[run][key]["pred"]
                for t in toks:
                    if ref_matched(t, pred):
                        fail[run]["correct"] += 1
                    elif t not in corpus:
                        fail[run]["not_extracted"] += 1
                    elif t not in evidence:
                        fail[run]["not_retrieved"] += 1
                    else:
                        fail[run]["llm_missed"] += 1
                for v in server.verify_answer(runs[run][key]["final"], evidence):
                    ok = sc.score({v["item"].lower()}, toks)[0] > 0
                    verif[run][v["status"]]["correct" if ok else "wrong"] += 1

    out["retrieval_recall"] = {m: {k: 100 * a / b for k, (a, b) in ks.items()} for m, ks in ret.items()}
    out["retrievable_indicators"] = ret["vector"][7][1]
    out["indicators_absent_from_corpus"] = absent_tokens
    out["failure_decomposition"] = {r: dict(c) for r, c in fail.items()}
    out["verification"] = {r: {st: dict(c) for st, c in d.items()} for r, d in verif.items()}

    dst = Path(__file__).with_name("results.json")
    dst.write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps({k: out[k] for k in ("n_scenarios", "n_questions", "n_reference_indicators",
                                          "retrievable_indicators", "indicators_absent_from_corpus")}, indent=1))
    for run, r in out["runs"].items():
        print(f"{run:22s} q={r['questions']:3d} scen={r['scenarios']:2d} recall={r['recall']:.1f}"
              + (f"  {r['sec_per_question']:.1f}s/q" if "sec_per_question" in r else ""))
    print(json.dumps(out["paired"], indent=1))
    print(json.dumps(out["retrieval_recall"], indent=1))
    print(json.dumps(out["failure_decomposition"], indent=1))
    print(json.dumps(out["verification"], indent=1))
    print("wrote", dst)


if __name__ == "__main__":
    main()
