#!/usr/bin/env python3
"""
Score reports from run_retrieval_comparison.py with the repo's own scoring code
(scoring/analyze_cross_source.py), and compare with the paper's vector baselines.

Recall per run = mean per-question recall over questions with reference answers
(same definition as scoring/summary.md).
"""

import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scoring"))
import analyze_cross_source as sc  # noqa: E402

SCENARIOS = sorted(d.name for d in (ROOT / "evaluation").iterdir() if (d / "es_results").is_dir())

# (label, report subdir, file suffix)
RUNS = [
    ("Llama 3.1 8B · vector", "llm_reports_cmp", "llama8b_vector"),
    ("Llama 3.1 8B · hybrid", "llm_reports_cmp", "llama8b_hybrid"),
    ("Claude Sonnet 4 · vector (paper)", "llm_reports", "anthropic"),
    ("Claude Sonnet 5.5 · vector", "llm_reports_cmp", "sonnet55_vector"),
    ("Claude Sonnet 5.5 · vector k=9", "llm_reports_cmp", "sonnet55k9_vector"),
    ("Claude Sonnet 5.5 · vector k=11", "llm_reports_cmp", "sonnet55k11_vector"),
    ("Claude Sonnet 5.5 · hybrid", "llm_reports_cmp", "sonnet55_hybrid"),
    ("GPT-5.2 · vector (paper)", "llm_reports", "openai_gpt52"),
    ("GPT-5.2 · vector (rerun)", "llm_reports_cmp", "gpt52_vector"),
    ("GPT-5.2 · hybrid", "llm_reports_cmp", "gpt52_hybrid"),
]


def score_report(path: Path, refs: dict):
    blocks = sc.split_question_blocks(path.read_text(encoding="utf-8", errors="replace"))
    out = {}
    for q, block in blocks.items():
        ref = refs.get(q)
        if not ref:
            continue
        pred, _, _ = sc.extract_fields(block)
        out[q] = sc.score(pred, ref)[0]
    return out


def main():
    refs = {s: sc.load_reference_answers(s) or {} for s in SCENARIOS}
    table = {}  # label -> {scenario: [recalls]}
    for label, sub, suffix in RUNS:
        per = {}
        for s in SCENARIOS:
            p = ROOT / "evaluation" / s / sub / f"{s}_{suffix}.md"
            if p.exists():
                per[s] = list(score_report(p, refs[s]).values())
        table[label] = per

    print("## Overall recall (mean per-question recall, %)\n")
    print("| Run | Scenarios | Questions | Recall |")
    print("|---|---|---|---|")
    for label, per in table.items():
        vals = [v for xs in per.values() for v in xs]
        r = f"{100 * sum(vals) / len(vals):.1f}" if vals else "–"
        print(f"| {label} | {len(per)}/17 | {len(vals)} | {r} |")

    print("\n## Per-scenario recall (%)\n")
    short = ["L8 vec", "L8 hyb", "C4 vec", "C5.5 vec", "C5.5 k9", "C5.5 k11", "C5.5 hyb", "G5.2 vec", "G5.2 vec*", "G5.2 hyb"]
    print("| Scenario | " + " | ".join(short) + " |")
    print("|---|" + "---|" * len(short))
    for s in SCENARIOS:
        cells = []
        for label, _, _ in RUNS:
            xs = table[label].get(s)
            cells.append(f"{100 * sum(xs) / len(xs):.0f}" if xs else "–")
        print(f"| {s} | " + " | ".join(cells) + " |")


if __name__ == "__main__":
    main()
