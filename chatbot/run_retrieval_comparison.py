#!/usr/bin/env python3
"""
Full LLM question answering over all scenarios with a chosen retrieval mode.

Same prompt template and settings as the paper pipeline (k=7, max_tokens=4000,
temperature=0.1, max_prompt=60000); only retrieval differs (vector | hybrid).
No summary, no severity assessment. Reports go to
evaluation/<scenario>/llm_reports_cmp/<scenario>_<tag>_<mode>.md in the same
format as SecurityAnalyzer.analyze(), so the repo's scoring code can parse them.
Existing reports are skipped (resumable).

Usage:
  python chatbot/run_retrieval_comparison.py --provider ollama --model llama3.1:8b --tag llama8b --mode vector
  python chatbot/run_retrieval_comparison.py --provider anthropic --model claude-sonnet-5-5 --tag sonnet55 --mode hybrid
"""

import argparse
import contextlib
import io
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "llm_analyzer"), str(ROOT / "chatbot")]

from analyzer.security_rag import SecurityRAG  # noqa: E402
from analyzer.prompt_templates import PromptTemplates  # noqa: E402
from llms.llm_factory import LLMFactory  # noqa: E402
from retrieval import HybridRetriever  # noqa: E402

SETTINGS = {"max_chunks": 7, "max_tokens": 4000, "temperature": 0.1, "max_prompt_length": 60000}


def load_questions(path: Path):
    return [l.strip() for l in path.read_text(encoding="utf-8").splitlines()
            if l.strip() and not l.strip().startswith("#")]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--provider", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--tag", required=True, help="short name used in output file names")
    ap.add_argument("--mode", choices=["vector", "hybrid"], required=True)
    ap.add_argument("--scenarios", nargs="*")
    ap.add_argument("--k", type=int, default=7, help="number of retrieved chunks (paper: 7)")
    args = ap.parse_args()
    SETTINGS["max_chunks"] = args.k

    cfg = {"model": args.model}
    if args.provider in ("anthropic", "openai", "deepseek"):
        cfg["api_key"] = (ROOT / "llm_analyzer" / "keys" / f"{args.provider}.txt").read_text(encoding="utf-8").strip()
    if args.provider == "ollama":
        cfg["num_ctx"] = 16384
    with contextlib.redirect_stdout(io.StringIO()):
        llm = LLMFactory.create_client(args.provider, **cfg)
        rag = SecurityRAG()

    scen_dirs = [d for d in sorted((ROOT / "evaluation").iterdir()) if (d / "es_results").is_dir()]
    if args.scenarios:
        scen_dirs = [d for d in scen_dirs if d.name in args.scenarios]

    t_all = time.time()
    for d in scen_dirs:
        out = d / "llm_reports_cmp" / f"{d.name}_{args.tag}_{args.mode}.md"
        if out.exists():
            print(f"[skip] {out.relative_to(ROOT)}")
            continue
        with contextlib.redirect_stdout(io.StringIO()):
            rag.load_documents(str(d / "es_results"))
            rag.build_index(str(next((d / "cache_embeddings").glob("*.pkl"))))
        retriever = HybridRetriever(rag)
        network = (d / "config" / "network.txt").read_text(encoding="utf-8")
        questions = load_questions(d / "config" / "questions.txt")

        t0 = time.time()
        blocks, errors = [], 0
        for i, q in enumerate(questions, 1):
            hits = retriever.search(q, top_k=SETTINGS["max_chunks"], mode=args.mode)
            chunks = [(text, score, meta) for _, text, score, meta in hits]
            prompt = PromptTemplates.build_analysis_prompt(q, chunks, network, max_length=SETTINGS["max_prompt_length"])
            try:
                ans = llm.query(prompt, max_tokens=SETTINGS["max_tokens"], temperature=SETTINGS["temperature"]).strip()
            except Exception as e:
                ans = f"Error: {e}"
            errors += ans.startswith("Error")
            retrieved = ", ".join(meta["filename"] for _, _, meta in chunks)
            blocks.append(f"**{i}. {q}**\n{ans}\n\nRETRIEVED CHUNKS = [{retrieved}]")

        dur = time.time() - t0
        report = (f"# SECURITY INCIDENT ANALYSIS\n\n## FINDINGS\n\n" + "\n".join(blocks) +
                  f"\n\n## METADATA\n\n- **Provider:** {args.provider} ({args.model})\n"
                  f"- **Retrieval:** {args.mode}\n- **Questions:** {len(questions)}\n"
                  f"- **Settings:** chunks={SETTINGS['max_chunks']}, tokens={SETTINGS['max_tokens']}, "
                  f"temp={SETTINGS['temperature']}, max_prompt={SETTINGS['max_prompt_length']}\n"
                  f"- **Duration:** {dur:.1f}s\n")
        if errors:  # keep partial runs out of the results so a rerun retries them
            out = out.with_suffix(".errors.md")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(report, encoding="utf-8")
        print(f"[done] {d.name:14} {len(questions)} q  {dur:6.1f}s  errors={errors}  -> {out.name}", flush=True)
    print(f"Total {time.time() - t_all:.0f}s")


if __name__ == "__main__":
    main()
