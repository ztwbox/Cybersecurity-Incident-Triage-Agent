#!/usr/bin/env python3
"""
Security Incident Diagnosis Chatbot - local web server.

Wraps the existing RAG pipeline in llm_analyzer/ behind a small HTTP API:
  - POST /api/ask       ask one forensic question -> LLM answer + analysis (via SecurityAnalyzer)
  - POST /api/assess    severity level + remediation plan derived from an analysis
  - GET  /api/config    scenarios, models, suggested questions

Run:  python chatbot/server.py   (then open http://127.0.0.1:8765)
"""

import argparse
import os
import re
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import requests
import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from markdown_it import MarkdownIt
from pydantic import BaseModel

# ---------------------------------------------------------------------------
# Paths: make the existing analyzer package importable
# ---------------------------------------------------------------------------
ROOT = Path(__file__).resolve().parent.parent
ANALYZER_DIR = ROOT / "llm_analyzer"
EVAL_DIR = ROOT / "evaluation"
STATIC_DIR = Path(__file__).resolve().parent / "static"
sys.path.insert(0, str(ANALYZER_DIR))

from analyzer.security_analyzer import SecurityAnalyzer  # noqa: E402
from analyzer.prompt_templates import PromptTemplates  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from retrieval import HybridRetriever  # noqa: E402

RETRIEVAL_MODES = {"hybrid", "vector"}

OLLAMA_URL = "http://127.0.0.1:11434"  # not "localhost": avoids a slow IPv6 attempt on Windows

# Cloud models offered when their key file exists (path relative to llm_analyzer/)
CLOUD_MODELS = [
    {"id": "anthropic:claude-sonnet-5-5", "label": "Claude Sonnet 5.5 (cloud)",
     "provider": "anthropic", "model": "claude-sonnet-5-5", "key_file": "keys/anthropic.txt"},
    {"id": "deepseek:deepseek-chat", "label": "DeepSeek V3 (cloud)",
     "provider": "deepseek", "model": "deepseek-chat", "key_file": "keys/deepseek.txt"},
]

# Markdown renderer with raw HTML disabled, so LLM output cannot inject markup
md = MarkdownIt("commonmark", {"html": False, "linkify": False}).enable("table")


# ---------------------------------------------------------------------------
# Discovery helpers
# ---------------------------------------------------------------------------
def list_scenarios() -> List[str]:
    return sorted(
        d.name for d in EVAL_DIR.iterdir()
        if d.is_dir() and (d / "es_results").is_dir() and (d / "config").is_dir()
    )


def check_scenario(scenario: str) -> Path:
    if scenario not in list_scenarios():
        raise HTTPException(404, f"Unknown scenario: {scenario}")
    return EVAL_DIR / scenario


def ollama_models() -> List[str]:
    try:
        r = requests.get(f"{OLLAMA_URL}/api/tags", timeout=2)
        r.raise_for_status()
        return sorted(m["name"] for m in r.json().get("models", []))
    except Exception:
        return []


def list_models() -> List[Dict]:
    models = [
        {"id": f"ollama:{name}", "label": f"{name} (local Ollama)",
         "provider": "ollama", "model": name}
        for name in ollama_models()
    ]
    for m in CLOUD_MODELS:
        if (ANALYZER_DIR / m["key_file"]).is_file():
            models.append(m)
    return models


def find_model(model_id: str) -> Dict:
    for m in list_models():
        if m["id"] == model_id:
            return m
    raise HTTPException(400, f"Model unavailable: {model_id} (Ollama not running or API key file missing)")


def load_questions(scenario: str) -> List[str]:
    path = EVAL_DIR / scenario / "config" / "questions.txt"
    if not path.is_file():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]


# ---------------------------------------------------------------------------
# Answer parsing
# ---------------------------------------------------------------------------
FINAL_RE = re.compile(r"^\s*\**\s*FINAL ANSWER\s*\**\s*=\s*(.*)$", re.I | re.M)
CITED_RE = re.compile(r"^\s*\**\s*CITED CHUNKS\s*\**\s*=\s*(.*)$", re.I | re.M)
RETR_RE = re.compile(r"^\s*RETRIEVED CHUNKS\s*=\s*(.*)$", re.I | re.M)


def _split_list(raw: str) -> List[str]:
    raw = raw.strip().strip("*").strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    return [x.strip().strip("'\"") for x in raw.split(",") if x.strip()]


def parse_answer(text: str) -> Dict:
    """Split an LLM answer into analysis body, final answer and cited chunks."""
    final = FINAL_RE.search(text)
    cited = CITED_RE.search(text)
    retr = RETR_RE.search(text)
    body = text
    for m in (final, cited, retr):
        if m:
            body = body.replace(m.group(0), "")
    return {
        "final_answer": _split_list(final.group(1)) if final else [],
        "cited": _split_list(cited.group(1)) if cited else [],
        "retrieved": _split_list(retr.group(1)) if retr else [],
        "body": body.strip(),
        "body_html": md.render(body.strip()),
    }


# ---------------------------------------------------------------------------
# Analyzer cache (one per scenario + model; embedding index loads once)
# ---------------------------------------------------------------------------
_analyzers: Dict[Tuple[str, str], SecurityAnalyzer] = {}
_locks: Dict[Tuple[str, str], threading.Lock] = {}
_global_lock = threading.Lock()


def get_analyzer(scenario: str, model: Dict) -> Tuple[SecurityAnalyzer, threading.Lock]:
    key = (scenario, model["id"])
    with _global_lock:
        lock = _locks.setdefault(key, threading.Lock())
    with lock:
        if key in _analyzers:
            return _analyzers[key], lock

        scen_dir = EVAL_DIR / scenario
        llm_config = {"model": model["model"]}
        if model["provider"] == "ollama":
            llm_config["num_ctx"] = 16384
        else:
            key_path = ANALYZER_DIR / model["key_file"]
            llm_config["api_key"] = key_path.read_text(encoding="utf-8").strip()

        analyzer = SecurityAnalyzer.create(model["provider"], None, **llm_config)
        net = scen_dir / "config" / "network.txt"
        analyzer.network_context = net.read_text(encoding="utf-8") if net.is_file() else ""

        cache_dir = scen_dir / "cache_embeddings"
        pkls = sorted(cache_dir.glob("*.pkl")) if cache_dir.is_dir() else []
        cache_file = pkls[0] if pkls else cache_dir / f"{scenario}_embeddings.pkl"
        if not analyzer.load_data(str(scen_dir / "es_results"), str(cache_file)):
            raise HTTPException(500, f"Failed to load scenario data: {scenario}")
        analyzer.retriever = HybridRetriever(analyzer.rag)

        _analyzers[key] = analyzer
        return analyzer, lock


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------
app = FastAPI(title="Security Incident Diagnosis Chatbot")


class AskRequest(BaseModel):
    scenario: str
    model_id: str
    question: str
    retrieval: str = "hybrid"


# ---------------------------------------------------------------------------
# Indicator verification: are the answer's IOCs actually in the evidence?
# ---------------------------------------------------------------------------
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24}\b")
_FILE_RE = re.compile(r"\b[\w-]+\.(?:ps1|exe|dll|js|jse|vbs|bat|cmd|hta|msi|zip|rar|7z|iso|img|lnk|"
                      r"docm?|xlsm?|xlsx|pdf|dat|bin|php|aspx?|jar|scr)\b")
_TS_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})[ t](\d{2}):(\d{2})")
_TOKEN_RE = re.compile(r"^[\w.$-]{3,}$")


def _indicators(item: str) -> List[str]:
    """Extract checkable indicators (IPs, domains, files, single-token names) from one answer item."""
    s = item.lower().replace("[.]", ".").replace("hxxp", "http")
    s = re.sub(r"https?://", "", s)
    found = _IP_RE.findall(s) + [m.group(0) for m in _FILE_RE.finditer(s)]
    for d in _DOMAIN_RE.findall(s):
        if d not in found and not _IP_RE.fullmatch(d) and not any(d in f for f in found):
            found.append(d)
    if not found:
        bare = s.strip().strip("'\"`*").strip()
        if _TOKEN_RE.match(bare) and re.search(r"[a-z]", bare) and bare not in {"none", "n/a", "unknown"}:
            found.append(bare)  # hostname / account name such as desktop-l8c5gsj, shutchenson
    return found


def _occurs(ind: str, ev: str) -> bool:
    """Whole-indicator match: 10.1.17.21 must not match inside 10.1.17.215."""
    return re.search(r"(?<![a-z0-9.\-])" + re.escape(ind) + r"(?![a-z0-9\-]|\.[a-z0-9])", ev) is not None


def verify_answer(final_items: List[str], evidence: str) -> List[Dict]:
    ev = evidence.lower()
    results = []
    for item in final_items:
        checks = []
        for m in _TS_RE.finditer(item.lower()):
            date, hh = m.group(1), m.group(2)
            checks.append({"value": f"{date} {hh}:xx", "found": f"{date}t{hh}" in ev or f"{date} {hh}" in ev})
        for ind in _indicators(item):
            checks.append({"value": ind, "found": _occurs(ind, ev)})
        if not checks:
            status = "n/a"
        elif all(c["found"] for c in checks):
            status = "verified"
        elif any(c["found"] for c in checks):
            status = "partial"
        else:
            status = "unverified"
        results.append({"item": item, "status": status, "checks": checks})
    return results


@app.get("/api/config")
def api_config(scenario: Optional[str] = None):
    scenarios = list_scenarios()
    scen = scenario if scenario in scenarios else ("fake_auth" if "fake_auth" in scenarios else scenarios[0])
    return {
        "scenarios": scenarios,
        "scenario": scen,
        "models": [{"id": m["id"], "label": m["label"]} for m in list_models()],
        "questions": load_questions(scen),
    }


@app.post("/api/ask")
def api_ask(req: AskRequest):
    question = req.question.strip()
    if not question:
        raise HTTPException(400, "Question must not be empty")
    check_scenario(req.scenario)
    model = find_model(req.model_id)

    mode = req.retrieval if req.retrieval in RETRIEVAL_MODES else "hybrid"

    analyzer, lock = get_analyzer(req.scenario, model)
    settings = analyzer.settings
    start = time.time()
    with lock:  # one LLM call at a time per analyzer
        hits = analyzer.retriever.search(question, top_k=settings["max_chunks"], mode=mode)
        chunks = [(text, score, meta) for _, text, score, meta in hits]
        prompt = PromptTemplates.build_analysis_prompt(
            question, chunks, analyzer.network_context, max_length=settings["max_prompt_length"])
        try:
            answer = analyzer.llm.query(prompt, max_tokens=settings["max_tokens"],
                                        temperature=settings["temperature"]).strip()
        except Exception as e:  # same behaviour as SecurityAnalyzer.analyze_question
            answer = f"Error: {e}"
    elapsed = time.time() - start

    evidence = []
    for rank, (idx, text, score, meta) in enumerate(hits, 1):
        entry = f"[{meta['filename']}] {PromptTemplates._clean_chunk_text_full(text)}"
        evidence.append({"id": idx, "rank": rank, "filename": meta["filename"],
                         "section": meta.get("section", ""), "score": round(score, 4),
                         "in_prompt": entry in prompt, "text": text})

    is_error = answer.startswith("Error")
    parsed = parse_answer(answer)
    parsed["retrieved"] = [e["filename"] for e in evidence]
    seen = analyzer.network_context + "\n" + "\n".join(e["text"] for e in evidence if e["in_prompt"])

    return {
        "error": answer if is_error else None,
        "model_label": model["label"],
        "retrieval": mode,
        "elapsed": round(elapsed, 1),
        "evidence": evidence,
        "verification": [] if is_error else verify_answer(parsed["final_answer"], seen),
        **parsed,
    }


# ---------------------------------------------------------------------------
# Severity + remediation assessment (second LLM call on top of the analysis)
# ---------------------------------------------------------------------------
SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]
PRIORITIES = ["Immediate", "Short-term", "Long-term"]

ASSESS_PROMPT = """You are a senior incident responder. Based ONLY on the analysis below, rate the security severity of what it found and recommend remediation.

Severity scale:
- Critical: confirmed active compromise with C2, credential theft, lateral movement or data exfiltration
- High: confirmed malware infection or malicious activity on a host
- Medium: suspicious activity that is likely malicious but not confirmed
- Low: minor policy issue or weak indicator
- Informational: no malicious finding, or the data was insufficient

Network: {network}

Question: {question}
Final answer: {final}

Analysis:
{analysis}

Respond with ONLY a JSON object, no other text:
{{"severity": "Critical|High|Medium|Low|Informational",
  "rationale": "1-2 sentences citing the key evidence",
  "remediation": [{{"priority": "Immediate|Short-term|Long-term", "action": "specific action naming the hosts, IPs, domains or accounts involved"}}]}}
Give 3 to 6 remediation actions, most urgent first."""


def _parse_assessment(text: str) -> Optional[Dict]:
    """Extract the JSON object from an LLM reply; None if it cannot be parsed."""
    import json
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return None
    try:
        data = json.loads(m.group(0))
    except json.JSONDecodeError:
        return None
    sev = str(data.get("severity", "")).strip().capitalize()
    sev = next((s for s in SEVERITIES if s.lower().startswith(sev.lower()[:4])), None) if sev else None
    if not sev:
        return None
    actions = []
    for item in data.get("remediation") or []:
        if isinstance(item, dict) and str(item.get("action", "")).strip():
            pr = str(item.get("priority", "")).strip()
            pr = next((p for p in PRIORITIES if p.lower()[:5] == pr.lower()[:5]), "Short-term")
            actions.append({"priority": pr, "action": str(item["action"]).strip()})
        elif isinstance(item, str) and item.strip():
            actions.append({"priority": "Short-term", "action": item.strip()})
    return {"severity": sev, "rationale": str(data.get("rationale", "")).strip(), "remediation": actions}


class AssessRequest(BaseModel):
    scenario: str
    model_id: str
    question: str
    final_answer: List[str] = []
    analysis: str = ""


@app.post("/api/assess")
def api_assess(req: AssessRequest):
    check_scenario(req.scenario)
    model = find_model(req.model_id)
    analyzer, lock = get_analyzer(req.scenario, model)

    prompt = ASSESS_PROMPT.format(
        network=analyzer.network_context.strip()[:2000],
        question=req.question.strip(),
        final=", ".join(req.final_answer) or "(none)",
        analysis=req.analysis.strip()[:8000] or "(none)",
    )
    start = time.time()
    with lock:
        reply = analyzer.llm.query(prompt, max_tokens=1500, temperature=0.1)
    elapsed = round(time.time() - start, 1)

    if reply.startswith("Error"):
        return {"error": reply, "elapsed": elapsed}
    parsed = _parse_assessment(reply)
    if parsed is None:  # model did not return usable JSON: show its text instead
        return {"error": None, "raw_html": md.render(reply), "elapsed": elapsed}
    return {"error": None, "elapsed": elapsed, **parsed}


@app.get("/")
def index():
    return FileResponse(STATIC_DIR / "index.html")


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


def main():
    parser = argparse.ArgumentParser(description="Security Incident Diagnosis Chatbot")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true", help="Do not open the browser on start")
    args = parser.parse_args()

    url = f"http://127.0.0.1:{args.port}"
    if not args.no_browser:
        threading.Timer(2.0, lambda: webbrowser.open(url)).start()
    print(f"\n  Security Incident Diagnosis Chatbot: {url}\n  Press Ctrl+C to stop\n")
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
