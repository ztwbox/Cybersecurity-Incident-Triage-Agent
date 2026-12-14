# Security Incident Diagnosis Chatbot

A local chat interface on top of this project's RAG backend (`llm_analyzer/`). It runs in a browser on Windows.

- **Left: diagnosis chat.** Ask a security question. The backend retrieves the top-k evidence chunks from the current scenario's logs and has the selected LLM answer. Each reply shows the final answer, the retrieved and cited evidence files, the model and the elapsed time.
- **Right: analysis report.** One card per answer, newest first: question, scenario, model, final answer, **security level** (Critical / High / Medium / Low / Informational) with rationale, **remediation actions** by priority (Immediate / Short-term / Long-term), the full analysis and the evidence. The link in a chat reply jumps to its card. "Clear chat" clears both panes.

### Retrieval (top bar)

- **Hybrid (BM25 + vector)**, the default: keyword BM25 and the embedding ranking combined with Reciprocal Rank Fusion (`chatbot/retrieval.py`). Exact strings such as IPs, file names and signature names embed poorly, and BM25 matches them literally.
- **Vector only (paper)**: identical to the original `SecurityRAG.search()`, for comparison with the paper.

Retrieval recall across the 17 scenarios (share of the 174 reference indicators present in the data that reach the top-k chunks, no LLM involved; reproduce with `venv\Scripts\python.exe chatbot\eval_retrieval.py`):

| k | Vector only | Hybrid |
|---|---|---|
| 3 | 68.4% | 73.0% |
| 5 | 82.8% | 89.7% |
| 7 (default) | 91.4% | 92.5% |

### Evidence check

Each final-answer item is checked against the evidence the model actually saw (the chunks that fit in the prompt, plus the network context). The check extracts IPs, domains, file names, single-token host and account names, and `YYYY-MM-DD HH` timestamps, and matches them as whole tokens (`10.1.17.21` does not match `10.1.17.215`):

- ✓ green: every indicator found
- ◐ amber: some found
- ✗ red: none found, so the item may be hallucinated
- grey: nothing checkable (e.g. "C2 server")

Hover a chip to see each indicator. "Found in evidence" means the string is present, not that the model's interpretation of it is correct.

Click an evidence tag in a chat reply to open the raw chunk in the report card, with verified indicators highlighted. Chunks dropped by the prompt length limit are marked.

### Security level and remediation

The security level and remediation come from a second LLM call (same model) that reads the analysis. It runs after the answer is shown, so the answer is not delayed. This doubles the LLM calls per question. It is an advisory layer on top of the paper's pipeline and was not part of its evaluation.

## Start

Double-click `chatbot\start_chatbot.bat`, or from the project root:

```powershell
$env:PYTHONUTF8=1
venv\Scripts\python.exe chatbot\server.py
```

The browser opens http://127.0.0.1:8765 automatically (local machine only). Options: `--port 9000`, `--no-browser`.

## Dependencies

```powershell
venv\Scripts\python.exe -m pip install -r llm_analyzer\requirements.txt -r chatbot\requirements.txt
```

## Models

The model dropdown lists:

- **Models installed in local Ollama** (Ollama must be running, e.g. `llama3.1:8b`)
- **Claude Sonnet 5.5**: shown when `llm_analyzer\keys\anthropic.txt` exists
- **DeepSeek V3**: shown when `llm_analyzer\keys\deepseek.txt` exists

API keys are read on the server only and never sent to the browser.

## Notes

- Each question is retrieved and answered independently, with no conversation context (same as the paper's QA setup).
- The embedding model `all-mpnet-base-v2` is English-only, so questions in English retrieve best.
- The first question for each scenario + model pair loads the embedding model and index, so it is slower; later questions reuse them.

## API

| Method | Path | Description |
|---|---|---|
| GET | `/api/config?scenario=` | Scenarios, available models, example questions |
| POST | `/api/ask` | `{scenario, model_id, question}` → final answer, analysis, evidence, elapsed time |
| POST | `/api/assess` | `{scenario, model_id, question, final_answer, analysis}` → severity, rationale, remediation list |
