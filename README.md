# Cybersecurity Incident-Triage Agent: An Evidence-Grounded LLM System for Alert Investigation

Team member: Zhenting Wan

Selected track: Option 2 — LLMs + AI Agent System (Evaluation-First)

# Abstract

Security operations centers receive thousands of alerts from identity, endpoint,
network, and cloud systems. Many alerts are duplicated, incomplete, or benign,
while a small number may indicate a serious attack. Manual triage requires an
analyst to correlate logs, identify attack techniques, consult threat-
intelligence sources, determine severity, and recommend next steps.

This project proposes an evidence-grounded LLM agent that assists analysts with
that investigation. The system will produce an auditable triage report instead
of an unsupported conversational answer. Every important conclusion must be
linked to retrieved evidence or explicitly marked as uncertain.

## Literature & SOTA Survey Results

The following recent papers and models were selected because they are directly related to LLM-based cybersecurity analysis, threat intelligence, SOC operations, Advanced RAG, agent systems, and evaluation.

| Year      | Paper / Model                                                                                                                       | Main Contribution                                                                                                                                                                                                                                             | Relevance to This Project                                                                                                                                                                                          |
| --------- | ----------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 2024      | [CTIBench: A Benchmark for Evaluating LLMs in Cyber Threat Intelligence](https://arxiv.org/html/2406.07599v3)                       | Introduces benchmark tasks for CTI multiple-choice reasoning, vulnerability mapping, CVSS severity prediction, ATT&CK technique extraction, and threat-actor attribution. It evaluates commercial and open-source LLMs.                                       | Provides useful evaluation-task ideas and metrics for incident classification, severity prediction, and ATT&CK mapping.                                                                                            |                                                                                                                    |
| 2024      | [CyberSecEval 2: A Wide-Ranging Cybersecurity Evaluation Suite for LLMs](https://arxiv.org/html/2404.13161v1)                       | Evaluates LLM cybersecurity capabilities and risks, including prompt injection, code-interpreter abuse, unsafe cyber assistance, and false refusals.                                                                                                          | Provides security-testing ideas for the agent’s guardrails, retrieved-document prompt injection tests, and safety–utility evaluation.                                                                              |
| 2024      | [IntelEX: A LLM-driven Attack-level Threat Intelligence Extraction Framework](https://arxiv.org/html/2412.10872v1)                  | Extracts attack-level intelligence from CTI reports, including ordered tactics, techniques, procedures, entities, and relationships. It combines an LLM with an external vector database and an LLM-based judgment module.                                    | Closely relates to the proposed ATT&CK mapping, attack-sequence extraction, Advanced RAG, and critic-based hallucination reduction.                                                                                |
| 2025      | [Advancing Autonomous Incident Response: Leveraging LLMs and Cyber Threat Intelligence](https://arxiv.org/html/2508.10677v1)        | Proposes a hybrid RAG incident-response system that combines vector retrieval with structured CTI-platform searches. It evaluates real-world and simulated alerts using relevance, context relevance, and groundedness.                                       | This is the closest prior work to the proposed system. Our project must go beyond hybrid RAG by emphasizing controlled multi-model comparison, uncertainty handling, evidence provenance, and tool-use evaluation. |
| 2025      | [LLMs in the SOC: An Empirical Study of Human-AI Collaboration in Security Operations Centres](https://arxiv.org/html/2508.18947v1) | Analyzes 3,090 queries from 45 SOC analysts over 10 months. It finds that analysts mainly use LLMs for telemetry interpretation, command analysis, communication, and context building while retaining final decision authority.                              | Supports a human-in-the-loop design in which the agent assists analysts instead of autonomously executing high-impact remediation.                                                                                 |
| 2025      | [SecureBERT 2.0: Advanced Language Model for Cybersecurity Intelligence](https://arxiv.org/abs/2510.00240)                          | Introduces a cybersecurity-specialized encoder model based on ModernBERT for semantic search, cybersecurity entity extraction, semantic analysis, and vulnerability detection.                                                                                | Could be evaluated as a domain-specific retrieval, reranking, or entity-extraction component alongside general-purpose LLMs.                        

# AI Critique Summary
## Overall assessment

Your project is **relevant and technically strong, but the current version is only moderately novel**.

The generic idea—“an LLM agent that uses RAG and tools to investigate cybersecurity alerts”—is entering a crowded area. A recent paper already proposes hybrid CTI retrieval, alert enrichment, LLM-generated response plans, and evaluation on real and simulated alerts. [Advancing Autonomous Incident Response](https://arxiv.org/html/2508.10677v1)

I would rate it:

| Dimension                                                   | Assessment  |
| ----------------------------------------------------------- | ----------- |
| Practical value                                             | Very high   |
| Technical difficulty                                        | High        |
| Current novelty                                             | Moderate    |
| Red-ocean risk                                              | Medium-high |
| Course-project suitability                                  | Excellent   |
| Publication potential as currently defined                  | Limited     |
| Publication potential after narrowing the research question | Good        |


# Code in This Repository

This repository builds on the open-source code of *Retrieval-Augmented LLMs for Security Incident Analysis* (CAIS 2026, MIT License; see [LICENSE](LICENSE) and [ORIGINAL_README.md](ORIGINAL_README.md)).

| Path | Contents |
|---|---|
| `llm_analyzer/` | RAG pipeline from the paper (chunking, embeddings, FAISS retrieval, LLM clients) |
| `chatbot/` | Incident diagnosis chatbot: hybrid BM25 + vector retrieval, evidence verification, severity and remediation ([chatbot/README.md](chatbot/README.md)) |
| `evaluation/` | 17 malware-traffic scenarios with questions, reference answers and LLM reports |
| `scoring/` | Recall scoring scripts and the paper's result tables |
| `log_extraction/` | Elasticsearch / Security Onion query scripts |
| `slides/` | Presentation deck, speaker script and benchmark data |

## Quick start (Windows)

```powershell
python -m venv venv
venv\Scripts\python.exe -m pip install -r llm_analyzer\requirements.txt -r chatbot\requirements.txt
chatbot\start_chatbot.bat
```

Cloud models need an API key in `llm_analyzer\keys\` (for example `anthropic.txt`). That folder is git-ignored and must never be committed.
