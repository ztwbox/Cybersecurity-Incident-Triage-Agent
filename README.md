# AI-Course-Assistant
Deep Learning Class Project
Team Member's Name

Zhenting

Abstract

AI Course Assistant is an evaluation-first AI assistant designed to help students understand and navigate course materials such as lecture slides, textbooks, homework assignments, notes, and course policies. The system uses a Large Language Model (LLM) together with Retrieval-Augmented Generation (RAG) and an AI agent workflow to provide grounded, course-specific answers rather than relying only on the model's internal knowledge.

The assistant will use advanced retrieval techniques, including hybrid keyword and semantic search, reranking, and citation-based evidence grounding. A Planner–Executor–Critic agent architecture will allow the system to decompose complex questions, use external tools when needed, and verify its own answers before responding. The system will also maintain stateful student memory so that it can remember learning progress, previously discussed topics, and areas where additional explanation may be useful.

A major focus of this project is evaluation and reliability. The same evaluation dataset will be used to compare multiple LLMs, including at least one open-source model. The system will be evaluated using metrics such as answer accuracy, retrieval quality, citation accuracy, hallucination rate, latency, and cost. Additional ablation experiments will investigate the contribution of hybrid RAG, agentic reasoning, and long-term memory.

The goal is to demonstrate that an AI course assistant can provide useful and personalized educational support while remaining grounded in the provided course knowledge and measurable through a reproducible evaluation framework.

Selected Track

Option 2 — LLMs + AI Agent System (Evaluation-First)

The project is designed to satisfy the requirements of the LLM + AI Agent System track by combining:

A vertical AI application for education

An LLM-powered conversational interface

Advanced RAG with real course knowledge sources

Hybrid retrieval and reranking

A Planner–Executor–Critic agent architecture

Multiple tools for retrieval, calculation, and analysis

Stateful long-term student memory

Citation and grounding verification

Multi-model comparison, including an open-source LLM

A test set with at least 50 evaluation cases

Quantitative evaluation of accuracy, reliability, latency, and cost
