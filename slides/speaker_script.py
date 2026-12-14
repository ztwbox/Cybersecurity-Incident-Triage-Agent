"""English speaker script, one entry per slide (about 1-1.5 minutes each).

build_deck.py writes these into the speaker notes; run this file directly
to regenerate speaker_script.md.
"""

SCRIPT = [
    # 1. Title
    ("Title", """Good morning, everyone. My name is Zhenting Wan, and today I will present my project on retrieval-augmented large language models for security incident analysis.

The project starts from a paper published at CAIS 2026, which shows that an LLM can answer a security analyst's questions directly from network logs, if we first retrieve the right evidence for it.

I did three things with this paper. First, I reproduced its pipeline. Second, I improved the retrieval step with a hybrid search. And third, I built a working incident diagnosis chatbot on top of it, which you can see on the right of this slide."""),

    # 2. Overview
    ("Overview", """Let me start with the problem. When a network is infected, a security analyst in a SOC faces thousands of log events: alerts, connections, authentication records, certificates. Out of all that, they need a few concrete answers. Which host is infected? Which domain delivered the malware? Which IP address is the command-and-control server?

The talk has three parts. Part one explains the original paper: its retrieval-augmented pipeline and how eight LLMs performed on seventeen malware scenarios. Part two presents the hybrid search I implemented, and compares Llama, ChatGPT and Claude, as well as different numbers of retrieved chunks. Part three shows the diagnosis tool I developed, including how it verifies answers and suggests remediation."""),

    # 3. Paper approach
    ("The paper's approach", """Here is the paper's pipeline, in five steps.

Step one: the raw data are security logs from Security Onion: Zeek connection logs, Suricata alerts, Kerberos authentication and TLS certificates.

Step two: instead of feeding millions of raw events to the model, the authors run Elasticsearch aggregation queries, which summarise the logs into JSON results, for example the top domains or the top destination IPs.

Step three: these results are split into chunks and embedded with a sentence-embedding model, all-mpnet-base-v2, and stored in a FAISS vector index.

Step four: for each question, the seven chunks most similar to the question are retrieved.

Step five: the LLM reads those chunks and must give a final answer, plus the chunks it cited.

The evaluation uses seventeen real malware-traffic scenarios and one hundred twenty-nine questions with reference answers. Eight LLMs are tested, and the metric is recall: the share of reference indicators, such as IPs, domains and hostnames, that the model's answer contains."""),

    # 4. Paper results
    ("The paper's results", """These are the paper's main results, averaged over all seventeen scenarios.

Claude Sonnet 4 is the best, with ninety-four percent recall, followed by DeepSeek V3 at eighty-nine percent. The local Llama 3.1 70-billion model reaches eighty-one percent, and the GPT models are grouped around sixty-four to sixty-nine percent.

Three findings stand out on the right. First, ninety-four percent recall shows that this approach really works. Second, retrieval matters: on the fake authenticator scenario, Claude found one hundred percent of the indicators with RAG, but only fifty percent when given raw logs, because only about four percent of the logs fit in its context window. Third, cost: DeepSeek reaches eighty-nine percent recall for less than one cent per analysis, about fifteen times cheaper than Claude.

One note of caution about the GPT bars. When we reran GPT-5.2 ourselves, we got much higher recall than the paper reports. I will come back to this on slide seven."""),

    # 5. Hybrid method
    ("Hybrid search method", """Now part two: the hybrid search.

While reproducing the paper, I noticed a weakness in the retrieval step. Security answers are often exact strings: an IP address like 10.1.17.215, or a file name like 29842.ps1. These strings carry almost no meaning for an embedding model, so pure vector search can rank the one chunk that contains them below more generic chunks. If that chunk is not retrieved, the LLM never sees the answer.

My fix is to add a keyword search next to the vector search. I use BM25, a classic keyword ranking, with a tokenizer designed for security data: it keeps IP addresses, domains and file names whole instead of splitting them.

The two rankings are then merged with Reciprocal Rank Fusion. Each chunk gets one over sixty plus its rank in each list, and the scores are added. This avoids having to compare cosine similarities with BM25 scores directly. A chunk with no keyword match simply gets no BM25 vote.

Importantly, the vector-only mode is kept identical to the paper, so all comparisons are fair."""),

    # 6. Example
    ("Example: PowerShell script", """Here is a concrete example from the fake authenticator scenario, using Claude Sonnet 5.5. The question is: what PowerShell script file was downloaded by the infected host?

On the left, with vector-only retrieval as in the paper, Claude answers "Not found in provided data." The retriever did return a file-downloads chunk, but not the one that contains the file name, so the model had no way to answer.

On the right, with hybrid retrieval, keyword matching lifts the correct file-downloads chunk into the top seven. Claude now answers 29842.ps1, and the tool's evidence check confirms that this file name really appears in the retrieved data.

Same model, same question, same number of chunks. Only the retriever changed, and that turned a missed answer into a correct one."""),

    # 7. Model comparison and hybrid effect
    ("Llama vs ChatGPT vs Claude, vector vs hybrid", """This slide compares the three model families and measures what hybrid search changes for each.

On the left are the paper's results with the original vector retrieval: Claude at ninety-four percent, the Llama models at eighty-one and seventy-one percent, and ChatGPT around sixty-eight percent.

On the right are our own runs on all seventeen scenarios and one hundred twenty-nine questions, with the same code, the same prompt and k equal to seven. Only the retriever changes. Note that GPT-5.2 reaches eighty-nine point seven percent with vector search in our rerun, much higher than the sixty-eight percent in the paper, and close to Claude.

Now, the effect of hybrid search. For the small local model, Llama 3.1 8B, hybrid search raises recall from sixty point five to seventy point two percent, a gain of almost ten points. It improved in eleven of the seventeen scenarios and got worse in only two. For the strong models there is no gain: GPT-5.2 changes by minus zero point three points, and Claude by minus two point two. Claude's drop is concentrated in four scenarios. Our best guess is that rank fusion removes the extra weight the paper gives to summary chunks, and strong models rely on those chunks most, but we have not verified this question by question.

So the practical advice is: use hybrid search with small, free, local models, which an organisation may want to run for privacy, and keep vector search for strong cloud models."""),

    # 8. k values
    ("Effect of k", """Next, how many chunks should we retrieve? This is the parameter k.

On the left is the paper's ablation. With only one chunk, all models are around forty percent. Recall rises steeply up to k equals seven, where Claude reaches ninety-four percent. At k equals fourteen, Claude stays flat, but weaker models like Llama 70B and GPT-4o actually get worse: the extra chunks add noise they cannot filter out. So k equals seven is the best setting.

On the right is my retrieval evaluation, which does not involve an LLM at all. It measures how many of the one hundred seventy-four reference indicators reach the top-k chunks. Hybrid retrieval is better at every k: plus four point six points at k equals three, plus six point nine at k equals five, and plus one point one at k equals seven. No scenario gets worse at k equals seven.

The gain is largest at small k. In fact, hybrid at k equals five almost matches vector search at k equals seven, which means we could use a shorter prompt and save cost."""),

    # 9. Tool overview
    ("The diagnosis tool", """Part three is the tool I developed: a local incident diagnosis chatbot built on the paper's pipeline.

On the left of the screen is the chat. The analyst asks a question in plain English, for example, what are the likely fake domains used for the initial infection? The bot answers with the final indicators, each marked as verified or not.

On the right is the analysis report. For every question, it shows the security level, a remediation plan, the full reasoning of the model, and the raw evidence it used.

In the top bar, the user can switch the scenario, the model, either a local Llama through Ollama or Claude in the cloud, and the retrieval mode, hybrid or vector-only.

The tool runs on Windows. The backend is a small FastAPI server listening only on the local machine, it starts with one batch file, and API keys stay on the server and are never sent to the browser."""),

    # 10. Verification
    ("Answer verification", """A key question with LLMs is trust: how do we know the answer is not hallucinated? So I added two verification features.

First, an automatic indicator check. Every item in the final answer, such as an IP address, domain, file name or timestamp, is searched for in the evidence the model actually saw. A green check means it was found, amber means only partly found, and red means it does not appear in the evidence, so it may be hallucinated. Matching uses whole tokens, so for example 10.1.17.21 does not falsely match 10.1.17.215.

Second, the analyst can click any evidence tag to open the raw chunk, with the verified indicators highlighted. Here you can see the domain appointedtimeagriculture.com highlighted inside the suspicious-domains query result.

One caveat: "found in evidence" means the string is present in the data. It does not prove that the model's interpretation is correct. But it makes checking the answer fast."""),

    # 11. Severity and remediation
    ("Security level and remediation", """Finally, an analyst needs to know how serious the incident is and what to do next. So the tool also gives a security level and a remediation plan.

The level follows a fixed five-level rubric. Critical means active command-and-control, credential theft or lateral movement. High means a confirmed malware infection on a host. Medium means likely malicious but not confirmed. Low is a minor policy issue or weak indicator. And Informational means nothing malicious was found, or there was not enough data.

After the answer is shown, a second LLM call reads the analysis against this rubric and returns the level, a short rationale, and a list of actions ranked as Immediate, Short-term or Long-term.

In this example, the fake authenticator infection is rated Critical because of the C2 traffic. The first actions are to isolate host 10.1.17.215 and block the malicious domains and IPs at the firewall and DNS.

I want to be clear that this layer is advisory: it was not part of the paper's evaluation, and in my tests small local models tend to over-rate severity."""),

    # 12. Future work
    ("Future work", """To conclude, let me mention two directions for future work.

First, live log ingestion. Right now the tool works on pre-exported scenarios. The repository already contains the Elasticsearch queries, so the next step is to connect the tool to a running Security Onion, so analysts can ask questions about today's traffic.

Second, conversational, incident-level analysis. Today, each question is answered independently. I would like to support follow-up questions with memory, multilingual embeddings so analysts can ask in other languages such as Chinese, and a severity score computed from the verified indicators, instead of relying on a single LLM opinion.

In summary: I reproduced the paper's results, showed that hybrid search improves retrieval and helps small local models, and turned the pipeline into a practical, verifiable diagnosis tool.

Thank you for your attention. I am happy to take any questions."""),
]


def write_markdown(path):
    lines = ["# Speaker Script: Retrieval-Augmented LLMs for Security Incident Analysis", "",
             "Presenter: Zhenting Wan · 12 slides · about 15 minutes", ""]
    for i, (title, body) in enumerate(SCRIPT, 1):
        words = len(body.split())
        lines += [f"## Slide {i}: {title}", f"*~{words} words, about {max(1, round(words / 140 * 2) / 2)} min*", "", body, ""]
    path.write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    from pathlib import Path
    out = Path(__file__).with_name("speaker_script.md")
    write_markdown(out)
    print("wrote", out)
