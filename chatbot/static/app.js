"use strict";

const $ = (id) => document.getElementById(id);
const els = {
  scenario: $("scenario"), model: $("model"), retrieval: $("retrieval"),
  reportBody: $("report-body"), messages: $("messages"), suggestions: $("suggestions"),
  form: $("ask-form"), question: $("question"), send: $("send"), clear: $("clear"),
};

const store = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { /* ignore */ } },
};

let busy = false;
let answerCount = 0;

async function api(path, opts) {
  const res = await fetch(path, opts);
  let data = null;
  try { data = await res.json(); } catch { /* non-JSON */ }
  if (!res.ok) throw new Error((data && data.detail) || `HTTP ${res.status}`);
  return data;
}

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}

function fillSelect(select, items, selected) {
  select.innerHTML = "";
  for (const it of items) {
    const o = el("option", null, it.label);
    o.value = it.value;
    if (it.value === selected) o.selected = true;
    select.appendChild(o);
  }
}

// ---------------- Config / scenario ----------------
async function loadConfig(scenario) {
  const q = scenario ? `?scenario=${encodeURIComponent(scenario)}` : "";
  const cfg = await api(`/api/config${q}`);

  fillSelect(els.scenario, cfg.scenarios.map((s) => ({ value: s, label: s })), cfg.scenario);

  const savedModel = store.get("model");
  const models = cfg.models.map((m) => ({ value: m.id, label: m.label }));
  if (!models.length) models.push({ value: "", label: "No model available (start Ollama or add an API key)" });
  const modelSel = models.some((m) => m.value === savedModel) ? savedModel : models[0].value;
  fillSelect(els.model, models, modelSel);

  els.suggestions.innerHTML = "";
  for (const text of cfg.questions) {
    const b = el("button", null, text);
    b.type = "button";
    b.title = text;
    b.addEventListener("click", () => { els.question.value = text; els.question.focus(); });
    els.suggestions.appendChild(b);
  }
}

// ---------------- Shared render helpers ----------------
const VERIFY_ICON = { verified: "✓", partial: "◐", unverified: "✗", "n/a": "" };
const VERIFY_TEXT = {
  verified: "All indicators found in the evidence the model saw",
  partial: "Some indicators not found in the evidence",
  unverified: "Not found in the evidence the model saw: possibly hallucinated",
  "n/a": "No checkable indicator (IP, domain, file, name, timestamp)",
};

function finalBlock(items, verification) {
  const wrap = el("div", "final");
  wrap.appendChild(el("div", "final-label", "Final answer"));
  const list = el("div", "final-items");
  const ver = verification || [];
  if (items && items.length) {
    items.forEach((x, i) => {
      const v = ver[i];
      const chip = el("span", v ? `v-${v.status.replace("/", "")}` : null);
      if (v && VERIFY_ICON[v.status]) chip.appendChild(el("b", "v-icon", VERIFY_ICON[v.status]));
      chip.appendChild(document.createTextNode(x));
      if (v) {
        const lines = [VERIFY_TEXT[v.status]];
        v.checks.forEach((c) => lines.push(`${c.found ? "✓" : "✗"} ${c.value}`));
        chip.title = lines.join("\n");
      }
      list.appendChild(chip);
    });
  } else {
    list.appendChild(el("span", null, "(none given)"));
  }
  wrap.appendChild(list);

  const checked = ver.filter((v) => v.status !== "n/a");
  if (checked.length) {
    const ok = checked.filter((v) => v.status === "verified").length;
    const bad = checked.filter((v) => v.status === "unverified").length;
    const part = checked.length - ok - bad;
    const parts = [`${ok}/${checked.length} verified in evidence`];
    if (part) parts.push(`${part} partial`);
    if (bad) parts.push(`${bad} not found`);
    wrap.appendChild(el("div", bad ? "verify-line warn" : "verify-line", `Evidence check: ${parts.join(" · ")}`));
  }
  return wrap;
}

// Evidence tags (one per retrieved file); click opens the raw chunk in the report card
function chunkMeta(res, n) {
  const meta = el("div", "meta");
  const citedSet = new Set(res.cited || []);
  const ev = res.evidence || [];
  if (ev.length) {
    meta.appendChild(el("span", null, "Retrieved evidence:"));
    const firstByFile = new Map();
    ev.forEach((e) => { if (!firstByFile.has(e.filename)) firstByFile.set(e.filename, e); });
    for (const [f, e] of firstByFile) {
      const t = el("button", citedSet.has(f) ? "tag cited" : "tag", f.replace(/_result\.json$/, ""));
      t.type = "button";
      t.title = `${f}${citedSet.has(f) ? " (cited by model)" : ""} — click to view raw evidence`;
      t.addEventListener("click", () => openEvidence(n, e.id));
      meta.appendChild(t);
    }
  }
  return meta;
}

// Render text with the given terms wrapped in <mark>, without using innerHTML
function highlighted(text, terms) {
  const frag = document.createDocumentFragment();
  const uniq = [...new Set(terms.filter((t) => t && t.length >= 3))];
  if (!uniq.length) { frag.appendChild(document.createTextNode(text)); return frag; }
  const esc = uniq.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).sort((a, b) => b.length - a.length);
  const re = new RegExp(esc.join("|"), "gi");
  let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) frag.appendChild(document.createTextNode(text.slice(last, m.index)));
    frag.appendChild(el("mark", null, m[0]));
    last = m.index + m[0].length;
  }
  if (last < text.length) frag.appendChild(document.createTextNode(text.slice(last)));
  return frag;
}

function evidenceSection(res, n) {
  const wrap = el("div", "evidence");
  const ev = res.evidence || [];
  wrap.appendChild(el("div", "sub-title", `Evidence (${ev.length} chunks, ${res.retrieval === "vector" ? "vector" : "hybrid"} retrieval)`));
  const citedSet = new Set(res.cited || []);
  const terms = (res.verification || []).flatMap((v) => v.checks.filter((c) => c.found && !c.value.endsWith(":xx")).map((c) => c.value));
  for (const e of ev) {
    const det = el("details", "chunk");
    det.id = `ev-${n}-${e.id}`;
    const sum = el("summary");
    sum.appendChild(el("span", "chunk-rank", `#${e.rank}`));
    sum.appendChild(el("span", "chunk-file", e.filename));
    if (e.section) sum.appendChild(el("span", "muted small", e.section));
    if (citedSet.has(e.filename)) sum.appendChild(el("span", "tag cited", "cited"));
    if (!e.in_prompt) sum.appendChild(el("span", "tag dropped", "not sent: prompt limit"));
    det.appendChild(sum);
    const pre = el("pre", "chunk-text");
    pre.appendChild(highlighted(e.text, terms));
    det.appendChild(pre);
    wrap.appendChild(det);
  }
  return wrap;
}

function openEvidence(n, id) {
  const det = document.getElementById(`ev-${n}-${id}`);
  if (!det) return;
  det.open = true;
  det.scrollIntoView({ behavior: "smooth", block: "start" });
  det.classList.add("flash");
  setTimeout(() => det.classList.remove("flash"), 1600);
}

// ---------------- Analysis report (right pane) ----------------
function showEmptyReport() {
  els.reportBody.innerHTML = "";
  els.reportBody.appendChild(el("p", "muted empty",
    "Ask a question on the left. The model's analysis for each answer appears here."));
}

function addReportCard(n, question, res) {
  els.reportBody.querySelector(".empty")?.remove();
  const c = el("div", "card");
  c.id = `a-${n}`;
  const h = el("h3");
  h.appendChild(el("span", "num", `#${n}`));
  h.appendChild(document.createTextNode(question));
  c.appendChild(h);
  c.appendChild(el("div", "card-meta",
    `${els.scenario.value} · ${res.model_label} · ${res.retrieval} retrieval · ${res.elapsed}s`));
  c.appendChild(finalBlock(res.final_answer, res.verification));
  const assess = el("div", "assess");
  c.appendChild(assess);
  c.appendChild(el("div", "sub-title", "Analysis"));
  const d = el("div", "md analysis");
  d.innerHTML = res.body_html;  // server-rendered with raw HTML disabled
  c.appendChild(d);
  c.appendChild(evidenceSection(res, n));
  els.reportBody.prepend(c);  // newest on top
  focusReportCard(n);
  return assess;
}

// ---------------- Severity + remediation ----------------
const PRIORITY_ORDER = ["Immediate", "Short-term", "Long-term"];

function sevBadge(sev) {
  return el("span", `sev sev-${sev.toLowerCase()}`, sev);
}

async function runAssessment(box, chatSlot, scenario, modelId, question, res) {
  box.innerHTML = "";
  const loading = el("div", "assess-loading");
  const dots = el("span", "dots");
  dots.innerHTML = "<span></span><span></span><span></span>";
  loading.appendChild(dots);
  loading.appendChild(el("span", null, "Assessing severity and remediation…"));
  box.appendChild(loading);
  chatSlot.appendChild(el("span", "muted small", "Assessing severity…"));

  let a;
  try {
    a = await api("/api/assess", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scenario, model_id: modelId, question,
        final_answer: res.final_answer, analysis: res.body }),
    });
  } catch (e) {
    a = { error: e.message };
  }
  box.innerHTML = "";
  chatSlot.innerHTML = "";

  if (a.error) {
    box.appendChild(el("div", "error-box", `Assessment failed: ${a.error}`));
    return;
  }

  const head = el("div", "assess-head");
  head.appendChild(el("span", "sub-title inline", "Security level"));
  if (a.severity) {
    head.appendChild(sevBadge(a.severity));
    chatSlot.appendChild(el("span", "muted small", "Security level: "));
    chatSlot.appendChild(sevBadge(a.severity));
  } else {
    head.appendChild(el("span", "muted small", "(unstructured reply)"));
  }
  head.appendChild(el("span", "muted small push", `${a.elapsed}s`));
  box.appendChild(head);

  if (a.raw_html) {
    const d = el("div", "md"); d.innerHTML = a.raw_html;
    box.appendChild(d);
    return;
  }
  if (a.rationale) box.appendChild(el("p", "rationale", a.rationale));

  box.appendChild(el("div", "sub-title", "Remediation"));
  if (!a.remediation.length) {
    box.appendChild(el("p", "muted", "No actions suggested."));
    return;
  }
  const list = el("ol", "remediation");
  const sorted = [...a.remediation].sort(
    (x, y) => PRIORITY_ORDER.indexOf(x.priority) - PRIORITY_ORDER.indexOf(y.priority));
  for (const r of sorted) {
    const li = el("li");
    li.appendChild(el("span", `prio prio-${r.priority.toLowerCase()}`, r.priority));
    li.appendChild(el("span", null, r.action));
    list.appendChild(li);
  }
  box.appendChild(list);
}

function focusReportCard(n) {
  const card = document.getElementById(`a-${n}`);
  if (!card) return;
  card.scrollIntoView({ behavior: "smooth", block: "start" });
  card.classList.add("flash");
  setTimeout(() => card.classList.remove("flash"), 1600);
}

// ---------------- Chat (left pane) ----------------
function addUserMsg(text) {
  const m = el("div", "msg user");
  m.appendChild(el("div", "bubble", text));
  els.messages.appendChild(m);
  scrollChat();
}

function addTyping() {
  const m = el("div", "msg bot");
  const b = el("div", "bubble typing");
  const dots = el("span", "dots");
  dots.innerHTML = "<span></span><span></span><span></span>";
  b.appendChild(dots);
  const label = el("span", null, "Searching logs and analyzing…");
  b.appendChild(label);
  m.appendChild(b);
  els.messages.appendChild(m);
  const t0 = Date.now();
  const timer = setInterval(() => { label.textContent = `Searching logs and analyzing… ${Math.round((Date.now() - t0) / 1000)}s`; }, 1000);
  scrollChat();
  return () => { clearInterval(timer); m.remove(); };
}

function addBotAnswer(question, res) {
  const m = el("div", "msg bot");
  const b = el("div", "bubble");

  let pending = null;
  let n = 0;
  if (res.error) {
    b.appendChild(el("div", "error-box", res.error));
  } else {
    n = ++answerCount;
    b.appendChild(finalBlock(res.final_answer, res.verification));
    const chatSlot = el("div", "sev-slot");
    b.appendChild(chatSlot);
    const box = addReportCard(n, question, res);
    pending = [box, chatSlot];
    const link = el("button", "link-btn", `View analysis, security level & remediation #${n} →`);
    link.type = "button";
    link.addEventListener("click", () => focusReportCard(n));
    b.appendChild(link);
  }

  const meta = chunkMeta(res, n);
  meta.appendChild(el("span", null, `· ${res.model_label} · ${res.retrieval} · ${res.elapsed}s`));
  b.appendChild(meta);
  m.appendChild(b);
  els.messages.appendChild(m);
  scrollChat();
  return pending;
}

function addErrorMsg(text) {
  const m = el("div", "msg bot");
  const b = el("div", "bubble");
  b.appendChild(el("div", "error-box", text));
  m.appendChild(b);
  els.messages.appendChild(m);
  scrollChat();
}

function scrollChat() { els.messages.scrollTop = els.messages.scrollHeight; }

async function ask(question) {
  question = question.trim();
  if (busy || !question) return;
  if (!els.model.value) { addErrorMsg("No model available: start Ollama, or put an API key file in llm_analyzer/keys/."); return; }
  busy = true;
  els.send.disabled = true;
  addUserMsg(question);
  els.question.value = "";
  const stopTyping = addTyping();
  const scenario = els.scenario.value, modelId = els.model.value;
  try {
    const res = await api("/api/ask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scenario, model_id: modelId, question, retrieval: els.retrieval.value }),
    });
    stopTyping();
    const pending = addBotAnswer(question, res);
    if (pending) runAssessment(pending[0], pending[1], scenario, modelId, question, res);  // async
  } catch (e) {
    stopTyping();
    addErrorMsg(`Request failed: ${e.message}`);
  } finally {
    busy = false;
    els.send.disabled = false;
    els.question.focus();
  }
}

// ---------------- Events ----------------
els.form.addEventListener("submit", (e) => { e.preventDefault(); ask(els.question.value); });
els.question.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); ask(els.question.value); }
});
els.scenario.addEventListener("change", () => loadConfig(els.scenario.value).catch((e) => addErrorMsg(e.message)));
els.model.addEventListener("change", () => store.set("model", els.model.value));
els.retrieval.value = store.get("retrieval") === "vector" ? "vector" : "hybrid";
els.retrieval.addEventListener("change", () => store.set("retrieval", els.retrieval.value));
els.clear.addEventListener("click", () => {
  [...els.messages.querySelectorAll(".msg:not(.intro)")].forEach((n) => n.remove());
  answerCount = 0;
  showEmptyReport();
});

showEmptyReport();
loadConfig().catch((e) => addErrorMsg(`Initialization failed: ${e.message}`));
