"""Build the project presentation (python-pptx).

Run: <python with python-pptx> slides/build_deck.py
Output: slides/RAG_Security_Incident_Analysis.pptx
"""
from pathlib import Path

from pptx import Presentation
from pptx.chart.data import CategoryChartData
from pptx.dml.color import RGBColor
from pptx.enum.chart import XL_CHART_TYPE, XL_LABEL_POSITION, XL_LEGEND_POSITION, XL_MARKER_STYLE
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt
from PIL import Image

HERE = Path(__file__).parent
IMG = HERE / "img"
OUT = HERE / "RAG_Security_Incident_Analysis.pptx"

# Palette: deep petrol + teal, orange as the "attention" accent
DARK = RGBColor(0x0E, 0x2F, 0x3A)
TEAL = RGBColor(0x1A, 0x9E, 0x8F)
TEAL_SOFT = RGBColor(0xE6, 0xF4, 0xF2)
ORANGE = RGBColor(0xE8, 0x74, 0x3B)
ORANGE_SOFT = RGBColor(0xFC, 0xEE, 0xE6)
SLATE = RGBColor(0x6C, 0x7A, 0x89)
GREY = RGBColor(0xB8, 0xC4, 0xC9)
TEXT = RGBColor(0x1F, 0x2D, 0x33)
MUTED = RGBColor(0x5E, 0x6E, 0x75)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
LIGHT_ON_DARK = RGBColor(0xB9, 0xD3, 0xD6)
CARD = RGBColor(0xF3, 0xF6, 0xF7)

# Model-family colors, used the same way in every chart
C_CLAUDE, C_GPT, C_LLAMA, C_OTHER = TEAL, SLATE, ORANGE, GREY

FONT = "Calibri"
W, H = 13.333, 7.5
M = 0.6  # side margin

prs = Presentation()
prs.slide_width, prs.slide_height = Inches(W), Inches(H)
BLANK = prs.slide_layouts[6]


# ---------- helpers ----------
def bg(slide, color):
    f = slide.background.fill
    f.solid()
    f.fore_color.rgb = color


def text(slide, x, y, w, h, runs, size=16, color=TEXT, bold=False, align=PP_ALIGN.LEFT,
         anchor=MSO_ANCHOR.TOP, margin=0, spacing=None, name=None):
    """runs: str, or list of paragraphs; a paragraph is str or list of (text, opts) runs."""
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    if name:
        tb.name = name
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    for side in ("left", "right", "top", "bottom"):
        setattr(tf, f"margin_{side}", Inches(margin))
    paras = runs if isinstance(runs, list) else [runs]
    for i, para in enumerate(paras):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        if spacing:
            p.space_after = Pt(spacing)
        for t, o in (para if isinstance(para, list) else [(para, {})]):
            r = p.add_run()
            r.text = t
            f = r.font
            f.name = FONT
            f.size = Pt(o.get("size", size))
            f.bold = o.get("bold", bold)
            f.italic = o.get("italic", False)
            f.color.rgb = o.get("color", color)
            if o.get("mono"):
                f.name = "Consolas"
    return tb


def box(slide, x, y, w, h, fill=CARD, line=None, radius=0.08, shape=MSO_SHAPE.ROUNDED_RECTANGLE, name=None):
    s = slide.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    if name:
        s.name = name
    if shape == MSO_SHAPE.ROUNDED_RECTANGLE:
        s.adjustments[0] = radius
    s.fill.solid()
    s.fill.fore_color.rgb = fill
    if line:
        s.line.color.rgb = line
        s.line.width = Pt(1)
    else:
        s.line.fill.background()
    s.shadow.inherit = False
    s.text_frame.text = ""
    return s


def badge(slide, x, y, label, fill=TEAL, d=0.5, size=16):
    c = box(slide, x, y, d, d, fill=fill, shape=MSO_SHAPE.OVAL)
    tf = c.text_frame
    for side in ("left", "right", "top", "bottom"):
        setattr(tf, f"margin_{side}", 0)
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = label
    r.font.name, r.font.size, r.font.bold, r.font.color.rgb = FONT, Pt(size), True, WHITE
    return c


def picture(slide, path, x, y, w=None, h=None, border=True, name=None):
    iw, ih = Image.open(path).size
    if w and not h:
        h = w * ih / iw
    elif h and not w:
        w = h * iw / ih
    p = slide.shapes.add_picture(str(path), Inches(x), Inches(y), Inches(w), Inches(h))
    if border:
        p.line.color.rgb = RGBColor(0xD5, 0xDD, 0xE0)
        p.line.width = Pt(0.75)
    p.name = name or path.stem
    return p, w, h


def header(slide, part, title):
    """Same position/size on every content slide."""
    text(slide, M, 0.42, 9, 0.3, part.upper(), size=12, color=TEAL, bold=True, name="Part label")
    text(slide, M, 0.72, W - 2 * M, 0.8, title, size=32, color=DARK, bold=True, name="Title")


def footer(slide, n, dark=False):
    c = LIGHT_ON_DARK if dark else MUTED
    text(slide, M, H - 0.45, 8, 0.3, "Retrieval-Augmented LLMs for Security Incident Analysis · Zhenting Wan",
         size=10, color=c, name="Footer")
    text(slide, W - M - 1, H - 0.45, 1, 0.3, str(n), size=10, color=c, align=PP_ALIGN.RIGHT, name="Slide number")


def style_chart(chart, title=None, legend=False, vmax=100, pct=True):
    chart.font.name = FONT
    chart.font.size = Pt(12)
    chart.font.color.rgb = MUTED
    chart.has_title = bool(title)
    if title:
        chart.chart_title.text_frame.text = title
        tp = chart.chart_title.text_frame.paragraphs[0]
        tp.runs[0].font.size = Pt(14)
        tp.runs[0].font.bold = True
        tp.runs[0].font.color.rgb = TEXT
        tp.runs[0].font.name = FONT
    chart.has_legend = legend
    if legend:
        chart.legend.position = XL_LEGEND_POSITION.BOTTOM
        chart.legend.include_in_layout = False
        chart.legend.font.size = Pt(12)
        chart.legend.font.color.rgb = MUTED
    va = chart.value_axis
    va.maximum_scale = vmax
    va.minimum_scale = 0
    va.has_major_gridlines = True
    va.major_gridlines.format.line.color.rgb = RGBColor(0xE3, 0xE8, 0xEA)
    va.format.line.fill.background()
    va.tick_labels.font.size = Pt(11)
    va.tick_labels.font.color.rgb = MUTED
    if pct:
        va.tick_labels.number_format = '0"%"'
        va.tick_labels.number_format_is_linked = False
    ca = chart.category_axis
    ca.tick_labels.font.size = Pt(12)
    ca.tick_labels.font.color.rgb = TEXT
    ca.format.line.color.rgb = RGBColor(0xC9, 0xD2, 0xD6)
    ca.has_major_gridlines = False


def labels(plot, size=12, color=TEXT, pos=XL_LABEL_POSITION.OUTSIDE_END):
    plot.has_data_labels = True
    dl = plot.data_labels
    dl.number_format = '0"%"'
    dl.number_format_is_linked = False
    dl.font.size = Pt(size)
    dl.font.bold = True
    dl.font.color.rgb = color
    dl.font.name = FONT
    if pos is not None:
        dl.position = pos


def bar_chart(slide, x, y, w, h, cats, vals, colors, title, horizontal=True):
    cd = CategoryChartData()
    cd.categories = cats
    cd.add_series("Recall", vals)
    kind = XL_CHART_TYPE.BAR_CLUSTERED if horizontal else XL_CHART_TYPE.COLUMN_CLUSTERED
    gf = slide.shapes.add_chart(kind, Inches(x), Inches(y), Inches(w), Inches(h), cd)
    ch = gf.chart
    style_chart(ch, title)
    plot = ch.plots[0]
    plot.gap_width = 55
    plot.vary_by_categories = False
    s = plot.series[0]
    for i, c in enumerate(colors):
        pt = s.points[i]
        pt.format.fill.solid()
        pt.format.fill.fore_color.rgb = c
    labels(plot)
    if horizontal:
        ch.value_axis.maximum_scale = 112
        ch.category_axis.reverse_order = True
        ch.value_axis.has_major_gridlines = False
        ch.value_axis.visible = False
    return ch


def notes(slide, t):
    slide.notes_slide.notes_text_frame.text = t


# ================= 1. Title =================
s = prs.slides.add_slide(BLANK)
bg(s, DARK)
pic, pw, ph = picture(s, IMG / "ui_full.png", 7.3, 1.35, w=7.6, border=False, name="Tool screenshot")
text(s, M, 1.55, 6.4, 0.4, "CAIS 2026 PAPER · REPRODUCTION & EXTENSION", size=13, color=TEAL, bold=True)
text(s, M, 2.05, 6.4, 2.6, "Retrieval-Augmented LLMs for Security Incident Analysis",
     size=40, color=WHITE, bold=True, name="Title")
text(s, M, 4.75, 6.2, 0.5, "Zhenting Wan", size=22, color=WHITE, bold=True, name="Presenter")
text(s, M, 5.25, 6.2, 0.8,
     "Hybrid retrieval, a model comparison, and an incident diagnosis chatbot built on the paper's pipeline",
     size=15, color=LIGHT_ON_DARK)
notes(s, "Title. Project: reproduce the CAIS 2026 paper on retrieval-augmented LLMs for incident analysis, "
         "improve its retrieval, and turn it into a usable diagnosis tool.")

# ================= 2. Agenda =================
s = prs.slides.add_slide(BLANK)
bg(s, WHITE)
header(s, "Overview", "From research paper to working tool")
text(s, M, 1.6, 11.5, 0.8,
     "A SOC analyst has to turn thousands of log events into concrete answers: which host is infected, "
     "which domain delivered the malware, which IP is the C2 server?", size=17, color=MUTED)
parts = [
    ("1", "The original paper", "RAG pipeline over Security Onion logs; 8 LLMs on 17 malware scenarios", TEAL, TEAL_SOFT),
    ("2", "Hybrid search + results", "BM25 keyword + vector retrieval; Llama vs ChatGPT vs Claude; effect of k", ORANGE, ORANGE_SOFT),
    ("3", "The diagnosis tool", "Windows chatbot with verified answers, evidence viewer, security level and remediation", DARK, CARD),
]
cw, gap = 3.85, 0.3
for i, (n, t, d, c, soft) in enumerate(parts):
    x = M + i * (cw + gap)
    box(s, x, 2.85, cw, 3.6, fill=soft, name=f"Part {n} card")
    badge(s, x + 0.35, 3.2, n, fill=c, d=0.7, size=22)
    text(s, x + 0.35, 4.15, cw - 0.7, 0.5, t, size=21, color=DARK, bold=True)
    text(s, x + 0.35, 4.75, cw - 0.7, 1.5, d, size=15, color=TEXT)
footer(s, 2)
notes(s, "Three parts: the paper, our hybrid retrieval with the model and k comparisons, and the tool.")

# ================= 3. Paper: approach =================
s = prs.slides.add_slide(BLANK)
bg(s, WHITE)
header(s, "Part 1 · Original paper", "The paper answers analyst questions with RAG over logs")
steps = [
    ("Security logs", "Zeek, Suricata, Kerberos, TLS certificates in Security Onion"),
    ("Log queries", "Elasticsearch aggregations exported as *_result.json"),
    ("Chunk + embed", "all-mpnet-base-v2 embeddings in a FAISS index"),
    ("Retrieve top-k", "k = 7 chunks most similar to the question"),
    ("LLM answer", "FINAL ANSWER plus the CITED CHUNKS it used"),
]
sw, sg = 2.1, 0.38
for i, (t, d) in enumerate(steps):
    x = M + i * (sw + sg)
    box(s, x, 1.85, sw, 2.35, fill=TEAL_SOFT if i < 4 else DARK, name=f"Step {i+1}")
    badge(s, x + 0.25, 2.07, str(i + 1), fill=TEAL if i < 4 else ORANGE, d=0.45, size=14)
    tc = DARK if i < 4 else WHITE
    text(s, x + 0.25, 2.65, sw - 0.45, 0.45, t, size=16, color=tc, bold=True)
    text(s, x + 0.25, 3.1, sw - 0.45, 1.05, d, size=13, color=tc if i == 4 else TEXT)
    if i < 4:
        a = box(s, x + sw + 0.07, 2.88, 0.24, 0.3, fill=GREY, shape=MSO_SHAPE.ISOSCELES_TRIANGLE)
        a.rotation = 90
# evaluation row
stats = [("17", "malware-traffic scenarios\n(fake_auth, qakbot, gozi …)"),
         ("129", "analyst questions with\nreference answers"),
         ("8", "LLMs: Claude, DeepSeek,\nGPT family, local Llama"),
         ("Recall", "share of reference indicators\n(IPs, domains, hosts) found")]
text(s, M, 4.6, 6, 0.4, "How it is evaluated", size=18, color=DARK, bold=True)
stw = (W - 2 * M - 3 * 0.3) / 4
for i, (big, small) in enumerate(stats):
    x = M + i * (stw + 0.3)
    text(s, x, 5.05, stw, 0.7, big, size=36, color=TEAL, bold=True)
    text(s, x, 5.8, stw, 0.8, small, size=13, color=MUTED)
footer(s, 3)
notes(s, "Pipeline: logs from Security Onion are summarised with Elasticsearch aggregation queries, chunked, "
         "embedded, and the top 7 chunks go to the LLM, which must give a final answer and cite chunks. "
         "Evaluated on 17 scenarios from malware-traffic-analysis, 129 questions, 8 LLMs, scored by recall.")

# ================= 4. Paper: results =================
s = prs.slides.add_slide(BLANK)
bg(s, WHITE)
header(s, "Part 1 · Original paper", "Claude and DeepSeek lead; RAG doubles what the LLM finds")
cats = ["Claude Sonnet 4", "DeepSeek V3", "Llama 3.1:70b (local)", "Cisco 8B (local)", "GPT-4o",
        "GPT-5.2", "GPT-4", "GPT-5-mini"]
vals = [94, 89, 81, 71, 69, 68, 67, 64]
cols = [C_CLAUDE, C_OTHER, C_LLAMA, C_LLAMA, C_GPT, C_GPT, C_GPT, C_GPT]
bar_chart(s, M - 0.1, 1.6, 7.4, 5.2, cats, vals, cols, "Average recall, 17 scenarios (paper, k = 7)")
callouts = [("94%", "best recall: Claude Sonnet 4", TEAL),
            ("100% vs 50%", "RAG vs raw logs, fake_auth (Claude): without retrieval only 4.3% of logs fit the context", ORANGE),
            ("15× cheaper", "DeepSeek V3 reaches 89% for $0.008 per analysis vs $0.12 for Claude", DARK)]
for i, (big, small, c) in enumerate(callouts):
    y = 1.75 + i * 1.65
    box(s, 8.0, y, 4.73, 1.45, fill=CARD)
    text(s, 8.3, y + 0.15, 4.2, 0.6, big, size=28, color=c, bold=True)
    text(s, 8.3, y + 0.75, 4.25, 0.65, small, size=13, color=TEXT)
text(s, 8.0, 6.62, 4.73, 0.4,
     "GPT bars may be understated: see slide 7 (our GPT-5.2 rerun: 89.7%).", size=11, color=MUTED)
footer(s, 4)
notes(s, "Paper Table 1, 3, 4, 5. Claude Sonnet 4 averages 94% recall, DeepSeek 89%, local Llama 70b 81%. "
         "GPT models sit around 64-69%. Without RAG the model only sees a few percent of the logs and recall halves.")

# ================= 5. Hybrid: method =================
s = prs.slides.add_slide(BLANK)
bg(s, WHITE)
header(s, "Part 2 · Hybrid search", "Exact indicators need keyword search, not just embeddings")
text(s, M, 1.7, 4.6, 0.4, "The problem", size=19, color=DARK, bold=True)
text(s, M, 2.15, 4.6, 2.4, [
    [("Indicators such as ", {}), ("10.1.17.215", {"mono": True, "color": ORANGE}), (" or ", {}),
     ("29842.ps1", {"mono": True, "color": ORANGE}), (" carry little meaning for an embedding model.", {})],
    "Pure vector search can rank the one chunk that contains them below generic chunks.",
], size=15, spacing=10)
text(s, M, 3.85, 4.6, 0.4, "Our fix", size=19, color=DARK, bold=True)
text(s, M, 4.3, 4.6, 2.0, [
    "Add BM25 keyword ranking with a security-aware tokenizer that keeps IPs, domains and file names whole.",
    "Merge both rankings with Reciprocal Rank Fusion; no score calibration needed.",
], size=15, spacing=10)
# diagram
dx = 5.7
box(s, dx, 3.35, 1.5, 0.9, fill=CARD, name="Query")
text(s, dx, 3.35, 1.5, 0.9, "Question", size=15, bold=True, color=DARK, align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
for j, (t, d, c, soft) in enumerate([
        ("BM25 keyword ranking", "tokens: 10.1.17.215 · 29842.ps1 · desktop-l8c5gsj", ORANGE, ORANGE_SOFT),
        ("Vector ranking (paper)", "all-mpnet-base-v2 + FAISS, importance boost", TEAL, TEAL_SOFT)]):
    y = 1.85 + j * 2.25
    box(s, dx + 1.95, y, 2.75, 1.65, fill=soft, line=c)
    text(s, dx + 2.15, y + 0.15, 2.4, 0.45, t, size=15, color=DARK, bold=True)
    text(s, dx + 2.15, y + 0.62, 2.4, 0.95, d, size=13, color=TEXT)
    a = box(s, dx + 1.58, y + 0.67, 0.26, 0.3, fill=GREY, shape=MSO_SHAPE.ISOSCELES_TRIANGLE)
    a.rotation = 90
    a = box(s, dx + 4.8, y + 0.67, 0.26, 0.3, fill=GREY, shape=MSO_SHAPE.ISOSCELES_TRIANGLE)
    a.rotation = 90
box(s, dx + 5.2, 1.85, 1.85, 4.05, fill=DARK, name="RRF")
text(s, dx + 5.35, 2.0, 1.6, 0.5, "RRF fusion", size=16, color=WHITE, bold=True)
text(s, dx + 5.35, 2.5, 1.6, 3.3, [
    [("score(d) =", {"color": LIGHT_ON_DARK})],
    [("1/(60+r_vec)", {"mono": True, "size": 12})],
    [("+ 1/(60+r_bm25)", {"mono": True, "size": 12})],
    [("→ top-k → LLM", {"bold": True, "color": WHITE})],
    [("No keyword hit = no BM25 vote", {"size": 12, "color": LIGHT_ON_DARK})],
], size=13, color=WHITE, spacing=8)
text(s, dx, 6.15, 7.05, 0.5, "\"Vector only\" mode stays identical to the paper's retriever, for a fair comparison.",
     size=13, color=MUTED)
footer(s, 5)
notes(s, "BM25 matches indicator strings literally. Reciprocal Rank Fusion combines the two ranked lists with "
         "1/(60+rank), so we do not have to calibrate cosine similarity against BM25 scores. Code: chatbot/retrieval.py.")

# ================= 6. Hybrid: example =================
s = prs.slides.add_slide(BLANK)
bg(s, WHITE)
header(s, "Part 2 · Hybrid search", "Example: hybrid search finds the downloaded PowerShell script")
box(s, M, 1.6, W - 2 * M, 0.7, fill=CARD)
text(s, M + 0.3, 1.6, W - 2 * M - 0.6, 0.7,
     [[("Question (fake_auth, Claude Sonnet 5.5):  ", {"bold": True, "color": DARK}),
       ("\"What PowerShell script file was downloaded by the infected host?\"", {"italic": True})]],
     size=16, anchor=MSO_ANCHOR.MIDDLE)
colw = (W - 2 * M - 0.4) / 2
for i, (lab, f, cap, c) in enumerate([
        ("Vector only (paper)", "ps_vector.png",
         "Retrieves a different file_downloads chunk; the file name never reaches the LLM.", MUTED),
        ("Hybrid (BM25 + vector)", "ps_hybrid.png",
         "BM25 keyword matching lifts the right file_downloads chunk into the top 7: 29842.ps1, verified in evidence.", TEAL)]):
    x = M + i * (colw + 0.4)
    badge(s, x, 2.6, "✗" if i == 0 else "✓", fill=ORANGE if i == 0 else TEAL, d=0.45, size=16)
    text(s, x + 0.6, 2.6, colw - 0.6, 0.45, lab, size=19, color=DARK, bold=True, anchor=MSO_ANCHOR.MIDDLE)
    picture(s, IMG / f, x, 3.25, w=colw)
    text(s, x, 5.65, colw, 0.8, cap, size=15, color=TEXT)
footer(s, 6)
notes(s, "Same model, same question, same k. Only the retriever changes. Vector search returns a file_downloads "
         "chunk without the script; hybrid ranks the chunk containing 29842.ps1 into the top 7.")

# ================= 7. Model comparison + hybrid effect =================
s = prs.slides.add_slide(BLANK)
bg(s, WHITE)
header(s, "Part 2 · Results", "Hybrid search helps the small model, not the strong ones")
bar_chart(s, M - 0.1, 1.55, 5.9, 4.3,
          ["Claude Sonnet 4", "Llama 3.1:70b", "Cisco 8B (Llama-based)", "GPT-4o (ChatGPT)", "GPT-5.2 (ChatGPT)"],
          [94, 81, 71, 69, 68], [C_CLAUDE, C_LLAMA, C_LLAMA, C_GPT, C_GPT],
          "Paper: Llama vs ChatGPT vs Claude (vector only)")
cd = CategoryChartData()
cd.categories = ["Llama 3.1:8b (local)", "GPT-5.2 (ChatGPT)", "Claude Sonnet 5.5"]
cd.add_series("Vector only (paper)", [60.5, 89.7, 93.4])
cd.add_series("Hybrid (ours)", [70.2, 89.4, 91.2])
ch = s.shapes.add_chart(XL_CHART_TYPE.COLUMN_CLUSTERED, Inches(6.65), Inches(1.55), Inches(6.2), Inches(4.3), cd).chart
style_chart(ch, "Our runs: vector vs hybrid, 17 scenarios, 129 questions", legend=True)
ch.plots[0].gap_width = 60
ch.plots[0].overlap = -10
for ser, c in zip(ch.plots[0].series, [GREY, DARK]):
    ser.format.fill.solid()
    ser.format.fill.fore_color.rgb = c
labels(ch.plots[0], size=13)
ch.plots[0].data_labels.number_format = '0.0"%"'
# legend chips for the paper chart
lx = M
for lab, c in [("Claude", C_CLAUDE), ("Llama", C_LLAMA), ("ChatGPT", C_GPT)]:
    box(s, lx, 6.08, 0.22, 0.22, fill=c, radius=0.2)
    text(s, lx + 0.32, 6.0, 1.6, 0.38, lab, size=13, color=TEXT, anchor=MSO_ANCHOR.MIDDLE)
    lx += 1.75
text(s, M, 6.45, 5.8, 0.4,
     "Our GPT-5.2 rerun scores much higher than the paper (89.7% vs 68%).",
     size=11, color=MUTED)
text(s, 6.75, 5.95, 6.0, 0.9, [
    [("Llama 3.1:8b: +9.7 points", {"bold": True, "color": ORANGE}),
     (", better in 11 of 17 scenarios, worse in 2.", {})],
    [("GPT-5.2 −0.3, Claude −2.2:", {"bold": True, "color": TEAL}),
     (" no gain; they already find the indicators.", {})],
], size=13, spacing=2)
footer(s, 7)
notes(s, "Left: paper averages with the original vector retriever. Right: our own runs through the chatbot API on all "
         "17 scenarios (129 questions), same prompt and k = 7, only the retriever changes. The free local 8B model gains "
         "4.4 points (59.4% to 63.8%), improving in 10 scenarios and dropping in 6, so the gain is real but noisy: the "
         "8B model's answers vary between runs. Claude Sonnet 5.5 stays at about 91-92%: a strong model already "
         "extracts the indicators from the vector chunks, so hybrid search matters most for small local models. "
         "GPT numbers are from the paper; we had no OpenAI key.")

# ================= 8. k values =================
s = prs.slides.add_slide(BLANK)
bg(s, WHITE)
header(s, "Part 2 · Results", "More context helps up to k = 7; hybrid helps most at small k")
cd = CategoryChartData()
cd.categories = ["k=1", "k=3", "k=5", "k=7", "k=14"]
cd.add_series("Claude Sonnet 4", [39, 72, 86, 94, 94])
cd.add_series("Llama 3.1:70b", [40, 68, 78, 81, 78])
cd.add_series("GPT-4o", [46, 59, 65, 69, 64])
ch = s.shapes.add_chart(XL_CHART_TYPE.LINE_MARKERS, Inches(M - 0.1), Inches(1.55), Inches(6.1), Inches(4.3), cd).chart
style_chart(ch, "LLM answer recall vs k (paper)", legend=True)
for ser, c in zip(ch.plots[0].series, [C_CLAUDE, C_LLAMA, C_GPT]):
    ser.format.line.color.rgb = c
    ser.format.line.width = Pt(2.75)
    ser.smooth = False
    ser.marker.style = XL_MARKER_STYLE.CIRCLE
    ser.marker.size = 8
    ser.marker.format.fill.solid()
    ser.marker.format.fill.fore_color.rgb = c
    ser.marker.format.line.color.rgb = c
cd = CategoryChartData()
cd.categories = ["k=3", "k=5", "k=7"]
cd.add_series("Vector only (paper)", [68.4, 82.8, 91.4])
cd.add_series("Hybrid (ours)", [73.0, 89.7, 92.5])
ch = s.shapes.add_chart(XL_CHART_TYPE.COLUMN_CLUSTERED, Inches(6.75), Inches(1.55), Inches(6.1), Inches(4.3), cd).chart
style_chart(ch, "Retrieval recall: indicators reaching top-k", legend=True)
ch.plots[0].gap_width = 70
ch.plots[0].overlap = -10
for ser, c in zip(ch.plots[0].series, [GREY, DARK]):
    ser.format.fill.solid()
    ser.format.fill.fore_color.rgb = c
labels(ch.plots[0], size=12)
ch.plots[0].data_labels.number_format = '0.0"%"'
text(s, M, 6.0, 6.0, 0.8, "Weaker models get worse at k = 14: more chunks add noise they cannot filter.",
     size=13, color=TEXT)
text(s, 6.85, 6.0, 5.9, 0.8, "174 reference indicators, 17 scenarios, no LLM. +6.9 points at k = 5; "
                            "no scenario gets worse at k = 7.", size=13, color=TEXT)
footer(s, 8)
notes(s, "Left: paper Table 3. Recall rises steeply to k=7 and flattens or drops at k=14. Right: our retrieval-only "
         "evaluation (chatbot/eval_retrieval.py): hybrid lifts recall by 4.6, 6.9 and 1.1 points at k=3, 5, 7. "
         "Hybrid at k=5 nearly matches vector at k=7, so a smaller prompt can be used.")

# ================= 9. Tool overview =================
s = prs.slides.add_slide(BLANK)
bg(s, WHITE)
header(s, "Part 3 · Diagnosis tool", "A local incident diagnosis chatbot on top of the pipeline")
pic, pw, ph = picture(s, IMG / "ui_full.png", M, 1.6, w=8.1)
feats = [("Chat (left)", "Ask in plain English; get the final answer with verified indicators"),
         ("Report (right)", "Per question: security level, remediation, full analysis, evidence"),
         ("Switchable", "Scenario, model (local Llama or Claude) and retrieval mode"),
         ("Runs on Windows", "FastAPI on 127.0.0.1, one .bat to start; API keys stay on the server")]
fx = M + 8.1 + 0.4
for i, (t, d) in enumerate(feats):
    y = 1.6 + i * 1.25
    badge(s, fx, y + 0.05, str(i + 1), fill=TEAL, d=0.45, size=14)
    text(s, fx + 0.6, y, W - M - fx - 0.6, 0.4, t, size=16, color=DARK, bold=True)
    text(s, fx + 0.6, y + 0.4, W - M - fx - 0.6, 0.8, d, size=13, color=TEXT)
footer(s, 9)
notes(s, "The tool: left pane is the chat, right pane the analysis report, newest first. It reuses the paper's "
         "analyzer and prompt; the backend is a small FastAPI server. Works with local Ollama models or Claude.")

# ================= 10. Verification + evidence =================
s = prs.slides.add_slide(BLANK)
bg(s, WHITE)
header(s, "Part 3 · Diagnosis tool", "Every answer can be checked against the raw evidence")
colw = 5.9
text(s, M, 1.6, colw, 0.4, "1  Automatic indicator check", size=18, color=DARK, bold=True)
pic, pw, ph = picture(s, IMG / "chat_answer.png", M, 2.1, w=colw)
legend = [("✓", "verified", TEAL), ("◐", "partly found", RGBColor(0xB7, 0x79, 0x1F)),
          ("✗", "not in evidence: possible hallucination", ORANGE)]
y = 2.1 + ph + 0.3
for i, (ic, lab, c) in enumerate(legend):
    badge(s, M, y + i * 0.5, ic, fill=c, d=0.36, size=12)
    text(s, M + 0.5, y + i * 0.5, colw - 0.5, 0.36, lab, size=14, color=TEXT, anchor=MSO_ANCHOR.MIDDLE)
x2 = M + colw + 0.55
text(s, x2, 1.6, W - M - x2, 0.4, "2  Click an evidence tag → raw chunk", size=18, color=DARK, bold=True)
pic, pw2, ph2 = picture(s, IMG / "evidence.png", x2, 2.1, w=W - M - x2)
text(s, x2, 2.1 + ph2 + 0.25, W - M - x2, 1.0,
     "IPs, domains, file names and timestamps in the answer are matched as whole tokens "
     "(10.1.17.21 ≠ 10.1.17.215) and highlighted in the chunk the model actually saw.",
     size=14, color=TEXT)
footer(s, 10)
notes(s, "Trust but verify. Each final-answer item is checked against the chunks that fit in the prompt. "
         "Found means the string is present, not that the interpretation is right. Chunks cut by the prompt limit are marked.")

# ================= 11. Severity + remediation =================
s = prs.slides.add_slide(BLANK)
bg(s, WHITE)
header(s, "Part 3 · Diagnosis tool", "A security level and remediation plan for each finding")
pic, pw, ph = picture(s, IMG / "assess.png", W - M - 5.9, 1.55, w=5.9)
lw = W - 2 * M - pw - 0.5
text(s, M, 1.6, lw, 0.4, "How the level is decided", size=18, color=DARK, bold=True)
levels = [("Critical", "active C2, credential theft, lateral movement", RGBColor(0xB4, 0x23, 0x18)),
          ("High", "confirmed malware infection on a host", RGBColor(0xD9, 0x48, 0x0F)),
          ("Medium", "likely malicious, not confirmed", RGBColor(0xB7, 0x79, 0x1F)),
          ("Low", "minor policy issue, weak indicator", RGBColor(0x2B, 0x7A, 0x4B)),
          ("Info", "nothing malicious or not enough data", RGBColor(0x5B, 0x6B, 0x80))]
for i, (lv, d, c) in enumerate(levels):
    y = 2.1 + i * 0.5
    b = box(s, M, y, 1.15, 0.36, fill=c, radius=0.2)
    text(s, M, y, 1.15, 0.36, lv, size=13, color=WHITE, bold=True, align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
    text(s, M + 1.3, y, lw - 1.3, 0.36, d, size=14, color=TEXT, anchor=MSO_ANCHOR.MIDDLE)
text(s, M, 4.75, lw, 1.9, [
    "A second LLM call reads the analysis against this rubric and returns the level, a rationale, "
    "and actions ranked by priority: Immediate, Short-term, Long-term.",
    [("Advisory only: not part of the paper's evaluation.", {"color": MUTED, "italic": True})],
], size=14, spacing=8)
footer(s, 11)
notes(s, "Example: the fake_auth infection is rated Critical because of C2 traffic. Remediation starts with isolating "
         "10.1.17.215 and blocking the domains and IPs. Small local models tend to over-rate severity.")

# ================= 12. Future work =================
s = prs.slides.add_slide(BLANK)
bg(s, DARK)
text(s, M, 0.42, 9, 0.3, "NEXT STEPS", size=12, color=TEAL, bold=True)
text(s, M, 0.72, W - 2 * M, 0.8, "Future work", size=32, color=WHITE, bold=True, name="Title")
fw = [("1", "Live log ingestion",
       "Connect the tool to a running Security Onion / Elasticsearch through the repo's log_extraction queries, "
       "so analysts question today's traffic instead of pre-exported scenarios."),
      ("2", "Conversational, incident-level analysis",
       "Follow-up questions with memory, multilingual embeddings for non-English questions, and a severity "
       "score computed from verified indicators instead of a single LLM opinion.")]
cw = (W - 2 * M - 0.4) / 2
for i, (n, t, d) in enumerate(fw):
    x = M + i * (cw + 0.4)
    box(s, x, 1.85, cw, 3.4, fill=RGBColor(0x17, 0x40, 0x4D))
    badge(s, x + 0.4, 2.2, n, fill=TEAL if i == 0 else ORANGE, d=0.7, size=22)
    text(s, x + 0.4, 3.1, cw - 0.8, 0.5, t, size=22, color=WHITE, bold=True)
    text(s, x + 0.4, 3.7, cw - 0.8, 1.5, d, size=15, color=LIGHT_ON_DARK)
text(s, M, 5.75, W - 2 * M, 0.7, "Thank you · Questions?", size=28, color=WHITE, bold=True, align=PP_ALIGN.CENTER)
footer(s, 12, dark=True)
notes(s, "Two directions: real-time data and a more conversational, incident-level assistant.")

# Full speaker script replaces the short notes
from speaker_script import SCRIPT, write_markdown  # noqa: E402
assert len(SCRIPT) == len(prs.slides), (len(SCRIPT), len(prs.slides))
for sl, (_, body) in zip(prs.slides, SCRIPT):
    notes(sl, body)
write_markdown(HERE / "speaker_script.md")

prs.core_properties.title = "Retrieval-Augmented LLMs for Security Incident Analysis"
prs.core_properties.author = "Zhenting Wan"
prs.save(OUT)
print("saved", OUT)
