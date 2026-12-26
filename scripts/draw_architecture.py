"""Draw docs/images/architecture.png: Drishti as built (Phase 9). The Phase I design stays in
docs/Project_Drishti_Architectural_Diagrams.pdf.

    backend\\.venv\\Scripts\\python.exe scripts\\draw_architecture.py   (needs matplotlib: evaluation/requirements.txt)
"""

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

OUT = Path(__file__).resolve().parents[1] / "docs" / "images" / "architecture.png"
BG, CARD, BORDER, LIME, SAGE, CORAL, TEXT, MUTED, MINT, AMBER = (
    "#0E1410", "#1A241E", "#2A3A30", "#C8FF3D", "#5E7A63", "#FF5A4E", "#D7E3D2", "#8FA393", "#5FE3B0", "#FFC24B")


def box(ax, x, y, w, h, title, lines, *, edge=BORDER, title_color=TEXT, fill=CARD, size=9.0):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=0.12", fc=fill, ec=edge, lw=1.2))
    ax.text(x + 0.15, y + h - 0.2, title, color=title_color, fontsize=size + 1.5, fontweight="bold", va="top")
    for i, line in enumerate(lines):
        ax.text(x + 0.15, y + h - 0.62 - i * 0.3, line, color=MUTED if line.startswith("  ") else TEXT, fontsize=size, va="top")


def arrow(ax, a, b, *, color=SAGE, text="", rad=0.0, tx=0.0, ty=0.12, style="-|>"):
    ax.add_patch(FancyArrowPatch(a, b, arrowstyle=style, mutation_scale=14, color=color, lw=1.6,
                                 connectionstyle=f"arc3,rad={rad}", shrinkA=2, shrinkB=2))
    if text:
        ax.text((a[0] + b[0]) / 2 + tx, (a[1] + b[1]) / 2 + ty, text, color=color, fontsize=8.5, ha="center", va="bottom")


def main() -> None:
    fig, ax = plt.subplots(figsize=(16, 9), dpi=150)
    fig.patch.set_facecolor(BG)
    ax.set_facecolor(BG)
    ax.set_xlim(0, 16)
    ax.set_ylim(0, 9)
    ax.axis("off")

    ax.text(0.3, 8.7, "PROJECT DRISHTI", color=LIME, fontsize=20, fontweight="bold", va="top")
    ax.text(4.55, 8.6, "architecture as built: SEE  >  UNDERSTAND  >  DECIDE  >  DEFEND", color=TEXT, fontsize=12, va="top")

    # Inputs and storage
    box(ax, 0.3, 5.55, 2.6, 2.45, "Logs", ["Recorded Sysmon", "  Splunk Attack Range:", "  6 attacks + normal", "  background", "Replayer: /replay/*"])
    box(ax, 0.3, 2.65, 2.6, 2.45, "PostgreSQL", ["logs, alerts,", "incidents, actions,", "approvals, audit log,", "graph checkpoints", "  (host history)"])

    # LangGraph frame
    ax.add_patch(FancyBboxPatch((3.3, 2.3), 12.4, 5.95, boxstyle="round,pad=0,rounding_size=0.2", fc="none", ec=SAGE, lw=1.0, ls=(0, (4, 3))))
    ax.text(3.5, 8.12, "LangGraph  (shared IncidentState, every step writes an audit entry)", color=SAGE, fontsize=9.5, va="top")

    box(ax, 3.6, 4.6, 2.8, 3.1, "Watcher", ["14 Sigma rules", "+ fallback checks", "Isolation Forest", "  (Tier 2 anomaly)", "groups hits per", "host + technique", "  then waits 10 s"],
        edge=LIME, title_color=LIME)
    box(ax, 6.9, 4.6, 2.9, 3.1, "Detective", ["MITRE ATT&CK RAG", "  ChromaDB, 706", "  techniques", "LLM (pluggable):", "  Ollama Llama 3.2 3B", "  or NVIDIA Nemotron", "JSON checked, 1 retry"],
        edge=LIME, title_color=LIME)
    box(ax, 10.3, 4.6, 2.9, 3.1, "Confidence Gate", ["4 signals: anomaly,", "  MITRE, LLM, history", "weights per detection", "missing signal shared", "disagreement > 0.5", "  -> person", "fail-safe on evidence"],
        edge=LIME, title_color=LIME)
    box(ax, 13.6, 5.65, 1.95, 2.05, "Bouncer", ["isolate host", "kill process", "block IP", "  simulated"], edge=CORAL, title_color=CORAL)
    box(ax, 13.6, 2.6, 1.95, 2.45, "Analyst", ["dashboard:", "approve,", "reject,", "escalate", "  (React)"], edge=AMBER, title_color=AMBER)
    box(ax, 10.3, 2.6, 2.9, 1.5, "Dismiss", ["benign and", "score < 0.40"], edge=BORDER, title_color=MUTED)

    # Flow
    arrow(ax, (2.9, 6.8), (3.6, 6.8), color=LIME)
    arrow(ax, (1.6, 5.55), (1.6, 5.1), color=SAGE, style="<|-|>")
    arrow(ax, (3.6, 5.0), (2.9, 4.2), color=SAGE, style="<|-|>")
    ax.text(3.05, 4.75, "history", color=SAGE, fontsize=8.5, ha="right", va="center")
    arrow(ax, (6.4, 6.6), (6.9, 6.6), color=LIME)
    arrow(ax, (8.0, 4.6), (5.0, 4.6), color=SAGE, rad=-0.45)
    ax.text(6.5, 3.75, "needs more context (max 2)", color=SAGE, fontsize=8.5, ha="center", va="top")
    arrow(ax, (9.8, 6.6), (10.3, 6.6), color=LIME)
    arrow(ax, (13.2, 6.7), (13.6, 6.7), color=CORAL)
    ax.text(13.4, 7.78, ">= 0.80 and malicious: auto", color=CORAL, fontsize=8.5, ha="center", va="bottom")
    arrow(ax, (13.2, 5.0), (13.6, 4.4), color=AMBER)
    ax.text(13.3, 4.35, "else: a person", color=AMBER, fontsize=8.5, ha="right", va="top")
    arrow(ax, (14.575, 5.05), (14.575, 5.65), color=AMBER, text="", style="-|>")
    ax.text(14.7, 5.3, "approve", color=AMBER, fontsize=8, va="center")
    arrow(ax, (11.75, 4.6), (11.75, 4.1), color=MUTED)

    # Footer: safety and settings
    ax.text(0.3, 1.75, "Safety", color=LIME, fontsize=11, fontweight="bold", va="top")
    ax.text(0.3, 1.38, "Mitigation is simulated by default. Real mode needs MITIGATION_MODE=real and a target that is not allowlisted, and has no "
            "firewall adapter yet,\nso every real action goes to a person. The gate acts alone only with all core evidence present "
            "(detection, MITRE match, valid verdict).", color=TEXT, fontsize=9.5, va="top")
    ax.text(0.3, 0.6, "Settings kept after the Phase 8 calibration: threshold 0.80, dismiss 0.40, weights 0.30 / 0.30 / 0.30 / 0.10 "
            "(Sigma high-level profile 0.20 / 0.40 / 0.30 / 0.10).  FastAPI REST + WebSocket stage events feed the dashboard.",
            color=MUTED, fontsize=9, va="top")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT, facecolor=BG, bbox_inches="tight", pad_inches=0.2)
    print(OUT)


if __name__ == "__main__":
    main()
