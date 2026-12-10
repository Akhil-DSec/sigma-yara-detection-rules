"""Generate docs/architecture.png with matplotlib (no external tools)."""

from __future__ import annotations

from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "architecture.png"

NAVY = "#1b2a4a"
TEAL = "#0e7c7b"
LIGHT = "#eef3f7"
MID = "#dbe7f0"
GOLD = "#c98a1b"


def box(ax, x, y, w, h, title, lines, face=LIGHT, edge=NAVY):
    ax.add_patch(FancyBboxPatch(
        (x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.04",
        facecolor=face, edgecolor=edge, linewidth=1.6,
    ))
    ax.text(x + w / 2, y + h - 0.28, title, ha="center", va="top",
            fontsize=11, fontweight="bold", color=NAVY)
    ax.text(x + w / 2, y + h - 0.72, "\n".join(lines), ha="center", va="top",
            fontsize=9, color="#24344d")


def arrow(ax, x1, y1, x2, y2, label=""):
    ax.add_patch(FancyArrowPatch(
        (x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=16,
        linewidth=1.6, color=TEAL, shrinkA=2, shrinkB=2,
    ))
    if label:
        ax.text((x1 + x2) / 2, (y1 + y2) / 2 + 0.18, label, ha="center",
                va="bottom", fontsize=8.5, color=TEAL, fontweight="bold")


def main() -> None:
    fig, ax = plt.subplots(figsize=(12, 7))
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 7)
    ax.axis("off")

    ax.text(6, 6.75, "Sigma & YARA Detection Rules — Validation Pipeline",
            ha="center", va="center", fontsize=14, fontweight="bold", color=NAVY)
    ax.text(6, 6.35, "Synthetic lab data only. Rules validated statically and against synthetic samples — not production logs.",
            ha="center", va="center", fontsize=9.5, color="#5a6b80")

    # ---- Sigma lane ----
    ax.text(0.2, 5.75, "SIGMA  →  SPL", ha="left", va="center",
            fontsize=11, fontweight="bold", color=TEAL)
    box(ax, 0.2, 4.15, 2.5, 1.35, "Sigma rules (7)",
        ["rules/sigma/*.yml", "detection + correlation", "MITRE ATT&CK tags"])
    box(ax, 4.85, 4.15, 2.5, 1.35, "pySigma + Splunk backend",
        ["pysigma 2.4.0", "pysigma-backend-splunk 3.1.0", "scripts/convert_sigma.py"])
    box(ax, 9.5, 4.15, 2.3, 1.35, "Splunk SPL (7)",
        ["rules/sigma-spl/*.spl", "bin + stats count/dc", "ready for saved searches"])
    arrow(ax, 2.7, 4.82, 4.85, 4.82)
    arrow(ax, 7.35, 4.82, 9.5, 4.82)

    # ---- YARA lane ----
    ax.text(0.2, 3.55, "YARA  →  SAMPLES", ha="left", va="center",
            fontsize=11, fontweight="bold", color=TEAL)
    box(ax, 0.2, 1.95, 2.5, 1.35, "YARA rules (4)",
        ["rules/yara/*.yar", "cred dump / webshell", "PowerShell / DNS tunnel"])
    box(ax, 4.85, 1.95, 2.5, 1.35, "yara-python 4.5.4",
        ["compile rules", "match against fixtures", "src/validate.py"])
    box(ax, 9.5, 1.95, 2.3, 1.35, "Synthetic fixtures (8)",
        ["4 malicious + 4 benign", "tests/fixtures/", "4 TP / 0 FP"])
    arrow(ax, 2.7, 2.62, 4.85, 2.62)
    arrow(ax, 7.35, 2.62, 9.5, 2.62)

    # ---- Validator bar ----
    ax.add_patch(FancyBboxPatch(
        (0.2, 0.25), 11.6, 1.15, boxstyle="round,pad=0.02,rounding_size=0.04",
        facecolor=MID, edgecolor=NAVY, linewidth=1.6,
    ))
    ax.text(6, 1.12, "python -m src.validate  —  one command validates it all",
            ha="center", va="center", fontsize=11, fontweight="bold", color=NAVY)
    ax.text(6, 0.62, "Sigma YAML (required fields, UUIDs, MITRE tags)  •  Sigma → SPL conversion  •  YARA compile + fixture matrix  •  24 pytest tests",
            ha="center", va="center", fontsize=9.5, color="#24344d")
    ax.text(6, 0.32, "", ha="center")

    fig.tight_layout()
    fig.savefig(OUT, dpi=150, bbox_inches="tight", facecolor="white")
    print(f"Wrote {OUT} ({OUT.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
