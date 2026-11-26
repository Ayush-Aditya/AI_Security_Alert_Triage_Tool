"""Generate dataset-profile figures used by the project report."""
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUMMARY_PATH = os.path.join(BASE_DIR, "data", "dataset_summary.json")
FIGURE_DIR = os.path.join(BASE_DIR, "results", "figures")
OUTPUT_PATH = os.path.join(FIGURE_DIR, "fig_3_4_dataset_composition.png")


def main():
    with open(SUMMARY_PATH, "r", encoding="utf-8") as summary_file:
        summary = json.load(summary_file)

    scanner = summary["scanner_type_distribution"]
    severity = summary["severity_distribution"]
    owasp = summary["owasp_category_distribution"]
    categories = sorted(owasp)
    labels = [category.split(":", 1)[0] for category in categories]
    counts = [owasp[category] for category in categories]

    fig, axes = plt.subplots(1, 3, figsize=(15, 5.8), constrained_layout=True)
    colors = ["#2E5D7B", "#548235", "#7F9DB9", "#A5B98A", "#C7D2DD"]

    scanner_labels = list(scanner)
    scanner_counts = [scanner[label] for label in scanner_labels]
    axes[0].bar(scanner_labels, scanner_counts, color=colors[:len(scanner_labels)])
    axes[0].set_title("Scanner Type")
    axes[0].set_ylabel("Alerts")
    axes[0].set_ylim(0, max(scanner_counts) * 1.2)

    severity_order = ["critical", "high", "medium", "low", "info"]
    severity_labels = [label.title() for label in severity_order]
    severity_counts = [severity[label] for label in severity_order]
    axes[1].bar(severity_labels, severity_counts, color=colors)
    axes[1].set_title("Severity")
    axes[1].tick_params(axis="x", rotation=25)
    axes[1].set_ylim(0, max(severity_counts) * 1.2)

    axes[2].barh(labels, counts, color="#2E5D7B")
    axes[2].invert_yaxis()
    axes[2].set_title("OWASP Top 10 Category")
    axes[2].set_xlabel("Alerts")
    axes[2].set_xlim(0, max(counts) * 1.2)

    for ax in axes:
        ax.spines[["top", "right"]].set_visible(False)
        ax.grid(axis="y", alpha=0.2)
        ax.set_axisbelow(True)

    fig.suptitle("Composition of the Synthetic Benchmark (N = 2,000)", fontsize=15)
    os.makedirs(FIGURE_DIR, exist_ok=True)
    fig.savefig(OUTPUT_PATH, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print(f"Saved {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
