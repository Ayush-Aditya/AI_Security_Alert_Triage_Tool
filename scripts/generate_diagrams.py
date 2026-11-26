"""
Generates professional computer-generated diagrams for the project report.
Outputs:
  - public_content/architecture_diagram.png
  - public_content/er_diagram.png
  - public_content/dfd_level1.png

Usage:  python scripts/generate_diagrams.py
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.patches import FancyBboxPatch

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(BASE_DIR, "public_content")
os.makedirs(OUT_DIR, exist_ok=True)

C_INPUT = "#3498db"; C_API = "#2ecc71"; C_NLP = "#9b59b6"; C_DB = "#e67e22"
C_OUTPUT = "#1abc9c"; C_TEXT = "#2c3e50"; C_WHITE = "#ffffff"; C_BORDER = "#7f8c8d"


def _box(ax, x, y, w, h, text, color, fontsize=10, bold=False, text_color="white"):
    box = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02",
                         facecolor=color, edgecolor=C_TEXT, linewidth=1.5)
    ax.add_patch(box)
    ax.text(x + w/2, y + h/2, text, ha="center", va="center",
            fontsize=fontsize, color=text_color, fontweight="bold" if bold else "normal",
            wrap=True, family="serif")


def _arrow(ax, start, end, label="", color=C_TEXT):
    ax.annotate("", xy=end, xytext=start,
                arrowprops=dict(arrowstyle="->", color=color, lw=1.8))
    if label:
        mx, my = (start[0]+end[0])/2, (start[1]+end[1])/2
        ax.text(mx, my+0.03, label, ha="center", va="bottom",
                fontsize=8, color=C_TEXT, style="italic", family="serif")


def generate_architecture():
    fig, ax = plt.subplots(figsize=(14, 9))
    ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")
    fig.patch.set_facecolor(C_WHITE)
    ax.text(0.5, 0.96, "System Architecture — AI Security Alert Triage Tool",
            ha="center", va="top", fontsize=16, fontweight="bold", color=C_TEXT, family="serif")

    # Input sources
    ax.text(0.15, 0.89, "Input Sources", ha="center", fontsize=11, fontweight="bold", color=C_INPUT, family="serif")
    _box(ax, 0.01, 0.78, 0.09, 0.07, "SAST\nScanners", C_INPUT, 8, True)
    _box(ax, 0.11, 0.78, 0.09, 0.07, "DAST\nScanners", C_INPUT, 8, True)
    _box(ax, 0.21, 0.78, 0.09, 0.07, "SCA\nScanners", C_INPUT, 8, True)
    ax.text(0.055, 0.76, "Semgrep, Bandit", ha="center", fontsize=6.5, color=C_BORDER, family="serif")
    ax.text(0.155, 0.76, "ZAP, Burp Suite", ha="center", fontsize=6.5, color=C_BORDER, family="serif")
    ax.text(0.255, 0.76, "Trivy, Snyk", ha="center", fontsize=6.5, color=C_BORDER, family="serif")

    # API layer
    ax.text(0.5, 0.89, "REST API Layer", ha="center", fontsize=11, fontweight="bold", color=C_API, family="serif")
    _box(ax, 0.35, 0.78, 0.30, 0.07,
         "FastAPI REST API  (v1)\nPOST /ingest  |  GET /clusters  |  GET /playbooks  |  GET /metrics",
         C_API, 8, True)
    _arrow(ax, (0.155, 0.85), (0.42, 0.85), "SARIF / JSON")

    # NLP Pipeline
    ax.text(0.5, 0.74, "NLP Processing Pipeline", ha="center", fontsize=11, fontweight="bold", color=C_NLP, family="serif")
    _box(ax, 0.05, 0.60, 0.18, 0.08, "Alert Validation\n& Parsing", "#8e44ad", 9, True)
    _box(ax, 0.26, 0.60, 0.18, 0.08, "Sentence Encoder\nall-MiniLM-L6-v2\n(384-dim)", "#8e44ad", 8, True)
    _box(ax, 0.47, 0.60, 0.18, 0.08, "Agglomerative\nClustering Engine\n(cosine distance)", "#8e44ad", 8, True)
    _box(ax, 0.68, 0.60, 0.18, 0.08, "OWASP Classifier\n& Severity Scorer", "#8e44ad", 8, True)
    _arrow(ax, (0.50, 0.78), (0.14, 0.68))
    _arrow(ax, (0.23, 0.64), (0.26, 0.64))
    _arrow(ax, (0.44, 0.64), (0.47, 0.64))
    _arrow(ax, (0.65, 0.64), (0.68, 0.64))

    # Matching layer
    _box(ax, 0.20, 0.44, 0.25, 0.08, "OWASP Playbook\nSemantic Matcher\n(Top-3 Retrieval)", "#2980b9", 9, True)
    _box(ax, 0.55, 0.44, 0.25, 0.08, "Cluster Retraining\n& Threshold Tuning\n(Silhouette Optimization)", "#2980b9", 8, True)
    _arrow(ax, (0.77, 0.60), (0.675, 0.52))
    _arrow(ax, (0.56, 0.60), (0.325, 0.52))

    # Database
    ax.text(0.5, 0.38, "Persistence Layer", ha="center", fontsize=11, fontweight="bold", color=C_DB, family="serif")
    _box(ax, 0.25, 0.25, 0.50, 0.08,
         "PostgreSQL 15  —  Alembic Migrations\nalerts  |  alert_clusters  |  remediation_playbooks  |  triage_runs",
         C_DB, 8, True)
    _arrow(ax, (0.325, 0.44), (0.42, 0.33))
    _arrow(ax, (0.675, 0.44), (0.58, 0.33))

    # Output
    ax.text(0.5, 0.20, "Output & Visualization", ha="center", fontsize=11, fontweight="bold", color=C_OUTPUT, family="serif")
    _box(ax, 0.10, 0.07, 0.22, 0.08, "Streamlit Dashboard\n(3-Tab Interactive UI)", C_OUTPUT, 9, True)
    _box(ax, 0.38, 0.07, 0.22, 0.08, "Swagger / OpenAPI\nInteractive Docs", C_OUTPUT, 9, True)
    _box(ax, 0.66, 0.07, 0.22, 0.08, "JSON REST API\nCI/CD Integration", C_OUTPUT, 9, True)
    _arrow(ax, (0.42, 0.25), (0.21, 0.15))
    _arrow(ax, (0.50, 0.25), (0.49, 0.15))
    _arrow(ax, (0.58, 0.25), (0.77, 0.15))

    # Docker boundary
    docker_box = FancyBboxPatch((0.02, 0.03), 0.96, 0.92, boxstyle="round,pad=0.01",
                                facecolor="none", edgecolor="#95a5a6", linewidth=2, linestyle="--")
    ax.add_patch(docker_box)
    ax.text(0.97, 0.03, "Docker Container", ha="right", va="bottom",
            fontsize=9, color="#95a5a6", style="italic", family="serif")

    path = os.path.join(OUT_DIR, "architecture_diagram.png")
    fig.savefig(path, dpi=300, bbox_inches="tight", facecolor=C_WHITE)
    plt.close(fig)
    print(f"  -> {path}  ({os.path.getsize(path):,} bytes)")


def _er_table(ax, x, y, title, fields, w=0.28, color="#2980b9"):
    row_h = 0.025; header_h = 0.035
    header = FancyBboxPatch((x, y - header_h), w, header_h, boxstyle="round,pad=0.005",
                            facecolor=color, edgecolor=C_TEXT, linewidth=1.5)
    ax.add_patch(header)
    ax.text(x + w/2, y - header_h/2, title, ha="center", va="center",
            fontsize=10, fontweight="bold", color="white", family="serif")
    body = FancyBboxPatch((x, y - header_h - len(fields)*row_h - 0.01), w,
                          len(fields)*row_h + 0.01, boxstyle="round,pad=0.005",
                          facecolor="#fafafa", edgecolor=C_TEXT, linewidth=1)
    ax.add_patch(body)
    for i, (fname, ftype, annot) in enumerate(fields):
        fy = y - header_h - (i + 0.5)*row_h - 0.005
        pfx = "PK " if "PK" in annot else "FK " if "FK" in annot else "   "
        ax.text(x + 0.01, fy, pfx + fname, ha="left", va="center",
                fontsize=7.5, color=C_TEXT, family="monospace")
        ax.text(x + w - 0.01, fy, ftype, ha="right", va="center",
                fontsize=7, color=C_BORDER, family="monospace")


def generate_er_diagram():
    fig, ax = plt.subplots(figsize=(14, 8))
    ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")
    fig.patch.set_facecolor(C_WHITE)
    ax.text(0.5, 0.97, "Entity-Relationship Diagram — PostgreSQL Schema",
            ha="center", va="top", fontsize=16, fontweight="bold", color=C_TEXT, family="serif")

    _er_table(ax, 0.02, 0.85, "alerts", [
        ("id", "UUID", "PK"), ("raw_text", "TEXT", ""), ("source", "VARCHAR(128)", ""),
        ("severity", "VARCHAR(16)", ""), ("owasp_category", "VARCHAR(64)", ""),
        ("is_false_positive", "BOOLEAN", ""), ("confidence_score", "FLOAT", ""),
        ("cluster_id", "UUID", "FK"), ("created_at", "TIMESTAMP", ""),
    ], color="#e74c3c")
    _er_table(ax, 0.37, 0.85, "alert_clusters", [
        ("id", "UUID", "PK"), ("label", "VARCHAR(256)", ""), ("centroid_text", "TEXT", ""),
        ("alert_count", "INTEGER", ""), ("owasp_category", "VARCHAR(64)", ""),
        ("avg_severity_score", "FLOAT", ""), ("created_at", "TIMESTAMP", ""),
        ("updated_at", "TIMESTAMP", ""),
    ], color="#2980b9")
    _er_table(ax, 0.37, 0.42, "remediation_playbooks", [
        ("id", "UUID", "PK"), ("owasp_category", "VARCHAR(64)", "UNIQUE"),
        ("title", "VARCHAR(256)", ""), ("description", "TEXT", ""),
        ("steps", "JSON", ""), ("references", "JSON", ""), ("created_at", "TIMESTAMP", ""),
    ], color="#27ae60")
    _er_table(ax, 0.70, 0.85, "triage_runs", [
        ("id", "UUID", "PK"), ("total_ingested", "INTEGER", ""),
        ("clusters_formed", "INTEGER", ""), ("duplicates_suppressed", "INTEGER", ""),
        ("false_positives_detected", "INTEGER", ""), ("run_duration_ms", "FLOAT", ""),
        ("created_at", "TIMESTAMP", ""),
    ], color="#8e44ad")

    ax.annotate("", xy=(0.37, 0.65), xytext=(0.30, 0.65),
                arrowprops=dict(arrowstyle="-|>", color=C_TEXT, lw=2))
    ax.text(0.335, 0.67, "N : 1", ha="center", fontsize=9, fontweight="bold", color=C_TEXT, family="serif")
    ax.text(0.335, 0.635, "cluster_id -> id", ha="center", fontsize=7, color=C_BORDER, style="italic", family="serif")
    ax.annotate("", xy=(0.51, 0.42), xytext=(0.51, 0.55),
                arrowprops=dict(arrowstyle="-|>", color=C_TEXT, lw=2, linestyle="dashed"))
    ax.text(0.53, 0.485, "1 : 1\n(logical)", ha="left", fontsize=8, color=C_BORDER, style="italic", family="serif")

    ax.text(0.72, 0.42, "Legend:", fontsize=10, fontweight="bold", color=C_TEXT, family="serif")
    ax.text(0.72, 0.39, "PK  Primary Key", fontsize=8, color=C_TEXT, family="serif")
    ax.text(0.72, 0.365, "FK  Foreign Key", fontsize=8, color=C_TEXT, family="serif")

    path = os.path.join(OUT_DIR, "er_diagram.png")
    fig.savefig(path, dpi=300, bbox_inches="tight", facecolor=C_WHITE)
    plt.close(fig)
    print(f"  -> {path}  ({os.path.getsize(path):,} bytes)")


def _dfd_entity(ax, x, y, w, h, text):
    box = FancyBboxPatch((x, y), w, h, boxstyle="square,pad=0.01",
                         facecolor="#34495e", edgecolor=C_TEXT, linewidth=2)
    ax.add_patch(box)
    ax.text(x + w/2, y + h/2, text, ha="center", va="center",
            fontsize=9, fontweight="bold", color="white", family="serif")


def _dfd_process(ax, x, y, r, text, pid):
    circle = plt.Circle((x, y), r, facecolor="#3498db", edgecolor=C_TEXT, linewidth=1.5)
    ax.add_patch(circle)
    ax.text(x, y + 0.01, text, ha="center", va="center",
            fontsize=7.5, fontweight="bold", color="white", family="serif")
    ax.text(x, y + r - 0.01, pid, ha="center", va="top",
            fontsize=7, color="#bdc3c7", family="serif")


def _dfd_store(ax, x, y, w, text, sid):
    h = 0.04
    ax.plot([x, x+w], [y+h, y+h], color=C_TEXT, lw=1.5)
    ax.plot([x, x+w], [y, y], color=C_TEXT, lw=1.5)
    ax.plot([x, x], [y, y+h], color=C_TEXT, lw=1.5)
    ax.fill_between([x, x+w], y, y+h, color="#ffeaa7", alpha=0.5)
    ax.text(x + 0.015, y + h/2, sid, ha="left", va="center",
            fontsize=7, fontweight="bold", color=C_TEXT, family="serif")
    ax.text(x + w/2 + 0.01, y + h/2, text, ha="center", va="center",
            fontsize=8, color=C_TEXT, family="serif")


def generate_dfd():
    fig, ax = plt.subplots(figsize=(14, 10))
    ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")
    fig.patch.set_facecolor(C_WHITE)
    ax.text(0.5, 0.97, "Level-1 Data Flow Diagram — AI Security Alert Triage",
            ha="center", va="top", fontsize=16, fontweight="bold", color=C_TEXT, family="serif")

    _dfd_entity(ax, 0.01, 0.80, 0.14, 0.08, "Security\nScanners\n(SAST/DAST/SCA)")
    _dfd_entity(ax, 0.85, 0.80, 0.14, 0.08, "Security\nAnalyst")

    _dfd_process(ax, 0.30, 0.82, 0.055, "Ingest &\nValidate\nAlerts", "P1")
    _dfd_process(ax, 0.50, 0.72, 0.055, "Generate\nSemantic\nEmbeddings", "P2")
    _dfd_process(ax, 0.70, 0.62, 0.055, "Cluster\nSimilar\nAlerts", "P3")
    _dfd_process(ax, 0.50, 0.48, 0.055, "Classify\nOWASP\nCategory", "P4")
    _dfd_process(ax, 0.25, 0.38, 0.055, "Map\nRemediation\nPlaybooks", "P5")
    _dfd_process(ax, 0.75, 0.38, 0.055, "Compute\nMetrics &\nAnalytics", "P6")

    _dfd_store(ax, 0.08, 0.55, 0.22, "Alert Database", "D1")
    _dfd_store(ax, 0.70, 0.46, 0.25, "Cluster Database", "D2")
    _dfd_store(ax, 0.08, 0.25, 0.22, "Playbook Repository", "D3")
    _dfd_store(ax, 0.60, 0.25, 0.25, "Triage Run Logs", "D4")

    _arrow(ax, (0.15, 0.84), (0.245, 0.84), "Raw Alerts\n(SARIF/JSON)")
    _arrow(ax, (0.355, 0.82), (0.445, 0.74), "Validated\nAlerts")
    _arrow(ax, (0.555, 0.72), (0.645, 0.64), "384-dim\nEmbeddings")
    _arrow(ax, (0.70, 0.565), (0.56, 0.50), "Cluster\nLabels")
    _arrow(ax, (0.445, 0.48), (0.305, 0.40), "OWASP\nCategory")
    _arrow(ax, (0.555, 0.46), (0.695, 0.40), "Classification\nResults")
    _arrow(ax, (0.26, 0.80), (0.19, 0.59), "Store Alerts")
    _arrow(ax, (0.72, 0.56), (0.82, 0.50), "Store\nClusters")
    _arrow(ax, (0.19, 0.38), (0.19, 0.29), "Lookup\nPlaybooks")
    _arrow(ax, (0.75, 0.325), (0.75, 0.29), "Log Runs")
    _arrow(ax, (0.305, 0.36), (0.86, 0.80), "Playbooks &\nRemediation")
    _arrow(ax, (0.805, 0.38), (0.90, 0.80), "Dashboard\nMetrics")
    _arrow(ax, (0.88, 0.80), (0.785, 0.435), "False-Positive\nFeedback")

    path = os.path.join(OUT_DIR, "dfd_level1.png")
    fig.savefig(path, dpi=300, bbox_inches="tight", facecolor=C_WHITE)
    plt.close(fig)
    print(f"  -> {path}  ({os.path.getsize(path):,} bytes)")


if __name__ == "__main__":
    print("Generating computer-generated diagrams ...")
    generate_architecture()
    generate_er_diagram()
    generate_dfd()
    print("Done.")
