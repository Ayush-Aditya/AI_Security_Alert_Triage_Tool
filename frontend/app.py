"""
AI Security Alert Triage — Streamlit Dashboard
================================================
Runs in two modes:
  • Standalone  – imports the engine modules directly (no backend needed)
  • API         – talks to the FastAPI backend at a configurable URL

Launch:  streamlit run frontend/app.py   (from the project root)
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from collections import Counter

import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

# ---------------------------------------------------------------------------
# Path setup — make project root importable
# ---------------------------------------------------------------------------
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# ---------------------------------------------------------------------------
# Page config (must be first Streamlit call)
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="AI Security Alert Triage",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# Custom CSS
# ---------------------------------------------------------------------------
st.markdown(
    """
    <style>
    /* KPI card styling */
    div[data-testid="stMetric"] {
        background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
        border: 1px solid #334155;
        border-radius: 12px;
        padding: 16px 20px;
        box-shadow: 0 4px 12px rgba(0,0,0,.25);
    }
    div[data-testid="stMetric"] label {
        color: #94a3b8 !important;
        font-size: 0.85rem !important;
    }
    div[data-testid="stMetric"] [data-testid="stMetricValue"] {
        color: #f1f5f9 !important;
        font-weight: 700 !important;
    }

    /* Sidebar title */
    section[data-testid="stSidebar"] h1 {
        color: #38bdf8;
    }

    /* Tab labels */
    button[data-baseweb="tab"] {
        font-weight: 600 !important;
    }

    /* Severity badges */
    .sev-critical { background:#dc2626; color:#fff; padding:2px 10px; border-radius:6px; font-weight:600; }
    .sev-high     { background:#f97316; color:#fff; padding:2px 10px; border-radius:6px; font-weight:600; }
    .sev-medium   { background:#eab308; color:#1e293b; padding:2px 10px; border-radius:6px; font-weight:600; }
    .sev-low      { background:#22c55e; color:#fff; padding:2px 10px; border-radius:6px; font-weight:600; }
    .sev-info     { background:#3b82f6; color:#fff; padding:2px 10px; border-radius:6px; font-weight:600; }
    </style>
    """,
    unsafe_allow_html=True,
)

# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------
with st.sidebar:
    st.markdown("# 🛡️ AI Alert Triage")
    st.caption("B.Tech Minor Project — NLP‑Powered Security Alert Deduplication")
    st.divider()

    mode = st.radio("**Execution Mode**", ["🔧 Standalone", "🌐 API"], index=0)
    is_api_mode = mode == "🌐 API"

    if is_api_mode:
        backend_url = st.text_input(
            "Backend URL",
            value="http://localhost:8000",
            help="FastAPI backend base URL",
        )
    else:
        backend_url = None

    st.divider()
    clustering_threshold = st.slider(
        "Clustering Distance Threshold",
        min_value=0.10,
        max_value=0.80,
        value=0.35,
        step=0.05,
        help="Lower → more clusters (tighter grouping). Default 0.35.",
    )

    st.divider()
    st.markdown(
        "**Tech Stack**\n"
        "- 🧠 all‑MiniLM‑L6‑v2\n"
        "- 🔗 Agglomerative Clustering\n"
        "- 🏷️ OWASP Top 10 Classifier\n"
        "- 📋 Automated Playbook Mapping"
    )

# ---------------------------------------------------------------------------
# Lazy‑loaded engine imports (Standalone mode)
# ---------------------------------------------------------------------------


@st.cache_resource(show_spinner="Loading NLP model …")
def _load_engine():
    """Return engine helpers — cached across reruns."""
    from app.engine.embedder import encode_texts
    from app.engine.clustering import cluster_embeddings, find_centroid_indices
    from app.engine.classifier import (
        classify_severity,
        classify_owasp_batch,
        OWASP_CATEGORIES,
        SEVERITY_SCORES,
    )
    from app.engine.playbooks import get_playbook, get_all_playbooks
    from scripts.seed_data import generate_alerts

    return {
        "encode_texts": encode_texts,
        "cluster_embeddings": cluster_embeddings,
        "find_centroid_indices": find_centroid_indices,
        "classify_severity": classify_severity,
        "classify_owasp_batch": classify_owasp_batch,
        "OWASP_CATEGORIES": OWASP_CATEGORIES,
        "SEVERITY_SCORES": SEVERITY_SCORES,
        "get_playbook": get_playbook,
        "get_all_playbooks": get_all_playbooks,
        "generate_alerts": generate_alerts,
    }


# ---------------------------------------------------------------------------
# Standalone triage pipeline (mirrors services/triage.py without DB)
# ---------------------------------------------------------------------------


def _run_standalone_pipeline(
    raw_alerts: list[dict],
    threshold: float,
) -> dict:
    """Run the full triage pipeline in‑process and return a results dict."""
    eng = _load_engine()
    t0 = time.perf_counter()

    texts = [a["raw_text"] for a in raw_alerts]
    sources = [a.get("source", "unknown") for a in raw_alerts]

    # 1 — Severity classification
    severities, sev_confs = [], []
    for t in texts:
        sev, conf = eng["classify_severity"](t)
        severities.append(sev)
        sev_confs.append(conf)

    # 2 — Embedding
    embeddings = eng["encode_texts"](texts)

    # 3 — Clustering
    labels, n_clusters = eng["cluster_embeddings"](embeddings, distance_threshold=threshold)

    # 4 — OWASP classification
    owasp_results = eng["classify_owasp_batch"](embeddings)

    # 5 — Centroids
    centroid_map = eng["find_centroid_indices"](embeddings, labels)

    elapsed = time.perf_counter() - t0

    # Build per‑alert records
    alert_records = []
    for i, text in enumerate(texts):
        alert_records.append(
            {
                "raw_text": text,
                "source": sources[i],
                "severity": severities[i],
                "severity_confidence": sev_confs[i],
                "owasp_category": owasp_results[i][0],
                "owasp_confidence": owasp_results[i][1],
                "cluster_id": int(labels[i]),
            }
        )

    # Build per‑cluster records
    cluster_records = []
    for label_val in sorted(set(labels)):
        mask = labels == label_val
        member_indices = np.where(mask)[0]
        centroid_idx = centroid_map[label_val]

        cluster_sevs = [severities[i] for i in member_indices]
        avg_sev = float(
            np.mean([eng["SEVERITY_SCORES"].get(s, 3.0) for s in cluster_sevs])
        )

        owasp_cats = [owasp_results[i][0] for i in member_indices]
        dominant_owasp = max(set(owasp_cats), key=owasp_cats.count)

        cluster_records.append(
            {
                "cluster_id": int(label_val),
                "label": f"cluster‑{label_val}",
                "centroid_text": texts[centroid_idx],
                "alert_count": int(mask.sum()),
                "owasp_category": dominant_owasp,
                "avg_severity_score": round(avg_sev, 2),
                "alerts": [alert_records[i] for i in member_indices],
            }
        )

    return {
        "total_ingested": len(texts),
        "clusters_formed": n_clusters,
        "duplicates_suppressed": len(texts) - n_clusters,
        "run_duration_s": round(elapsed, 3),
        "alerts": alert_records,
        "clusters": cluster_records,
    }


# ---------------------------------------------------------------------------
# API mode helpers
# ---------------------------------------------------------------------------


def _run_api_pipeline(raw_alerts: list[dict], url: str) -> dict | None:
    """POST alerts to the FastAPI backend and return the response."""
    try:
        import httpx

        payload = {"alerts": [{"raw_text": a["raw_text"], "source": a.get("source")} for a in raw_alerts]}
        resp = httpx.post(f"{url}/api/v1/alerts/ingest", json=payload, timeout=120)
        resp.raise_for_status()
        return resp.json()
    except Exception as exc:
        st.error(f"❌ API call failed: {exc}")
        return None


# ---------------------------------------------------------------------------
# Severity badge helper
# ---------------------------------------------------------------------------
_SEV_COLORS = {
    "critical": "#dc2626",
    "high": "#f97316",
    "medium": "#eab308",
    "low": "#22c55e",
    "info": "#3b82f6",
}


def _sev_badge(sev: str) -> str:
    css = f"sev-{sev}"
    return f'<span class="{css}">{sev.upper()}</span>'


# ---------------------------------------------------------------------------
# TABS
# ---------------------------------------------------------------------------

tab1, tab2, tab3 = st.tabs(
    ["📥  Batch Ingest & Compression", "🔍  Cluster Explorer & Playbooks", "📊  System Analytics"]
)

# ============================= TAB 1 =======================================
with tab1:
    st.header("Batch Ingest & Alert Compression")
    st.caption("Upload alerts or generate sample data, then run the NLP triage pipeline.")

    col_upload, col_gen = st.columns(2)

    with col_upload:
        st.subheader("📁 Upload Alerts")
        uploaded = st.file_uploader(
            "Upload a JSON or SARIF file",
            type=["json", "sarif"],
            help="Expected format: a JSON array or {\"alerts\": [...]} with objects containing a `raw_text` field.",
        )

    with col_gen:
        st.subheader("🧪 Generate Sample Alerts")
        num_alerts = st.slider("Number of alerts", 10, 1000, 200, step=10)
        gen_btn = st.button("⚡ Generate & Run Pipeline", type="primary", use_container_width=True)

    # --- process ----
    if gen_btn or uploaded:
        # Resolve raw alert list
        raw_alerts: list[dict] = []
        if uploaded:
            try:
                content = json.loads(uploaded.read())
                if isinstance(content, list):
                    raw_alerts = content
                elif isinstance(content, dict) and "alerts" in content:
                    raw_alerts = content["alerts"]
                elif isinstance(content, dict) and "runs" in content:
                    # minimal SARIF support
                    for run in content["runs"]:
                        for result in run.get("results", []):
                            raw_alerts.append(
                                {
                                    "raw_text": result.get("message", {}).get("text", str(result)),
                                    "source": run.get("tool", {}).get("driver", {}).get("name", "sarif"),
                                }
                            )
                else:
                    st.error("Unrecognised JSON structure — expected a list or `{\"alerts\": [...]}`")
                    st.stop()
            except json.JSONDecodeError:
                st.error("Invalid JSON file.")
                st.stop()
        else:
            eng = _load_engine()
            with st.spinner("Generating alerts …"):
                raw_alerts = eng["generate_alerts"](num_alerts)

        if not raw_alerts:
            st.warning("No alerts to process.")
            st.stop()

        # Run pipeline
        with st.spinner("Running NLP triage pipeline …"):
            if is_api_mode:
                result = _run_api_pipeline(raw_alerts, backend_url)
                if result is None:
                    st.stop()
                # API returns a slightly different shape; normalise
                # We still need per-alert severity for charts, so reconstruct
                alerts_list = result.get("alerts", [])
                clusters_list = result.get("clusters", [])
                total = result.get("total_ingested", len(raw_alerts))
                n_clusters = result.get("clusters_formed", 0)
                duration = result.get("run_duration_ms", 0) / 1000
            else:
                result = _run_standalone_pipeline(raw_alerts, clustering_threshold)
                alerts_list = result["alerts"]
                clusters_list = result["clusters"]
                total = result["total_ingested"]
                n_clusters = result["clusters_formed"]
                duration = result["run_duration_s"]

        # Store in session for other tabs
        st.session_state["triage_result"] = result
        st.session_state["alerts_list"] = alerts_list
        st.session_state["clusters_list"] = clusters_list

        # --- KPI Row ---
        st.divider()
        reduction = ((total - n_clusters) / total * 100) if total else 0
        k1, k2, k3, k4 = st.columns(4)
        k1.metric("📊 Raw Alerts", f"{total:,}")
        k2.metric("🎯 Unique Clusters", f"{n_clusters:,}")
        k3.metric("📉 Alert Fatigue Reduction", f"{reduction:.1f}%", delta=f"−{total - n_clusters} duplicates")
        k4.metric("⏱️ Processing Time", f"{duration:.2f} s")

        # --- Severity distribution chart ---
        st.divider()
        st.subheader("Severity Distribution")
        sev_counts = Counter(a["severity"] for a in alerts_list)
        order = ["critical", "high", "medium", "low", "info"]
        sev_df = pd.DataFrame(
            {"Severity": order, "Count": [sev_counts.get(s, 0) for s in order]}
        )
        fig_sev = px.bar(
            sev_df,
            x="Severity",
            y="Count",
            color="Severity",
            color_discrete_map=_SEV_COLORS,
            text_auto=True,
        )
        fig_sev.update_layout(
            plot_bgcolor="rgba(0,0,0,0)",
            paper_bgcolor="rgba(0,0,0,0)",
            font_color="#e2e8f0",
            showlegend=False,
            height=350,
            xaxis_title="",
            yaxis_title="Alert Count",
        )
        st.plotly_chart(fig_sev, use_container_width=True)

        # --- Alert table ---
        st.subheader("Alert Details")
        tbl = pd.DataFrame(alerts_list)
        display_cols = [c for c in ["raw_text", "source", "severity", "owasp_category", "cluster_id"] if c in tbl.columns]
        st.dataframe(
            tbl[display_cols],
            use_container_width=True,
            height=400,
            column_config={
                "raw_text": st.column_config.TextColumn("Alert Text", width="large"),
                "source": "Source",
                "severity": "Severity",
                "owasp_category": "OWASP Category",
                "cluster_id": "Cluster",
            },
        )

# ============================= TAB 2 =======================================
with tab2:
    st.header("Cluster Explorer & OWASP Playbooks")

    clusters_list = st.session_state.get("clusters_list", [])
    if not clusters_list:
        st.info("👈 Run the pipeline in **Tab 1** first to populate clusters.")
        st.stop()

    # Cluster selector
    cluster_options = {
        f"{c['label']}  —  {c['owasp_category']}  ({c['alert_count']} alerts)": idx
        for idx, c in enumerate(clusters_list)
    }
    selected_label = st.selectbox("Select a cluster", list(cluster_options.keys()))
    cluster = clusters_list[cluster_options[selected_label]]

    st.divider()

    # --- Cluster details ---
    det1, det2, det3 = st.columns([2, 1, 1])
    with det1:
        st.markdown(f"### {cluster['label']}")
        st.markdown(f"**OWASP Category:** `{cluster['owasp_category']}`")
    with det2:
        st.metric("Alerts in Cluster", cluster["alert_count"])
    with det3:
        avg = cluster.get("avg_severity_score", 0)
        sev_label = (
            "critical" if avg >= 4.5 else
            "high" if avg >= 3.5 else
            "medium" if avg >= 2.5 else
            "low" if avg >= 1.5 else
            "info"
        )
        st.markdown(f"**Severity:** {_sev_badge(sev_label)}", unsafe_allow_html=True)
        st.caption(f"Avg score: {avg:.2f}")

    st.markdown("**📌 Centroid Alert (most representative):**")
    st.code(cluster["centroid_text"], language=None)

    # --- Alerts in cluster ---
    st.subheader(f"Alerts ({cluster['alert_count']})")
    cluster_alerts = cluster.get("alerts", [])
    if cluster_alerts:
        ca_df = pd.DataFrame(cluster_alerts)
        display_cols = [c for c in ["raw_text", "source", "severity", "owasp_category"] if c in ca_df.columns]
        st.dataframe(ca_df[display_cols], use_container_width=True, height=300)
    else:
        # API mode may not embed alerts inside cluster — show filtered main list
        all_alerts = st.session_state.get("alerts_list", [])
        cid = cluster.get("cluster_id", cluster.get("id"))
        filtered = [a for a in all_alerts if a.get("cluster_id") == cid]
        if filtered:
            st.dataframe(pd.DataFrame(filtered), use_container_width=True, height=300)
        else:
            st.caption("Alert details not available in API mode without further queries.")

    # --- OWASP Playbook panel ---
    st.divider()
    st.subheader("📋 OWASP Remediation Playbook")

    eng = _load_engine()
    playbook = eng["get_playbook"](cluster["owasp_category"])

    if playbook:
        st.markdown(f"#### {playbook['title']}")
        st.markdown(f"_{playbook['description']}_")

        # Confidence bar
        owasp_confs = [
            a.get("owasp_confidence", 0)
            for a in cluster_alerts
            if a.get("owasp_confidence") is not None
        ]
        avg_conf = float(np.mean(owasp_confs)) if owasp_confs else 0.0
        st.markdown(f"**Classification Confidence:** {avg_conf:.1%}")
        st.progress(min(avg_conf, 1.0))

        with st.expander("🔧 Remediation Steps", expanded=True):
            for i, step in enumerate(playbook["steps"], 1):
                st.markdown(f"**{i}.** {step}")

        with st.expander("🔗 References"):
            for ref in playbook.get("references", []):
                st.markdown(f"- [{ref}]({ref})")
    else:
        st.warning(f"No playbook found for category: {cluster['owasp_category']}")

# ============================= TAB 3 =======================================
with tab3:
    st.header("System Analytics & Metrics")

    alerts_list = st.session_state.get("alerts_list", [])
    clusters_list = st.session_state.get("clusters_list", [])

    if not alerts_list:
        st.info("👈 Run the pipeline in **Tab 1** first to see analytics.")
        st.stop()

    # --- Row 1: Evaluation metrics if available ---
    metrics_path = PROJECT_ROOT / "results" / "metrics.json"
    if metrics_path.exists():
        st.subheader("📈 Evaluation Results")
        try:
            metrics_data = json.loads(metrics_path.read_text())
            m1, m2 = st.columns(2)
            with m1:
                st.markdown("**Baseline Comparison**")
                if isinstance(metrics_data, dict):
                    baseline_items = {
                        k: v
                        for k, v in metrics_data.items()
                        if not isinstance(v, (dict, list))
                    }
                    if baseline_items:
                        st.table(pd.DataFrame(baseline_items.items(), columns=["Metric", "Value"]))
            with m2:
                # Confusion matrix image
                cm_path = PROJECT_ROOT / "results" / "figures" / "confusion_matrix.png"
                if cm_path.exists():
                    st.markdown("**Confusion Matrix**")
                    st.image(str(cm_path), use_container_width=True)

            # Threshold curve
            curve_path = PROJECT_ROOT / "results" / "figures" / "threshold_curve.png"
            if curve_path.exists():
                st.markdown("**Alert Reduction Threshold Curve**")
                st.image(str(curve_path), use_container_width=True)
        except Exception as e:
            st.error(f"Could not load metrics: {e}")
    else:
        st.caption("ℹ️ No `results/metrics.json` found. Run the evaluation script to generate baseline metrics.")

    st.divider()

    # --- OWASP Category Distribution (Pie) ---
    col_pie, col_bar = st.columns(2)
    with col_pie:
        st.subheader("OWASP Category Distribution")
        owasp_counts = Counter(a["owasp_category"] for a in alerts_list)
        pie_df = pd.DataFrame(
            {"Category": list(owasp_counts.keys()), "Count": list(owasp_counts.values())}
        )
        fig_pie = px.pie(
            pie_df,
            values="Count",
            names="Category",
            hole=0.4,
            color_discrete_sequence=px.colors.qualitative.Set3,
        )
        fig_pie.update_layout(
            plot_bgcolor="rgba(0,0,0,0)",
            paper_bgcolor="rgba(0,0,0,0)",
            font_color="#e2e8f0",
            height=420,
            legend=dict(font=dict(size=10)),
        )
        fig_pie.update_traces(textposition="inside", textinfo="percent+label")
        st.plotly_chart(fig_pie, use_container_width=True)

    # --- Severity × OWASP stacked bar ---
    with col_bar:
        st.subheader("Severity × OWASP Category")
        cross = pd.DataFrame(alerts_list).groupby(["owasp_category", "severity"]).size().reset_index(name="count")
        fig_stack = px.bar(
            cross,
            x="owasp_category",
            y="count",
            color="severity",
            color_discrete_map=_SEV_COLORS,
            barmode="stack",
            text_auto=True,
        )
        fig_stack.update_layout(
            plot_bgcolor="rgba(0,0,0,0)",
            paper_bgcolor="rgba(0,0,0,0)",
            font_color="#e2e8f0",
            height=420,
            xaxis_title="",
            yaxis_title="Alerts",
            xaxis_tickangle=-35,
            legend_title_text="Severity",
        )
        st.plotly_chart(fig_stack, use_container_width=True)

    # --- Cluster size bar chart ---
    st.divider()
    st.subheader("Cluster Size Distribution")
    cl_df = pd.DataFrame(clusters_list)
    if "alert_count" in cl_df.columns:
        cl_df = cl_df.sort_values("alert_count", ascending=False)
        fig_cl = px.bar(
            cl_df,
            x="label",
            y="alert_count",
            color="owasp_category",
            text_auto=True,
            color_discrete_sequence=px.colors.qualitative.Pastel,
        )
        fig_cl.update_layout(
            plot_bgcolor="rgba(0,0,0,0)",
            paper_bgcolor="rgba(0,0,0,0)",
            font_color="#e2e8f0",
            height=380,
            xaxis_title="Cluster",
            yaxis_title="Alerts",
            xaxis_tickangle=-45,
        )
        st.plotly_chart(fig_cl, use_container_width=True)

    # --- System info panel ---
    st.divider()
    st.subheader("🖥️ System Information")
    si1, si2, si3, si4 = st.columns(4)
    si1.metric("Embedding Model", "MiniLM‑L6‑v2")
    si2.metric("Embedding Dim", "384")
    si3.metric("Distance Threshold", f"{clustering_threshold:.2f}")
    si4.metric("Clustering Method", "Agglomerative")

    with st.expander("ℹ️ About This Project"):
        st.markdown(
            """
            **AI Security Alert Triage Tool** — B.Tech Minor Project

            This system reduces **alert fatigue** for security engineers by:
            1. **Embedding** raw security alerts using `all-MiniLM-L6-v2` sentence transformers
            2. **Clustering** similar alerts via agglomerative clustering with cosine distance
            3. **Classifying** each alert to the OWASP Top 10 (2021) taxonomy
            4. **Mapping** clusters to remediation playbooks with actionable steps

            Built with FastAPI · Streamlit · Sentence‑Transformers · scikit‑learn
            """
        )
