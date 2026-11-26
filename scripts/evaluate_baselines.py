"""
Comprehensive evaluation & baseline benchmarking for the AI Security Alert Triage project.
Generates metrics JSON + 4 high-resolution (300 DPI) figures for Chapter 4.

Usage:  python scripts/evaluate_baselines.py

Outputs:
  results/metrics.json
  results/figures/fig_4_1_confusion_matrix.png
  results/figures/fig_4_2_baseline_comparison.png
  results/figures/fig_4_3_alert_reduction_threshold.png
  results/figures/fig_4_4_api_throughput.png
"""
import sys, os, json, time, warnings
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
warnings.filterwarnings("ignore")

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
from collections import Counter

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.cluster import KMeans, AgglomerativeClustering
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import (
    silhouette_score, davies_bouldin_score, adjusted_rand_score,
    normalized_mutual_info_score, accuracy_score,
    precision_recall_fscore_support, confusion_matrix,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

from app.engine.embedder import encode_texts
from app.engine.clustering import cluster_embeddings
from app.engine.classifier import classify_owasp, classify_owasp_batch, _get_owasp_embeddings

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_PATH = os.path.join(BASE_DIR, "data", "benchmark_alerts.json")
RESULTS_DIR = os.path.join(BASE_DIR, "results")
FIGURES_DIR = os.path.join(RESULTS_DIR, "figures")
os.makedirs(FIGURES_DIR, exist_ok=True)

plt.rcParams.update({
    "font.size": 14, "font.family": "serif",
    "axes.titlesize": 16, "axes.labelsize": 14,
    "xtick.labelsize": 11, "ytick.labelsize": 11,
    "figure.facecolor": "white",
})
PALETTE = sns.color_palette("muted", 10)


def save_fig(fig, name):
    path = os.path.join(FIGURES_DIR, name)
    fig.savefig(path, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print(f"    -> {path}")


def load_data():
    with open(DATA_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)
    alerts = data["alerts"]
    texts = [a["raw_text"] for a in alerts]
    gt_owasp = [a["owasp_category"] for a in alerts]
    gt_clusters = [a["ground_truth_cluster"] for a in alerts]
    cwe_ids = [a["cwe_id"] for a in alerts]
    return alerts, texts, gt_owasp, gt_clusters, cwe_ids


def evaluate_clustering(texts, gt_clusters, cwe_ids, embeddings):
    print("\n[Track A] Alert Deduplication & Clustering Benchmarks")
    le = LabelEncoder()
    gt_labels = le.fit_transform(gt_clusters)
    n_gt = len(set(gt_labels))
    results = {}

    print("  Baseline 1: Exact CWE-ID Dedup ...")
    t0 = time.perf_counter()
    cwe_le = LabelEncoder()
    b1_labels = cwe_le.fit_transform(cwe_ids)
    b1_time = (time.perf_counter() - t0) * 1000
    n_b1 = len(set(b1_labels))
    results["Exact CWE-ID Dedup"] = {
        "n_clusters": n_b1,
        "alert_reduction_pct": round((1 - n_b1 / len(texts)) * 100, 2),
        "silhouette": round(silhouette_score(embeddings, b1_labels, metric="cosine"), 4),
        "davies_bouldin": round(davies_bouldin_score(embeddings, b1_labels), 4),
        "ari": round(adjusted_rand_score(gt_labels, b1_labels), 4),
        "nmi": round(normalized_mutual_info_score(gt_labels, b1_labels), 4),
        "latency_ms_per_alert": round(b1_time / len(texts), 4),
    }

    print("  Baseline 2: TF-IDF + K-Means ...")
    t0 = time.perf_counter()
    tfidf = TfidfVectorizer(max_features=5000, stop_words="english")
    tfidf_vecs = tfidf.fit_transform(texts)
    km = KMeans(n_clusters=n_gt, random_state=42, n_init=5, max_iter=200)
    b2_labels = km.fit_predict(tfidf_vecs)
    b2_time = (time.perf_counter() - t0) * 1000
    tfidf_dense = tfidf_vecs.toarray()
    results["TF-IDF + K-Means"] = {
        "n_clusters": n_gt,
        "alert_reduction_pct": round((1 - n_gt / len(texts)) * 100, 2),
        "silhouette": round(silhouette_score(tfidf_dense, b2_labels, metric="cosine"), 4),
        "davies_bouldin": round(davies_bouldin_score(tfidf_dense, b2_labels), 4),
        "ari": round(adjusted_rand_score(gt_labels, b2_labels), 4),
        "nmi": round(normalized_mutual_info_score(gt_labels, b2_labels), 4),
        "latency_ms_per_alert": round(b2_time / len(texts), 4),
    }

    print("  Proposed: all-MiniLM-L6-v2 + Agglomerative ...")
    t0 = time.perf_counter()
    prop_labels, n_prop = cluster_embeddings(embeddings, distance_threshold=0.35)
    prop_time = (time.perf_counter() - t0) * 1000
    results["MiniLM + Agglomerative (Proposed)"] = {
        "n_clusters": n_prop,
        "alert_reduction_pct": round((1 - n_prop / len(texts)) * 100, 2),
        "silhouette": round(silhouette_score(embeddings, prop_labels, metric="cosine"), 4),
        "davies_bouldin": round(davies_bouldin_score(embeddings, prop_labels), 4),
        "ari": round(adjusted_rand_score(gt_labels, prop_labels), 4),
        "nmi": round(normalized_mutual_info_score(gt_labels, prop_labels), 4),
        "latency_ms_per_alert": round(prop_time / len(texts), 4),
    }

    for name, r in results.items():
        print(f"    {name}: ARI={r['ari']}, Sil={r['silhouette']}, Reduction={r['alert_reduction_pct']}%")
    return results


def evaluate_classification(texts, gt_owasp, embeddings):
    print("\n[Track B] OWASP Playbook Classification Benchmarks")
    le = LabelEncoder()
    y = le.fit_transform(gt_owasp)
    class_names = le.classes_
    X_train_idx, X_test_idx = train_test_split(
        np.arange(len(texts)), test_size=0.3, random_state=42, stratify=y)
    y_train, y_test = y[X_train_idx], y[X_test_idx]
    texts_train = [texts[i] for i in X_train_idx]
    texts_test = [texts[i] for i in X_test_idx]
    tfidf = TfidfVectorizer(max_features=5000, stop_words="english")
    X_tfidf_train = tfidf.fit_transform(texts_train)
    X_tfidf_test = tfidf.transform(texts_test)
    results = {}

    # Baseline 1: Keyword/Regex
    print("  Baseline 1: Keyword/Regex Heuristic ...")
    KEYWORD_MAP = {
        "sql injection": "A03:2021-Injection", "xss": "A03:2021-Injection",
        "cross-site scripting": "A03:2021-Injection", "command injection": "A03:2021-Injection",
        "injection": "A03:2021-Injection", "ldap injection": "A03:2021-Injection",
        "nosql injection": "A03:2021-Injection", "template injection": "A03:2021-Injection",
        "idor": "A01:2021-Broken Access Control", "path traversal": "A01:2021-Broken Access Control",
        "directory traversal": "A01:2021-Broken Access Control", "access control": "A01:2021-Broken Access Control",
        "privilege escalation": "A01:2021-Broken Access Control", "forced browsing": "A01:2021-Broken Access Control",
        "csrf": "A01:2021-Broken Access Control", "cors": "A01:2021-Broken Access Control",
        "authorization": "A01:2021-Broken Access Control",
        "md5": "A02:2021-Cryptographic Failures", "sha1": "A02:2021-Cryptographic Failures",
        "weak cipher": "A02:2021-Cryptographic Failures", "cleartext": "A02:2021-Cryptographic Failures",
        "hardcoded key": "A02:2021-Cryptographic Failures", "encryption": "A02:2021-Cryptographic Failures",
        "cve": "A06:2021-Vulnerable Components", "outdated": "A06:2021-Vulnerable Components",
        "dependency": "A06:2021-Vulnerable Components", "end-of-life": "A06:2021-Vulnerable Components",
        "supply chain": "A06:2021-Vulnerable Components", "log4j": "A06:2021-Vulnerable Components",
        "ssrf": "A10:2021-SSRF", "server-side request": "A10:2021-SSRF",
        "metadata endpoint": "A10:2021-SSRF", "internal network": "A10:2021-SSRF",
        "password": "A07:2021-Auth Failures", "session": "A07:2021-Auth Failures",
        "authentication": "A07:2021-Auth Failures", "credential": "A07:2021-Auth Failures",
        "brute force": "A07:2021-Auth Failures", "mfa": "A07:2021-Auth Failures",
        "deserialization": "A08:2021-Data Integrity Failures", "unsigned": "A08:2021-Data Integrity Failures",
        "ci/cd": "A08:2021-Data Integrity Failures", "integrity": "A08:2021-Data Integrity Failures",
        "logging": "A09:2021-Logging Failures", "audit": "A09:2021-Logging Failures",
        "log injection": "A09:2021-Logging Failures", "siem": "A09:2021-Logging Failures",
        "verbose error": "A05:2021-Security Misconfiguration", "debug mode": "A05:2021-Security Misconfiguration",
        "default credential": "A05:2021-Security Misconfiguration",
        "directory listing": "A05:2021-Security Misconfiguration",
        "security header": "A05:2021-Security Misconfiguration", "xxe": "A05:2021-Security Misconfiguration",
        "race condition": "A04:2021-Insecure Design", "business logic": "A04:2021-Insecure Design",
        "rate limit": "A04:2021-Insecure Design", "captcha": "A04:2021-Insecure Design",
    }
    def keyword_classify(text):
        lower = text.lower()
        for kw, cat in KEYWORD_MAP.items():
            if kw in lower:
                return cat
        return "A05:2021-Security Misconfiguration"
    b1_preds = [keyword_classify(t) for t in texts_test]
    b1_preds_enc = le.transform(b1_preds)
    p, r, f1, _ = precision_recall_fscore_support(y_test, b1_preds_enc, average="macro", zero_division=0)
    results["Keyword/Regex"] = {
        "accuracy": round(accuracy_score(y_test, b1_preds_enc)*100, 2),
        "macro_precision": round(p*100, 2), "macro_recall": round(r*100, 2),
        "macro_f1": round(f1*100, 2), "top3_hit_rate": None,
    }

    # Baseline 2: TF-IDF + LR
    print("  Baseline 2: TF-IDF + Logistic Regression ...")
    lr = LogisticRegression(max_iter=1000, random_state=42, C=1.0)
    lr.fit(X_tfidf_train, y_train)
    b2_preds = lr.predict(X_tfidf_test)
    p, r, f1, _ = precision_recall_fscore_support(y_test, b2_preds, average="macro", zero_division=0)
    lr_proba = lr.predict_proba(X_tfidf_test)
    top3_lr = np.argsort(lr_proba, axis=1)[:, -3:]
    lr_top3 = np.mean([y_test[i] in top3_lr[i] for i in range(len(y_test))])*100
    results["TF-IDF + Log. Regression"] = {
        "accuracy": round(accuracy_score(y_test, b2_preds)*100, 2),
        "macro_precision": round(p*100, 2), "macro_recall": round(r*100, 2),
        "macro_f1": round(f1*100, 2), "top3_hit_rate": round(lr_top3, 2),
    }

    # Baseline 3: TF-IDF + SVM
    print("  Baseline 3: TF-IDF + Linear SVM ...")
    svm = LinearSVC(max_iter=2000, random_state=42, C=1.0)
    svm.fit(X_tfidf_train, y_train)
    b3_preds = svm.predict(X_tfidf_test)
    p, r, f1, _ = precision_recall_fscore_support(y_test, b3_preds, average="macro", zero_division=0)
    svm_dec = svm.decision_function(X_tfidf_test)
    top3_svm = np.argsort(svm_dec, axis=1)[:, -3:]
    svm_top3 = np.mean([y_test[i] in top3_svm[i] for i in range(len(y_test))])*100
    results["TF-IDF + Linear SVM"] = {
        "accuracy": round(accuracy_score(y_test, b3_preds)*100, 2),
        "macro_precision": round(p*100, 2), "macro_recall": round(r*100, 2),
        "macro_f1": round(f1*100, 2), "top3_hit_rate": round(svm_top3, 2),
    }

    # Baseline 4: TF-IDF + GBM
    print("  Baseline 4: TF-IDF + GradientBoosting ...")
    gb = GradientBoostingClassifier(n_estimators=100, max_depth=5, random_state=42)
    gb.fit(X_tfidf_train.toarray(), y_train)
    b4_preds = gb.predict(X_tfidf_test.toarray())
    p, r, f1, _ = precision_recall_fscore_support(y_test, b4_preds, average="macro", zero_division=0)
    gb_proba = gb.predict_proba(X_tfidf_test.toarray())
    top3_gb = np.argsort(gb_proba, axis=1)[:, -3:]
    gb_top3 = np.mean([y_test[i] in top3_gb[i] for i in range(len(y_test))])*100
    results["TF-IDF + Gradient Boosting"] = {
        "accuracy": round(accuracy_score(y_test, b4_preds)*100, 2),
        "macro_precision": round(p*100, 2), "macro_recall": round(r*100, 2),
        "macro_f1": round(f1*100, 2), "top3_hit_rate": round(gb_top3, 2),
    }

    # Proposed: MiniLM Semantic
    print("  Proposed: all-MiniLM-L6-v2 Semantic Mapper ...")
    test_embeddings = embeddings[X_test_idx]
    owasp_results = classify_owasp_batch(test_embeddings)
    prop_preds = [r[0] for r in owasp_results]
    prop_preds_enc = le.transform(prop_preds)
    p, r, f1, _ = precision_recall_fscore_support(y_test, prop_preds_enc, average="macro", zero_division=0)
    keys, owasp_vecs = _get_owasp_embeddings()
    sims = test_embeddings @ owasp_vecs.T
    top3_indices = np.argsort(sims, axis=1)[:, -3:]
    key_to_idx = {k: i for i, k in enumerate(keys)}
    gt_test_owasp = [gt_owasp[i] for i in X_test_idx]
    top3_hit = np.mean([key_to_idx.get(gt_test_owasp[i], -1) in top3_indices[i]
                        for i in range(len(y_test))])*100
    results["MiniLM Semantic (Proposed)"] = {
        "accuracy": round(accuracy_score(y_test, prop_preds_enc)*100, 2),
        "macro_precision": round(p*100, 2), "macro_recall": round(r*100, 2),
        "macro_f1": round(f1*100, 2), "top3_hit_rate": round(top3_hit, 2),
    }

    for name, r in results.items():
        print(f"    {name}: Acc={r['accuracy']}%, F1={r['macro_f1']}%")

    cm = confusion_matrix(y_test, prop_preds_enc)
    short_names = [c.split("-")[0] for c in class_names]
    return results, cm, short_names, y_test, prop_preds_enc


def evaluate_ablation(alerts, gt_owasp, embeddings):
    print("\n[Track C] Ablation Study — Alert Serialization Formats")
    le = LabelEncoder()
    y = le.fit_transform(gt_owasp)
    variants = {}

    print("  Variant A: Title Only ...")
    texts_a = [a["raw_text"][:50] for a in alerts]
    emb_a = encode_texts(texts_a)
    preds_a = le.transform([r[0] for r in classify_owasp_batch(emb_a)])
    p, r, f1, _ = precision_recall_fscore_support(y, preds_a, average="macro", zero_division=0)
    variants["Title Only"] = {"accuracy": round(accuracy_score(y, preds_a)*100, 2), "macro_f1": round(f1*100, 2)}

    print("  Variant B: Full Raw Text ...")
    preds_b = le.transform([r[0] for r in classify_owasp_batch(embeddings)])
    p, r, f1, _ = precision_recall_fscore_support(y, preds_b, average="macro", zero_division=0)
    variants["Full Raw Text"] = {"accuracy": round(accuracy_score(y, preds_b)*100, 2), "macro_f1": round(f1*100, 2)}

    print("  Variant C: Structured Template (Proposed) ...")
    texts_c = [f"[{a['scanner_type']}] [{a['severity']}] {a['raw_text']} | CWE: {a['cwe_id']}" for a in alerts]
    emb_c = encode_texts(texts_c)
    preds_c = le.transform([r[0] for r in classify_owasp_batch(emb_c)])
    p, r, f1, _ = precision_recall_fscore_support(y, preds_c, average="macro", zero_division=0)
    variants["Structured Template (Proposed)"] = {"accuracy": round(accuracy_score(y, preds_c)*100, 2), "macro_f1": round(f1*100, 2)}

    for name, v in variants.items():
        print(f"    {name}: Acc={v['accuracy']}%, F1={v['macro_f1']}%")
    return variants


def evaluate_threshold_sweep(embeddings, gt_clusters):
    print("\n[Track D] Threshold Sensitivity Sweep")
    le = LabelEncoder()
    gt_labels = le.fit_transform(gt_clusters)
    thresholds = [round(0.05 + i*0.05, 2) for i in range(18)]
    sweep = []
    for t in thresholds:
        try:
            labels, n = cluster_embeddings(embeddings, distance_threshold=t)
            if n < 2 or n >= len(embeddings):
                continue
            sil = silhouette_score(embeddings, labels, metric="cosine")
            ari = adjusted_rand_score(gt_labels, labels)
            reduction = (1 - n/len(embeddings))*100
            sweep.append({"threshold": t, "similarity": round(1-t, 2), "n_clusters": n,
                          "reduction_pct": round(reduction, 2), "silhouette": round(sil, 4), "ari": round(ari, 4)})
            print(f"    tau={t:.2f}  clusters={n}  reduction={reduction:.1f}%  sil={sil:.3f}")
        except Exception:
            pass
    return sweep


def evaluate_throughput(texts):
    print("\n[Track E] API Throughput Benchmarks")
    batch_sizes = [10, 50, 100, 250, 500, 1000]
    results = []
    _ = encode_texts(texts[:2])  # warm up
    for bs in batch_sizes:
        batch = texts[:bs]
        t0 = time.perf_counter()
        emb = encode_texts(batch)
        labels, n = cluster_embeddings(emb, distance_threshold=0.35)
        elapsed = (time.perf_counter() - t0)*1000
        tput = bs/(elapsed/1000)
        results.append({"batch_size": bs, "latency_ms": round(elapsed, 1),
                        "throughput_alerts_per_sec": round(tput, 1), "ms_per_alert": round(elapsed/bs, 2)})
        print(f"    batch={bs}  latency={elapsed:.1f}ms  throughput={tput:.0f} alerts/sec")
    return results


def plot_confusion_matrix(cm, class_names):
    print("\n  Generating fig_4_1_confusion_matrix.png ...")
    fig, ax = plt.subplots(figsize=(10, 8))
    sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", xticklabels=class_names,
                yticklabels=class_names, ax=ax, cbar_kws={"shrink": 0.8})
    ax.set_xlabel("Predicted OWASP Category", fontsize=14)
    ax.set_ylabel("True OWASP Category", fontsize=14)
    ax.set_title("Confusion Matrix — Proposed Semantic Classifier\n(all-MiniLM-L6-v2)", fontsize=15)
    plt.xticks(rotation=45, ha="right"); plt.yticks(rotation=0)
    save_fig(fig, "fig_4_1_confusion_matrix.png")


def plot_baseline_comparison(cls_results):
    print("  Generating fig_4_2_baseline_comparison.png ...")
    models = list(cls_results.keys())
    metrics_list = ["accuracy", "macro_precision", "macro_recall", "macro_f1"]
    metric_labels = ["Accuracy", "Precision", "Recall", "Macro F1"]
    x = np.arange(len(models)); width = 0.18
    fig, ax = plt.subplots(figsize=(14, 7))
    for i, (m, ml) in enumerate(zip(metrics_list, metric_labels)):
        vals = [cls_results[model][m] for model in models]
        bars = ax.bar(x + i*width - 1.5*width, vals, width, label=ml, color=PALETTE[i])
        for bar, v in zip(bars, vals):
            ax.text(bar.get_x()+bar.get_width()/2, bar.get_height()+0.5, f"{v:.1f}",
                    ha="center", va="bottom", fontsize=8)
    ax.set_xlabel("Model"); ax.set_ylabel("Score (%)")
    ax.set_title("OWASP Classification — Baseline Comparison")
    ax.set_xticks(x)
    ax.set_xticklabels([m.replace(" (Proposed)", "\n(Proposed)") for m in models], rotation=15, ha="right", fontsize=10)
    ax.legend(loc="lower right"); ax.set_ylim(0, 110); ax.grid(axis="y", alpha=0.3)
    save_fig(fig, "fig_4_2_baseline_comparison.png")


def plot_threshold_curve(sweep):
    print("  Generating fig_4_3_alert_reduction_threshold.png ...")
    sims = [s["similarity"] for s in sweep]
    reductions = [s["reduction_pct"] for s in sweep]
    silhouettes = [s["silhouette"] for s in sweep]
    fig, ax1 = plt.subplots(figsize=(10, 6))
    ax1.plot(sims, reductions, "o-", color=PALETTE[0], linewidth=2, markersize=6, label="Alert Reduction (%)")
    ax1.set_xlabel("Cosine Similarity Threshold (τ)"); ax1.set_ylabel("Alert Reduction Ratio (%)", color=PALETTE[0])
    ax1.tick_params(axis="y", labelcolor=PALETTE[0])
    ax2 = ax1.twinx()
    ax2.plot(sims, silhouettes, "s--", color=PALETTE[1], linewidth=2, markersize=6, label="Silhouette Score")
    ax2.set_ylabel("Silhouette Score", color=PALETTE[1]); ax2.tick_params(axis="y", labelcolor=PALETTE[1])
    best_idx = np.argmax(silhouettes)
    ax2.axvline(x=sims[best_idx], color="gray", linestyle=":", alpha=0.7)
    ax2.annotate(f"Optimal τ={sims[best_idx]:.2f}", xy=(sims[best_idx], silhouettes[best_idx]),
                 xytext=(sims[best_idx]+0.05, silhouettes[best_idx]+0.02), fontsize=11,
                 arrowprops=dict(arrowstyle="->", color="gray"))
    l1, lb1 = ax1.get_legend_handles_labels(); l2, lb2 = ax2.get_legend_handles_labels()
    ax1.legend(l1+l2, lb1+lb2, loc="center right")
    ax1.set_title("Threshold Sensitivity — Alert Reduction vs. Cluster Quality"); ax1.grid(alpha=0.3)
    save_fig(fig, "fig_4_3_alert_reduction_threshold.png")


def plot_throughput(throughput):
    print("  Generating fig_4_4_api_throughput.png ...")
    batch_sizes = [t["batch_size"] for t in throughput]
    tputs = [t["throughput_alerts_per_sec"] for t in throughput]
    latencies = [t["ms_per_alert"] for t in throughput]
    fig, ax1 = plt.subplots(figsize=(10, 6)); x = np.arange(len(batch_sizes))
    ax1.bar(x, tputs, 0.5, color=PALETTE[2], alpha=0.8, label="Throughput (alerts/sec)")
    ax1.set_xlabel("Batch Size"); ax1.set_ylabel("Throughput (alerts/sec)", color=PALETTE[2])
    ax1.set_xticks(x); ax1.set_xticklabels(batch_sizes); ax1.tick_params(axis="y", labelcolor=PALETTE[2])
    ax2 = ax1.twinx()
    ax2.plot(x, latencies, "D-", color=PALETTE[3], linewidth=2, markersize=7, label="Latency (ms/alert)")
    ax2.set_ylabel("Latency (ms/alert)", color=PALETTE[3]); ax2.tick_params(axis="y", labelcolor=PALETTE[3])
    l1, lb1 = ax1.get_legend_handles_labels(); l2, lb2 = ax2.get_legend_handles_labels()
    ax1.legend(l1+l2, lb1+lb2, loc="upper left")
    ax1.set_title("Batch Ingestion — Throughput & Latency"); ax1.grid(axis="y", alpha=0.3)
    save_fig(fig, "fig_4_4_api_throughput.png")


def main():
    print("="*70)
    print("AI Security Alert Triage — Evaluation & Baseline Benchmarks")
    print("="*70)
    alerts, texts, gt_owasp, gt_clusters, cwe_ids = load_data()
    print(f"Loaded {len(alerts)} alerts from {DATA_PATH}")

    print("\nEncoding all alerts with all-MiniLM-L6-v2 ...")
    t0 = time.perf_counter()
    embeddings = encode_texts(texts)
    embed_time = time.perf_counter() - t0
    print(f"  Encoded {len(texts)} alerts in {embed_time:.2f}s ({embeddings.shape})")

    clustering_results = evaluate_clustering(texts, gt_clusters, cwe_ids, embeddings)
    cls_results, cm, class_names, y_test, y_pred = evaluate_classification(texts, gt_owasp, embeddings)
    ablation_results = evaluate_ablation(alerts, gt_owasp, embeddings)
    sweep_results = evaluate_threshold_sweep(embeddings, gt_clusters)
    throughput_results = evaluate_throughput(texts)

    print("\n[Figures] Generating 300-DPI plots ...")
    plot_confusion_matrix(cm, class_names)
    plot_baseline_comparison(cls_results)
    plot_threshold_curve(sweep_results)
    plot_throughput(throughput_results)

    all_metrics = {
        "clustering_benchmarks": clustering_results,
        "classification_benchmarks": cls_results,
        "ablation_study": ablation_results,
        "threshold_sweep": sweep_results,
        "throughput_benchmarks": throughput_results,
        "embedding_time_seconds": round(embed_time, 3),
        "total_alerts": len(alerts),
    }
    metrics_path = os.path.join(RESULTS_DIR, "metrics.json")
    with open(metrics_path, "w", encoding="utf-8") as f:
        json.dump(all_metrics, f, indent=2)
    print(f"\n  -> {metrics_path}")
    print("\n" + "="*70)
    print("EVALUATION COMPLETE")
    print("="*70)


if __name__ == "__main__":
    main()
