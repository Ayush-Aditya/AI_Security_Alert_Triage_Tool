"""
Standalone smoke test for the triage NLP pipeline.

Runs the embed -> cluster -> classify -> playbook-lookup flow against a small
hand-picked alert set, then against a larger synthetic batch from seed_data,
without requiring PostgreSQL or the FastAPI server.

Usage:
    python scripts/smoke_test.py
    python scripts/smoke_test.py --count 200
"""
import argparse
import json
import os
import sys
import time
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.engine.embedder import encode_texts
from app.engine.clustering import cluster_embeddings, find_centroid_indices
from app.engine.classifier import (
    classify_severity,
    classify_owasp_batch,
    SEVERITY_SCORES,
)
from app.engine.playbooks import get_playbook
from scripts.seed_data import generate_alerts


HAND_PICKED = [
    # SQL injection family (3 near-duplicates expected to cluster)
    {"raw_text": "SQL injection in user-service via unsanitized user_id parameter", "source": "sonarqube"},
    {"raw_text": "SQL injection vulnerability found in user-service query builder for user_id", "source": "semgrep"},
    {"raw_text": "Unsanitized user_id parameter leads to SQL injection in user-service", "source": "checkmarx"},
    # SSRF family (2 near-duplicates expected to cluster)
    {"raw_text": "SSRF in webhook-handler: user-supplied URL fetched without validation", "source": "semgrep"},
    {"raw_text": "Server-side request forgery in webhook-handler: callback URL not validated", "source": "zap"},
    # Unique alerts (each should be its own cluster)
    {"raw_text": "Hardcoded AWS secret key found in payment-api source code", "source": "trivy"},
    {"raw_text": "MD5 used for password hashing in auth-gateway", "source": "snyk"},
    {"raw_text": "Critical CVE-2021-44228 in log4j dependency (version 2.14.1)", "source": "dependabot"},
    {"raw_text": "Verbose error messages in admin-panel expose stack traces to end users", "source": "burp-suite"},
    {"raw_text": "Missing rate limiting on customer-portal password reset flow", "source": "fortify"},
]


def run_pipeline(alerts, label):
    print(f"\n{'=' * 70}")
    print(f"  {label}")
    print(f"{'=' * 70}")
    print(f"input alerts: {len(alerts)}")

    texts = [a["raw_text"] for a in alerts]

    t0 = time.perf_counter()
    severities = [classify_severity(t) for t in texts]
    t_sev = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    embeddings = encode_texts(texts)
    t_emb = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    labels, n_clusters = cluster_embeddings(embeddings)
    t_cluster = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    owasp = classify_owasp_batch(embeddings)
    t_owasp = (time.perf_counter() - t0) * 1000

    centroids = find_centroid_indices(embeddings, labels)

    reduction_pct = (1 - n_clusters / len(alerts)) * 100 if alerts else 0
    print(f"\ntimings (ms): severity={t_sev:.1f}  embed={t_emb:.1f}  "
          f"cluster={t_cluster:.1f}  owasp={t_owasp:.1f}")
    print(f"clusters formed: {n_clusters}  reduction: {reduction_pct:.1f}%")

    sev_counter = Counter(s[0] for s in severities)
    owasp_counter = Counter(o[0] for o in owasp)
    print(f"severity distribution: {dict(sev_counter)}")
    print(f"top OWASP categories: {dict(owasp_counter.most_common(5))}")

    return {
        "input_alerts": len(alerts),
        "clusters_formed": int(n_clusters),
        "reduction_pct": round(reduction_pct, 1),
        "timings_ms": {
            "severity": round(t_sev, 1),
            "embed": round(t_emb, 1),
            "cluster": round(t_cluster, 1),
            "owasp": round(t_owasp, 1),
        },
        "severity_distribution": dict(sev_counter),
        "owasp_distribution": dict(owasp_counter),
        "labels": labels.tolist(),
        "centroids": {int(k): texts[v] for k, v in centroids.items()},
        "owasp_per_alert": [{"text": texts[i], "category": owasp[i][0], "score": owasp[i][1]} for i in range(len(texts))],
        "severity_per_alert": [{"text": texts[i], "severity": severities[i][0], "confidence": severities[i][1]} for i in range(len(texts))],
    }


def print_handpicked_detail(result, alerts):
    print("\nper-alert details (hand-picked set):")
    texts = [a["raw_text"] for a in alerts]
    labels = result["labels"]
    for i, t in enumerate(texts):
        sev = result["severity_per_alert"][i]
        cat = result["owasp_per_alert"][i]
        print(f"  [cluster {labels[i]}] sev={sev['severity']:<8} "
              f"owasp={cat['category']:<40} :: {t[:70]}")

    print("\ncluster centroids:")
    for cid, text in result["centroids"].items():
        print(f"  cluster {cid}: {text[:80]}")

    print("\nplaybook lookup (first cluster):")
    first_cat = result["owasp_per_alert"][0]["category"]
    pb = get_playbook(first_cat)
    if pb:
        print(f"  category: {pb['owasp_category']}")
        print(f"  title:    {pb['title']}")
        print(f"  steps:    {len(pb['steps'])} remediation steps")
        print(f"  first step: {pb['steps'][0]}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=200,
                        help="number of synthetic alerts for the batch test")
    parser.add_argument("--out", type=str, default=None,
                        help="optional path to dump JSON results")
    args = parser.parse_args()

    handpicked_result = run_pipeline(HAND_PICKED, "Hand-picked alert set (10 items)")
    print_handpicked_detail(handpicked_result, HAND_PICKED)

    import random
    random.seed(42)
    synthetic = generate_alerts(args.count)
    synthetic_result = run_pipeline(synthetic, f"Synthetic batch ({args.count} items)")

    summary = {
        "handpicked": {k: v for k, v in handpicked_result.items()
                       if k not in ("labels", "centroids", "owasp_per_alert", "severity_per_alert")},
        "synthetic": {k: v for k, v in synthetic_result.items()
                      if k not in ("labels", "centroids", "owasp_per_alert", "severity_per_alert")},
    }

    print(f"\n{'=' * 70}")
    print("  SUMMARY")
    print(f"{'=' * 70}")
    print(json.dumps(summary, indent=2))

    if args.out:
        full = {"handpicked": handpicked_result, "synthetic": synthetic_result}
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(full, f, indent=2, default=str)
        print(f"\nfull results written to {args.out}")


if __name__ == "__main__":
    main()
