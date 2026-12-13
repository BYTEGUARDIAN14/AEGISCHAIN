from __future__ import annotations
import json
import os
import sys
import time
import urllib.request
from typing import Dict, List

current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
if parent_dir not in sys.path:
    sys.path.insert(0, parent_dir)

from scorer.engine import DependencyRiskEngine
from scorer.models import PackageQuery

HEADERS = {
    "User-Agent": "AegisChain-Public-Advisory-Eval/1.0",
    "Accept": "application/vnd.github+json",
}


def fetch_json(url: str) -> object:
    req = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def build_independent_corpus() -> List[Dict]:
    samples: List[Dict] = []
    seen = set()

    # 1. Fetch public malware advisories from GitHub Advisory Database (npm & pip)
    for gh_eco, eco in [("npm", "npm"), ("pip", "pypi")]:
        url = f"https://api.github.com/advisories?type=malware&ecosystem={gh_eco}&per_page=30"
        advisories = fetch_json(url)
        for adv in advisories:  # type: ignore[attr-defined]
            ghsa_id = adv.get("ghsa_id", "")
            html_url = adv.get("html_url", "")
            for v in adv.get("vulnerabilities", []):
                pkg = v.get("package", {})
                name = pkg.get("name", "").strip()
                if not name:
                    continue
                key = f"{eco}:{name.lower()}"
                if key in seen:
                    continue
                seen.add(key)
                samples.append({
                    "name": name,
                    "ecosystem": eco,
                    "version": "1.0.0",
                    "label": "malicious",
                    "advisory_id": ghsa_id,
                    "source": html_url,
                })
                if len([s for s in samples if s["label"] == "malicious" and s["ecosystem"] == eco]) >= 20:
                    break

    # 2. Fetch real benign popular packages from PyPI & npm public feeds
    pypi_top = fetch_json("https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json")
    for row in pypi_top.get("rows", [])[:30]:  # type: ignore[union-attr]
        name = row.get("project", "").strip()
        key = f"pypi:{name.lower()}"
        if not name or key in seen:
            continue
        seen.add(key)
        samples.append({
            "name": name,
            "ecosystem": "pypi",
            "version": "latest",
            "label": "clean",
            "advisory_id": None,
            "source": "https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json",
        })
        if len([s for s in samples if s["label"] == "clean" and s["ecosystem"] == "pypi"]) >= 20:
            break

    npm_search = fetch_json("https://registry.npmjs.org/-/v1/search?text=popularity:1.0&size=30")
    for obj in npm_search.get("objects", []):  # type: ignore[union-attr]
        pkg = obj.get("package", {})
        name = pkg.get("name", "").strip()
        key = f"npm:{name.lower()}"
        if not name or key in seen:
            continue
        seen.add(key)
        samples.append({
            "name": name,
            "ecosystem": "npm",
            "version": pkg.get("version", "latest"),
            "label": "clean",
            "advisory_id": None,
            "source": f"https://registry.npmjs.org/{name}",
        })
        if len([s for s in samples if s["label"] == "clean" and s["ecosystem"] == "npm"]) >= 20:
            break

    return samples


def main() -> None:
    corpus = build_independent_corpus()
    corpus_path = os.path.join(current_dir, "public_advisory_corpus.json")
    with open(corpus_path, "w", encoding="utf-8") as f:
        json.dump(corpus, f, indent=2)

    engine = DependencyRiskEngine()
    tp = fp = tn = fn = 0
    results = []

    print("=========================================================================")
    print("  AEGISCHAIN INDEPENDENT PUBLIC ADVISORY CORPUS EVALUATION")
    print("=========================================================================")
    print(f"Samples Fetched: {len(corpus)} (GitHub Malware Advisories + PyPI/npm Registries)\n")

    for item in corpus:
        pkg = PackageQuery(
            name=item["name"],
            ecosystem=item["ecosystem"],
            version=item.get("version", "latest"),
        )
        score_res = engine.score_package(pkg)
        predicted_malicious = (score_res.score >= 65 or score_res.is_malicious or score_res.hard_gate_triggered)
        actual_malicious = (item["label"] == "malicious")

        if actual_malicious and predicted_malicious:
            tp += 1
            outcome = "TP"
        elif not actual_malicious and not predicted_malicious:
            tn += 1
            outcome = "TN"
        elif not actual_malicious and predicted_malicious:
            fp += 1
            outcome = "FP"
        else:
            fn += 1
            outcome = "FN"

        results.append({
            "name": item["name"],
            "ecosystem": item["ecosystem"],
            "label": item["label"],
            "advisory_id": item.get("advisory_id"),
            "source": item.get("source"),
            "score": score_res.score,
            "predicted": "malicious" if predicted_malicious else "clean",
            "factors": [f.name for f in score_res.factors],
            "outcome": outcome,
        })

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

    print(f"True Positives:  {tp}")
    print(f"True Negatives:  {tn}")
    print(f"False Positives: {fp}")
    print(f"False Negatives: {fn}")
    print(f"Precision:       {precision:.4f} ({precision*100:.2f}%)")
    print(f"Recall:          {recall:.4f} ({recall*100:.2f}%)")
    print(f"F1-Score:        {f1:.4f}")
    print("=========================================================================")

    bench_dir = os.path.join(os.path.dirname(parent_dir), "bench", "results")
    os.makedirs(bench_dir, exist_ok=True)
    out_path = os.path.join(bench_dir, "public-advisory-eval.json")
    report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "corpus_file": "risk-scorer/eval/public_advisory_corpus.json",
        "sources": [
            "https://api.github.com/advisories?type=malware&ecosystem=npm",
            "https://api.github.com/advisories?type=malware&ecosystem=pip",
            "https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json",
            "https://registry.npmjs.org/-/v1/search?text=popularity:1.0",
        ],
        "total_samples": len(corpus),
        "true_positives": tp,
        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "note": "Name/version-only evaluation without downloading malicious package tarballs/install scripts; highlights coverage limit of metadata-only heuristics on novel non-typosquat malware names.",
        "samples": results,
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"Saved: {out_path}")


if __name__ == "__main__":
    main()
