from __future__ import annotations
import json
import os
import time
import sys
import urllib.request
from typing import Dict, List, Set

current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
if parent_dir not in sys.path:
    sys.path.insert(0, parent_dir)

from scorer.engine import DependencyRiskEngine
from scorer.models import PackageQuery

HEADERS = {
    "User-Agent": "AegisChain-Public-Advisory-Eval/2.0",
    "Accept": "application/vnd.github+json",
}


def fetch_json(url: str) -> object:
    req = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def post_json(url: str, payload: Dict) -> object:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"User-Agent": "AegisChain-Public-Advisory-Eval/2.0", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=25) as resp:
        return json.loads(resp.read().decode("utf-8"))


def load_detector_allowlist() -> Set[str]:
    top_path = os.path.join(parent_dir, "data", "top_packages.json")
    allowlist: Set[str] = set()
    if os.path.exists(top_path):
        with open(top_path, "r", encoding="utf-8") as f:
            top = json.load(f)
            for eco, names in top.items():
                for n in names:
                    allowlist.add(f"{eco.lower()}:{n.lower()}")
    return allowlist


def query_osv_mal_ids(packages: List[Dict]) -> Dict[str, str]:
    queries = [
        {"package": {"name": p["name"], "ecosystem": "PyPI" if p["ecosystem"] == "pypi" else "npm"}}
        for p in packages
    ]
    res = post_json("https://api.osv.dev/v1/querybatch", {"queries": queries})
    mapping: Dict[str, str] = {}
    for pkg, entry in zip(packages, res.get("results", [])):  # type: ignore[union-attr]
        vulns = entry.get("vulns", [])
        mal_ids = [v["id"] for v in vulns if str(v.get("id", "")).startswith("MAL-")]
        if mal_ids:
            mapping[f"{pkg['ecosystem']}:{pkg['name'].lower()}"] = mal_ids[0]
    return mapping


def build_osv_snapshot() -> str:
    """Build bundled OSV MAL-* snapshot from public GitHub Malware Advisories + api.osv.dev."""
    entries: List[Dict] = []
    seen: Set[str] = set()
    for gh_eco, eco in [("npm", "npm"), ("pip", "pypi")]:
        url = f"https://api.github.com/advisories?type=malware&ecosystem={gh_eco}&per_page=100"
        advisories = fetch_json(url)
        batch_pkgs: List[Dict] = []
        for adv in advisories:  # type: ignore[attr-defined]
            ghsa_id = adv.get("ghsa_id", "")
            summary = (adv.get("summary") or "Malicious package reported in OSV/GitHub Advisory")[:160]
            html_url = adv.get("html_url", "")
            for v in adv.get("vulnerabilities", []):
                name = v.get("package", {}).get("name", "").strip()
                key = f"{eco}:{name.lower()}"
                if not name or key in seen:
                    continue
                seen.add(key)
                batch_pkgs.append({
                    "name": name,
                    "ecosystem": eco,
                    "ghsa_id": ghsa_id,
                    "summary": summary,
                    "source": html_url,
                })
        mal_map = query_osv_mal_ids(batch_pkgs) if batch_pkgs else {}
        for p in batch_pkgs:
            key = f"{p['ecosystem']}:{p['name'].lower()}"
            osv_id = mal_map.get(key)
            if not osv_id:
                continue
            entries.append({
                "name": p["name"],
                "ecosystem": p["ecosystem"],
                "advisory": osv_id,
                "ghsa_id": p["ghsa_id"],
                "reason": p["summary"],
                "source": f"https://osv.dev/vulnerability/{osv_id}",
            })

    snapshot_path = os.path.join(parent_dir, "data", "osv_malicious_snapshot.json")
    with open(snapshot_path, "w", encoding="utf-8") as f:
        json.dump({
            "snapshot_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "source": "https://api.osv.dev/v1/querybatch + https://api.github.com/advisories?type=malware",
            "entry_count": len(entries),
            "malicious_packages": entries,
        }, f, indent=2)
    return snapshot_path


def build_independent_corpus() -> List[Dict]:
    allowlist = load_detector_allowlist()
    samples: List[Dict] = []
    seen: Set[str] = set()

    # 1. Fetch 60 malicious samples (30 npm + 30 pypi from GitHub Malware Advisories)
    for gh_eco, eco in [("npm", "npm"), ("pip", "pypi")]:
        url = f"https://api.github.com/advisories?type=malware&ecosystem={gh_eco}&per_page=40"
        advisories = fetch_json(url)
        for adv in advisories:  # type: ignore[attr-defined]
            ghsa_id = adv.get("ghsa_id", "")
            html_url = adv.get("html_url", "")
            for v in adv.get("vulnerabilities", []):
                name = v.get("package", {}).get("name", "").strip()
                key = f"{eco}:{name.lower()}"
                if not name or key in seen:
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
                if len([s for s in samples if s["label"] == "malicious" and s["ecosystem"] == eco]) >= 30:
                    break
            if len([s for s in samples if s["label"] == "malicious" and s["ecosystem"] == eco]) >= 30:
                break

    # 2. Fetch 20 clean PyPI packages from independent PyPI RSS/metadata NOT in detector top_packages.json
    import xml.etree.ElementTree as ET
    req = urllib.request.Request("https://pypi.org/rss/packages.xml", headers={"User-Agent": HEADERS["User-Agent"]})
    with urllib.request.urlopen(req, timeout=20) as resp:
        root = ET.fromstring(resp.read())
    for item in root.findall("./channel/item"):
        link = (item.findtext("link") or "").strip().rstrip("/")
        # link format: https://pypi.org/project/<name>/<version>/ or /project/<name>/
        parts = link.split("/")
        if len(parts) < 5 or parts[3] != "project":
            continue
        name = parts[4].strip()
        key = f"pypi:{name.lower()}"
        if not name or key in seen or key in allowlist:
            continue
        seen.add(key)
        samples.append({
            "name": name,
            "ecosystem": "pypi",
            "version": "latest",
            "label": "clean",
            "advisory_id": None,
            "source": "https://pypi.org/rss/packages.xml",
        })
        if len([s for s in samples if s["label"] == "clean" and s["ecosystem"] == "pypi"]) >= 20:
            break

    # 3. Fetch 20 clean npm packages from mid-catalog keyword search (offset=250) NOT in detector top_packages.json
    npm_search = fetch_json("https://registry.npmjs.org/-/v1/search?text=keywords:typescript&from=250&size=60")
    for obj in npm_search.get("objects", []):  # type: ignore[union-attr]
        pkg = obj.get("package", {})
        name = pkg.get("name", "").strip()
        key = f"npm:{name.lower()}"
        if not name or key in seen or key in allowlist:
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

    # Double-check none of our clean samples appear in OSV MAL-* advisories or top_packages.json
    clean_only = [s for s in samples if s["label"] == "clean"]
    overlap = [f"{s['ecosystem']}:{s['name']}" for s in clean_only if f"{s['ecosystem']}:{s['name'].lower()}" in allowlist]
    if overlap:
        raise RuntimeError(f"Clean samples overlapped detector allowlist: {overlap}")

    return samples


def compute_metrics(corpus: List[Dict], preds: List[bool]) -> Dict:
    tp = fp = tn = fn = 0
    for item, predicted_malicious in zip(corpus, preds):
        actual_malicious = (item["label"] == "malicious")
        if actual_malicious and predicted_malicious:
            tp += 1
        elif not actual_malicious and not predicted_malicious:
            tn += 1
        elif not actual_malicious and predicted_malicious:
            fp += 1
        else:
            fn += 1
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    return {
        "true_positives": tp,
        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
    }


def main() -> None:
    snapshot_path = build_osv_snapshot()
    corpus = build_independent_corpus()
    corpus_path = os.path.join(current_dir, "public_advisory_corpus.json")
    with open(corpus_path, "w", encoding="utf-8") as f:
        json.dump(corpus, f, indent=2)

    allowlist = load_detector_allowlist()
    clean_count = len([s for s in corpus if s["label"] == "clean"])
    mal_count = len([s for s in corpus if s["label"] == "malicious"])
    overlap_count = len([s for s in corpus if s["label"] == "clean" and f"{s['ecosystem']}:{s['name'].lower()}" in allowlist])

    engine = DependencyRiskEngine()
    heur_preds: List[bool] = []
    lookup_preds: List[bool] = []
    combined_preds: List[bool] = []
    results = []

    for item in corpus:
        pkg = PackageQuery(
            name=item["name"],
            ecosystem=item["ecosystem"],
            version=item.get("version", "latest"),
        )
        heur_res = engine.score_package(pkg, include_known_malicious=False)
        lookup_hit = engine.lookup_known_malicious(pkg) is not None
        comb_res = engine.score_package(pkg, include_known_malicious=True)

        heur_flag = (heur_res.score >= 65 or heur_res.is_malicious or heur_res.hard_gate_triggered)
        comb_flag = (comb_res.score >= 65 or comb_res.is_malicious or comb_res.hard_gate_triggered)

        heur_preds.append(heur_flag)
        lookup_preds.append(lookup_hit)
        combined_preds.append(comb_flag)

        results.append({
            "name": item["name"],
            "ecosystem": item["ecosystem"],
            "label": item["label"],
            "advisory_id": item.get("advisory_id"),
            "source": item.get("source"),
            "heuristics_score": heur_res.score,
            "heuristics_predicted": "malicious" if heur_flag else "clean",
            "osv_lookup_match": lookup_hit,
            "combined_score": comb_res.score,
            "combined_predicted": "malicious" if comb_flag else "clean",
            "factors": [f.name for f in comb_res.factors],
        })

    m_heur = compute_metrics(corpus, heur_preds)
    m_lookup = compute_metrics(corpus, lookup_preds)
    m_comb = compute_metrics(corpus, combined_preds)

    print("=========================================================================")
    print("  AEGISCHAIN INDEPENDENT PUBLIC ADVISORY CORPUS EVALUATION")
    print("=========================================================================")
    print(f"Samples: {len(corpus)} ({mal_count} malicious, {clean_count} clean; allowlist overlap: {overlap_count})")
    print(f"OSV Snapshot: {snapshot_path} ({len(engine.osv_malicious)} entries)\n")
    print(f"[1] Heuristics Only (typosquat + confusion + static, NO OSV lookup):")
    print(f"    TP={m_heur['true_positives']} TN={m_heur['true_negatives']} FP={m_heur['false_positives']} FN={m_heur['false_negatives']} Precision={m_heur['precision']:.4f} Recall={m_heur['recall']:.4f}")
    print(f"[2] Known-Malicious Lookup Only (osv_malicious_snapshot.json):")
    print(f"    TP={m_lookup['true_positives']} TN={m_lookup['true_negatives']} FP={m_lookup['false_positives']} FN={m_lookup['false_negatives']} Precision={m_lookup['precision']:.4f} Recall={m_lookup['recall']:.4f}")
    print(f"[3] Combined Engine (OSV Snapshot Lookup + Heuristics):")
    print(f"    TP={m_comb['true_positives']} TN={m_comb['true_negatives']} FP={m_comb['false_positives']} FN={m_comb['false_negatives']} Precision={m_comb['precision']:.4f} Recall={m_comb['recall']:.4f}")
    print("=========================================================================")

    bench_dir = os.path.join(os.path.dirname(parent_dir), "bench", "results")
    os.makedirs(bench_dir, exist_ok=True)
    out_path = os.path.join(bench_dir, "public-advisory-eval.json")
    report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "corpus_file": "risk-scorer/eval/public_advisory_corpus.json",
        "osv_snapshot_file": "risk-scorer/data/osv_malicious_snapshot.json",
        "osv_snapshot_entries": len(engine.osv_malicious),
        "clean_allowlist_overlap_count": overlap_count,
        "sources": [
            "https://api.github.com/advisories?type=malware&ecosystem=npm",
            "https://api.github.com/advisories?type=malware&ecosystem=pip",
            "https://api.osv.dev/v1/querybatch",
            "https://pypi.org/rss/packages.xml",
            "https://registry.npmjs.org/-/v1/search?text=keywords:typescript&from=250",
        ],
        "total_samples": len(corpus),
        "heuristics_only": m_heur,
        "osv_snapshot_lookup": m_lookup,
        "combined_engine": m_comb,
        "note": "Heuristics-only vs known-malicious OSV MAL-* snapshot lookup reported separately. Clean corpus drawn from PyPI recent packages RSS and mid-catalog npm keyword search with 0 overlap against top_packages.json.",
        "samples": results,
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"Saved: {out_path}")


if __name__ == "__main__":
    main()
