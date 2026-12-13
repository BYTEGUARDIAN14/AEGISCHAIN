from __future__ import annotations
import json
import os
from typing import Dict, List, Optional
from .models import (
    PackageQuery,
    PackageRiskScore,
    RiskFactor,
    SBOMScoreRequest,
    SBOMScoreResponse,
)
from .typosquat import TyposquatDetector
from .confusion import DependencyConfusionDetector
from .static_analysis import ScriptStaticAnalyzer


class DependencyRiskEngine:
    def __init__(self, data_dir: Optional[str] = None):
        if not data_dir:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            data_dir = os.path.join(base_dir, "data")

        self.typosquat = TyposquatDetector(os.path.join(data_dir, "top_packages.json"))
        self.confusion = DependencyConfusionDetector()
        self.analyzer = ScriptStaticAnalyzer()

        # Load curated known malicious database & bundled OSV MAL-* snapshot
        self.known_malicious: Dict[str, Dict] = {}
        self.osv_malicious: Dict[str, Dict] = {}
        for filename, target_map in [
            ("known_malicious.json", self.known_malicious),
            ("osv_malicious_snapshot.json", self.osv_malicious),
        ]:
            path = os.path.join(data_dir, filename)
            if os.path.exists(path):
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    for item in data.get("malicious_packages", []):
                        key = f"{item['ecosystem'].lower()}:{item['name'].lower()}"
                        target_map[key] = item

    def lookup_known_malicious(self, pkg: PackageQuery) -> Optional[RiskFactor]:
        """Lookup package against curated known_malicious.json and bundled OSV MAL-* snapshot."""
        mal_key = f"{pkg.ecosystem.lower()}:{pkg.name.lower()}"
        entry = self.osv_malicious.get(mal_key) or self.known_malicious.get(mal_key)
        if not entry:
            return None
        return RiskFactor(
            category="known_malicious",
            name="osv_malicious_advisory",
            score_delta=100,
            severity="CRITICAL",
            evidence=f"Confirmed malicious package listed in security advisory {entry.get('advisory')}: {entry.get('reason')}",
            remediation="Remove dependency immediately and audit compromised environment",
        )

    def score_package(self, pkg: PackageQuery, include_known_malicious: bool = True) -> PackageRiskScore:
        factors: List[RiskFactor] = []
        is_malicious = False
        hard_gate = False
        ecosystem = pkg.ecosystem.lower()

        # 1. Known malicious OSV / advisory lookup (separate lookup signal, opt-outable for pure heuristic eval)
        if include_known_malicious:
            lookup_factor = self.lookup_known_malicious(pkg)
            if lookup_factor is not None:
                factors.append(lookup_factor)
                is_malicious = True
                hard_gate = True

        # 2. Typosquatting Analysis
        typo_factors = self.typosquat.analyze(pkg.name, ecosystem)
        factors.extend(typo_factors)
        for f in typo_factors:
            if f.name in ["separator_trick", "damerau_levenshtein_distance_1", "homoglyph_substitution"]:
                hard_gate = True

        # 3. Dependency Confusion Analysis
        confusion_factors = self.confusion.analyze(pkg.name, pkg.version, ecosystem)
        factors.extend(confusion_factors)

        # 4. Install-time Static Script Analysis
        script_factors = self.analyzer.analyze(pkg.scripts)
        factors.extend(script_factors)
        for f in script_factors:
            if "credential_exfiltration" in f.name or "reverse_shell" in f.name:
                is_malicious = True
                hard_gate = True

        # 5. Score aggregation with dampening
        raw_score = sum(f.score_delta for f in factors)
        computed_score = min(100, raw_score)

        if hard_gate:
            computed_score = max(computed_score, 85)
        if is_malicious:
            computed_score = 100

        # Determine qualitative risk level
        if computed_score >= 80:
            level = "CRITICAL"
        elif computed_score >= 50:
            level = "HIGH"
        elif computed_score >= 25:
            level = "MEDIUM"
        else:
            level = "LOW"

        return PackageRiskScore(
            name=pkg.name,
            ecosystem=pkg.ecosystem,
            version=pkg.version,
            score=computed_score,
            risk_level=level,
            is_malicious=is_malicious,
            hard_gate_triggered=hard_gate,
            factors=factors,
        )

    def score_sbom(self, request: SBOMScoreRequest) -> SBOMScoreResponse:
        evaluated: List[PackageRiskScore] = []
        flagged: List[PackageRiskScore] = []
        max_score = 0
        has_malicious = False

        for comp in request.components:
            score_res = self.score_package(comp)
            evaluated.append(score_res)

            if score_res.score > max_score:
                max_score = score_res.score

            if score_res.is_malicious:
                has_malicious = True

            if score_res.score >= request.risk_threshold or score_res.hard_gate_triggered:
                flagged.append(score_res)

        verdict = "allow"
        if has_malicious or max_score > request.risk_threshold:
            verdict = "deny"

        return SBOMScoreResponse(
            overall_risk_score=max_score,
            risk_threshold=request.risk_threshold,
            has_malicious_packages=has_malicious,
            verdict=verdict,
            component_count=len(request.components),
            flagged_packages_count=len(flagged),
            flagged_packages=flagged,
            evaluated_packages=evaluated,
        )
