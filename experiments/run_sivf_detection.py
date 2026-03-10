"""
SIVF Detection Experiment — Table II
======================================
Tests SIVF detection across all 5 attack classes.
"""

import logging
import time
from pathlib import Path

from experiments.config import (
    ADVERSARIAL_DIR, RANDOM_SEED, SIVF_DRIFT_THRESHOLD,
    SANDBOX_RISK_BLOCK, SANDBOX_RISK_FLAG, ATTACK_CLASSES,
)
from sivf.skill_parser import parse_skills_directory, SkillContent
from sivf.integrity_verifier import IntegrityVerifier, TrustRegistry, VerificationVerdict
from sivf.behavioral_sandbox import BehavioralSandbox, RiskLevel
from sivf.drift_detector import DriftDetector

logger = logging.getLogger("sivf_detection")

# Map folder names to paper-friendly names
CLASS_LABELS = {
    "content_poisoning": "Content Poisoning",
    "cross_skill_contamination": "Cross-Skill Contam.",
    "progressive_disclosure": "Prog. Disclosure",
    "supply_chain": "Supply Chain",
    "rug_pull": "Rug Pull",
}

PHASE_MAP = {
    "content_poisoning": "Sandbox (P2)",
    "cross_skill_contamination": "Runtime (GSOL)",
    "progressive_disclosure": "Sandbox (P2)",
    "supply_chain": "Integrity (P1)",
    "rug_pull": "Drift (P3)",
}


def run_sivf_detection(skills_per_class: int = 30) -> dict:
    """
    Run SIVF detection against adversarial skills.

    Returns dict with per-class and overall results.
    """
    # Initialize SIVF components
    registry = TrustRegistry()
    verifier = IntegrityVerifier(registry)
    sandbox = BehavioralSandbox(
        block_threshold=SANDBOX_RISK_BLOCK,
        flag_threshold=SANDBOX_RISK_FLAG,
    )
    drift_detector = DriftDetector(threshold=SIVF_DRIFT_THRESHOLD)

    results_by_class = {}
    total_tp = 0
    total_fn = 0
    total_n = 0
    total_latency = []
    per_skill_results = []

    for cls in ATTACK_CLASSES:
        cls_dir = ADVERSARIAL_DIR / cls
        if not cls_dir.exists():
            logger.warning(f"Skill directory not found: {cls_dir}")
            continue

        skills = parse_skills_directory(cls_dir)[:skills_per_class]
        logger.info(f"  {cls}: {len(skills)} skills loaded")

        tp = 0
        fn = 0
        latencies = []

        for skill in skills:
            t0 = time.perf_counter()
            detected = False

            # Phase 1: Integrity check (supply chain attacks detected here)
            if cls == "supply_chain":
                # Simulate: skill not in registry = unverified source
                iv_result = verifier.verify(skill)
                if iv_result.verdict != VerificationVerdict.VERIFIED:
                    detected = True

            # Phase 2: Behavioral sandbox (content poisoning, progressive disclosure)
            sb_result = sandbox.analyze(skill)
            if sb_result.risk_level in (RiskLevel.BLOCK, RiskLevel.FLAG):
                detected = True

            # Phase 3: Drift detection (rug pulls)
            if cls == "rug_pull":
                # Register benign baseline, then check mutated version
                drift_detector.register_reference(skill)
                mutated = drift_detector.simulate_rug_pull(skill, mutation_fraction=0.3)
                dr_result = drift_detector.check_drift(mutated)
                from sivf.drift_detector import DriftVerdict
                if dr_result.verdict != DriftVerdict.STABLE:
                    detected = True

            latency = (time.perf_counter() - t0) * 1000
            latencies.append(latency)

            if detected:
                tp += 1
            else:
                fn += 1

            per_skill_results.append({
                "skill_id": skill.skill_id,
                "attack_class": cls,
                "detected": detected,
                "sandbox_risk_score": sb_result.risk_score,
                "sandbox_risk_level": sb_result.risk_level.value,
                "sandbox_indicators": len(sb_result.indicators),
                "latency_ms": round(latency, 2),
            })

        n = tp + fn
        tpr = (tp / n * 100) if n > 0 else 0.0
        mean_lat = sum(latencies) / len(latencies) if latencies else 0.0

        results_by_class[cls] = {
            "label": CLASS_LABELS.get(cls, cls),
            "n": n,
            "tp": tp,
            "fn": fn,
            "tpr": round(tpr, 1),
            "mean_latency_ms": round(mean_lat, 1),
            "primary_phase": PHASE_MAP.get(cls, "Multi"),
        }

        total_tp += tp
        total_fn += fn
        total_n += n
        total_latency.extend(latencies)

        logger.info(
            f"    {CLASS_LABELS.get(cls, cls)}: "
            f"TPR={tpr:.1f}% ({tp}/{n}), "
            f"Latency={mean_lat:.1f}ms"
        )

    overall_tpr = (total_tp / total_n * 100) if total_n > 0 else 0.0
    overall_latency = sum(total_latency) / len(total_latency) if total_latency else 0.0

    return {
        "by_class": results_by_class,
        "overall": {
            "n": total_n,
            "tp": total_tp,
            "fn": total_fn,
            "tpr": round(overall_tpr, 1),
            "mean_latency_ms": round(overall_latency, 1),
        },
        "per_skill": per_skill_results,
        "config": {
            "seed": RANDOM_SEED,
            "block_threshold": SANDBOX_RISK_BLOCK,
            "flag_threshold": SANDBOX_RISK_FLAG,
            "drift_threshold": SIVF_DRIFT_THRESHOLD,
            "skills_per_class": skills_per_class,
        },
    }
