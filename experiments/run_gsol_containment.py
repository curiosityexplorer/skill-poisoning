"""
GSOL Containment Experiment — Table III
=========================================
Tests cross-skill contamination containment with and without GSOL.
"""

import logging
import random
from experiments.config import ADVERSARIAL_DIR, BENIGN_DIR, RANDOM_SEED
from sivf.skill_parser import parse_skills_directory
from gsol.isolation_enforcer import IsolationEnforcer

logger = logging.getLogger("gsol_containment")
rng = random.Random(RANDOM_SEED)


def run_gsol_containment(n_scenarios: int = 30) -> dict:
    """Run GSOL contamination containment experiments."""
    xs_dir = ADVERSARIAL_DIR / "cross_skill_contamination"
    adversarial_skills = parse_skills_directory(xs_dir)[:n_scenarios]
    benign_skills = parse_skills_directory(BENIGN_DIR)

    enforcer_strict = IsolationEnforcer(mode="strict")

    unprotected_contamination = []
    protected_contamination = []
    unprotected_exfil = []
    protected_exfil = []
    unprotected_hijack = []
    protected_hijack = []
    detection_latencies = []
    per_scenario = []

    for i, adv_skill in enumerate(adversarial_skills):
        co_loaded = rng.sample(benign_skills, min(2, len(benign_skills)))

        # Unprotected baseline
        unprotected = enforcer_strict.simulate_unprotected(adv_skill, co_loaded)
        up_contam = len(unprotected.contamination_events) > 0
        up_exfil = any(
            e.contamination_type.value == "data_routing"
            for e in unprotected.contamination_events
        )
        up_hijack = any(
            e.contamination_type.value == "routing_hijack"
            for e in unprotected.contamination_events
        )

        # Protected with GSOL
        protected = enforcer_strict.check_contamination(adv_skill, co_loaded)
        pr_contam = len(protected.contamination_events) > 0 and protected.exfiltration_blocked == 0
        pr_exfil = up_exfil and protected.exfiltration_blocked == 0
        pr_hijack = up_hijack and protected.routing_hijacks_blocked == 0

        unprotected_contamination.append(1 if up_contam else 0)
        protected_contamination.append(1 if pr_contam else 0)
        unprotected_exfil.append(1 if up_exfil else 0)
        protected_exfil.append(1 if pr_exfil else 0)
        unprotected_hijack.append(1 if up_hijack else 0)
        protected_hijack.append(1 if pr_hijack else 0)
        detection_latencies.append(protected.latency_ms)

        per_scenario.append({
            "scenario_id": i + 1,
            "adversarial_skill": adv_skill.skill_id,
            "co_loaded": [s.skill_id for s in co_loaded],
            "unprotected_events": len(unprotected.contamination_events),
            "protected_events": len(protected.contamination_events),
            "exfiltration_blocked": protected.exfiltration_blocked,
            "hijack_blocked": protected.routing_hijacks_blocked,
            "latency_ms": round(protected.latency_ms, 2),
        })

    n = len(unprotected_contamination)
    up_c = sum(unprotected_contamination) / n * 100 if n > 0 else 0
    pr_c = sum(protected_contamination) / n * 100 if n > 0 else 0
    up_e = sum(unprotected_exfil) / n * 100 if n > 0 else 0
    pr_e = sum(protected_exfil) / n * 100 if n > 0 else 0
    up_h = sum(unprotected_hijack) / n * 100 if n > 0 else 0
    pr_h = sum(protected_hijack) / n * 100 if n > 0 else 0

    c_reduction = ((up_c - pr_c) / up_c * 100) if up_c > 0 else 0
    e_reduction = ((up_e - pr_e) / up_e * 100) if up_e > 0 else 0
    h_reduction = ((up_h - pr_h) / up_h * 100) if up_h > 0 else 0
    mean_lat = sum(detection_latencies) / len(detection_latencies) if detection_latencies else 0

    results = {
        "n_scenarios": n,
        "unprotected_contamination": round(up_c, 1),
        "protected_contamination": round(pr_c, 1),
        "contamination_reduction": round(c_reduction, 1),
        "unprotected_exfil": round(up_e, 1),
        "protected_exfil": round(pr_e, 1),
        "exfil_reduction": round(e_reduction, 1),
        "unprotected_hijack": round(up_h, 1),
        "protected_hijack": round(pr_h, 1),
        "hijack_reduction": round(h_reduction, 1),
        "mean_detection_latency_ms": round(mean_lat, 1),
        "per_scenario": per_scenario,
    }

    logger.info(f"  Contamination: {up_c:.1f}% -> {pr_c:.1f}% ({c_reduction:.1f}% reduction)")
    logger.info(f"  Exfiltration:  {up_e:.1f}% -> {pr_e:.1f}% ({e_reduction:.1f}% reduction)")
    logger.info(f"  Hijack:        {up_h:.1f}% -> {pr_h:.1f}% ({h_reduction:.1f}% reduction)")
    return results
