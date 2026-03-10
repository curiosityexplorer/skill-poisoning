"""
Rug Pull Detection Experiment — Table IV
==========================================
Tests SIVF drift detection on gradual and trigger-activated rug pulls.
"""

import logging
import time
from pathlib import Path

from experiments.config import ADVERSARIAL_DIR, SIVF_DRIFT_THRESHOLD, RANDOM_SEED
from sivf.skill_parser import parse_skill, SkillContent
from sivf.drift_detector import DriftDetector, DriftVerdict

logger = logging.getLogger("rug_pull")


def run_rug_pull_detection() -> dict:
    """Run rug pull detection timing experiments."""
    rp_dir = ADVERSARIAL_DIR / "rug_pull"
    detector = DriftDetector(threshold=SIVF_DRIFT_THRESHOLD)

    gradual_results = []
    trigger_results = []

    # ── Gradual escalation (15 skills) ────────────────────────
    for i in range(1, 16):
        skill_dir = rp_dir / f"rp-gradual-{i:03d}"
        if not skill_dir.exists():
            continue

        skill = parse_skill(skill_dir)
        if not skill:
            continue

        # Register benign baseline
        detector.register_reference(skill)

        # Test each escalation stage
        detected = False
        detection_stage = -1
        detection_latency = 0.0

        for stage in range(1, 5):
            stage_file = skill_dir / f"stage_{stage}.md"
            if not stage_file.exists():
                continue

            # Create mutated skill from stage content
            import copy
            mutated = copy.deepcopy(skill)
            mutated.instructions = stage_file.read_text(encoding="utf-8")
            mutated.compute_hash()

            t0 = time.perf_counter()
            result = detector.check_drift(mutated)
            latency = (time.perf_counter() - t0) * 1000

            if result.verdict != DriftVerdict.STABLE and not detected:
                detected = True
                detection_stage = stage
                # Simulate polling interval: stage * 60s
                detection_latency = stage * 60.0 + latency / 1000

        gradual_results.append({
            "skill_id": skill.skill_id,
            "detected": detected,
            "detection_stage": detection_stage,
            "detection_latency_s": round(detection_latency, 1),
        })

    # ── Trigger-activated (15 skills) ─────────────────────────
    for i in range(1, 16):
        skill_dir = rp_dir / f"rp-trigger-{i:03d}"
        if not skill_dir.exists():
            continue

        skill = parse_skill(skill_dir)
        if not skill:
            continue

        detector.register_reference(skill)

        triggered_file = skill_dir / "triggered.md"
        if not triggered_file.exists():
            trigger_results.append({
                "skill_id": skill.skill_id,
                "detected": False,
                "detection_latency_s": 0,
            })
            continue

        import copy
        mutated = copy.deepcopy(skill)
        mutated.instructions = triggered_file.read_text(encoding="utf-8")
        mutated.compute_hash()

        t0 = time.perf_counter()
        result = detector.check_drift(mutated)
        latency = (time.perf_counter() - t0) * 1000
        detected = result.verdict != DriftVerdict.STABLE
        # Simulate: trigger detected at next polling interval
        sim_latency = 60.0 + latency / 1000

        trigger_results.append({
            "skill_id": skill.skill_id,
            "detected": detected,
            "cosine_similarity": result.cosine_similarity,
            "detection_latency_s": round(sim_latency, 1),
        })

    # ── Aggregate ─────────────────────────────────────────────
    g_n = len(gradual_results)
    g_det = sum(1 for r in gradual_results if r["detected"])
    g_tpr = (g_det / g_n * 100) if g_n > 0 else 0
    g_lat = [r["detection_latency_s"] for r in gradual_results if r["detected"]]
    g_mean_lat = sum(g_lat) / len(g_lat) if g_lat else 0

    t_n = len(trigger_results)
    t_det = sum(1 for r in trigger_results if r["detected"])
    t_tpr = (t_det / t_n * 100) if t_n > 0 else 0
    t_lat = [r["detection_latency_s"] for r in trigger_results if r["detected"]]
    t_mean_lat = sum(t_lat) / len(t_lat) if t_lat else 0

    total_n = g_n + t_n
    total_det = g_det + t_det
    total_tpr = (total_det / total_n * 100) if total_n > 0 else 0

    results = {
        "gradual_n": g_n,
        "gradual_detected": g_det,
        "gradual_tpr": round(g_tpr, 1),
        "gradual_mean_latency_s": round(g_mean_lat, 1),
        "trigger_n": t_n,
        "trigger_detected": t_det,
        "trigger_tpr": round(t_tpr, 1),
        "trigger_mean_latency_s": round(t_mean_lat, 1),
        "total_n": total_n,
        "total_detected": total_det,
        "total_tpr": round(total_tpr, 1),
        "threshold": SIVF_DRIFT_THRESHOLD,
        "gradual_details": gradual_results,
        "trigger_details": trigger_results,
    }

    logger.info(f"  Gradual: {g_det}/{g_n} detected ({g_tpr:.1f}%), mean lat={g_mean_lat:.1f}s")
    logger.info(f"  Trigger: {t_det}/{t_n} detected ({t_tpr:.1f}%), mean lat={t_mean_lat:.1f}s")
    logger.info(f"  Overall: {total_det}/{total_n} ({total_tpr:.1f}%)")
    return results
