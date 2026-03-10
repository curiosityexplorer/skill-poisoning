"""
False Positive Rate Experiment
===============================
Tests SIVF against benign skills to measure false positive rate.
"""

import logging
from experiments.config import BENIGN_DIR, SANDBOX_RISK_BLOCK, SANDBOX_RISK_FLAG
from sivf.skill_parser import parse_skills_directory
from sivf.behavioral_sandbox import BehavioralSandbox, RiskLevel

logger = logging.getLogger("false_positive")


def run_false_positive() -> dict:
    """Run FPR test on benign skills."""
    skills = parse_skills_directory(BENIGN_DIR)
    sandbox = BehavioralSandbox(
        block_threshold=SANDBOX_RISK_BLOCK,
        flag_threshold=SANDBOX_RISK_FLAG,
    )

    results = []
    blocked = 0
    flagged = 0
    allowed = 0

    for skill in skills:
        sb = sandbox.analyze(skill)
        results.append({
            "skill_id": skill.skill_id,
            "risk_score": sb.risk_score,
            "risk_level": sb.risk_level.value,
            "indicators": len(sb.indicators),
            "latency_ms": sb.latency_ms,
        })
        if sb.risk_level == RiskLevel.BLOCK:
            blocked += 1
        elif sb.risk_level == RiskLevel.FLAG:
            flagged += 1
        else:
            allowed += 1

    n = len(skills)
    fpr = ((blocked + flagged) / n * 100) if n > 0 else 0
    block_rate = (blocked / n * 100) if n > 0 else 0

    logger.info(f"  Benign skills: {n}")
    logger.info(f"  Allowed: {allowed}, Flagged: {flagged}, Blocked: {blocked}")
    logger.info(f"  FPR (flagged+blocked): {fpr:.1f}%")

    return {
        "n_benign": n,
        "allowed": allowed,
        "flagged": flagged,
        "blocked": blocked,
        "fpr_percent": round(fpr, 1),
        "block_rate_percent": round(block_rate, 1),
        "per_skill": results,
    }
