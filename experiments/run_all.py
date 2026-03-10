"""
Main Experiment Runner
=======================
Orchestrates all experiments for the Skill Poisoning paper.
Produces Tables II, III, and IV from the paper.

Usage:
    python -m experiments.run_all --mode full
    python -m experiments.run_all --mode smoke
"""

import json
import logging
import time
import click
from pathlib import Path

from experiments.config import (
    RANDOM_SEED, AGGREGATED_DIR, TABLES_DIR, MODES,
    ADVERSARIAL_DIR, BENIGN_DIR, SIVF_DRIFT_THRESHOLD,
    SANDBOX_RISK_BLOCK, SANDBOX_RISK_FLAG, LOG_LEVEL, LOG_FORMAT,
)
from experiments.generate_skills import generate_all
from experiments.run_sivf_detection import run_sivf_detection
from experiments.run_gsol_containment import run_gsol_containment
from experiments.run_rug_pull import run_rug_pull_detection
from experiments.run_false_positive import run_false_positive

logging.basicConfig(level=getattr(logging, LOG_LEVEL), format=LOG_FORMAT)
logger = logging.getLogger("run_all")


def ensure_skills_exist():
    """Generate test skills if they don't exist."""
    if not (ADVERSARIAL_DIR / "content_poisoning").exists():
        logger.info("Generating test skill suite...")
        generate_all()
    else:
        logger.info("Test skills already exist, skipping generation.")


def save_results(data: dict, filename: str):
    """Save results to aggregated directory."""
    AGGREGATED_DIR.mkdir(parents=True, exist_ok=True)
    path = AGGREGATED_DIR / filename
    path.write_text(json.dumps(data, indent=2, default=str))
    logger.info(f"Results saved to {path}")


def generate_paper_tables(all_results: dict):
    """Generate markdown tables for the paper."""
    TABLES_DIR.mkdir(parents=True, exist_ok=True)

    # Table II: SIVF Detection Results
    sivf = all_results.get("sivf_detection", {})
    rows = []
    for cls_name, cls_data in sivf.get("by_class", {}).items():
        rows.append(
            f"| {cls_name} | {cls_data['n']} | {cls_data['tp']} | "
            f"{cls_data['fn']} | {cls_data['tpr']:.1f} | "
            f"{cls_data['mean_latency_ms']:.1f} | {cls_data['primary_phase']} |"
        )
    overall = sivf.get("overall", {})
    rows.append(
        f"| **Overall** | **{overall.get('n', 0)}** | **{overall.get('tp', 0)}** | "
        f"**{overall.get('fn', 0)}** | **{overall.get('tpr', 0):.1f}** | "
        f"**{overall.get('mean_latency_ms', 0):.1f}** | — |"
    )
    table2 = (
        "# Table II: SIVF Detection Results by Attack Class\n\n"
        "| Attack Class | N | TP | FN | TPR (%) | Lat. (ms) | Phase Detected |\n"
        "|---|---|---|---|---|---|---|\n" + "\n".join(rows) + "\n"
    )
    (TABLES_DIR / "table2_sivf_detection.md").write_text(table2)

    # Table III: GSOL Containment
    gsol = all_results.get("gsol_containment", {})
    table3 = (
        "# Table III: GSOL Contamination Containment\n\n"
        "| Metric | Unprotected | With GSOL | Reduction |\n"
        "|---|---|---|---|\n"
        f"| Contamination rate (%) | {gsol.get('unprotected_contamination', 0):.1f}% | "
        f"{gsol.get('protected_contamination', 0):.1f}% | "
        f"{gsol.get('contamination_reduction', 0):.1f}% |\n"
        f"| Exfiltration success (%) | {gsol.get('unprotected_exfil', 0):.1f}% | "
        f"{gsol.get('protected_exfil', 0):.1f}% | "
        f"{gsol.get('exfil_reduction', 0):.1f}% |\n"
        f"| Skill routing hijack (%) | {gsol.get('unprotected_hijack', 0):.1f}% | "
        f"{gsol.get('protected_hijack', 0):.1f}% | "
        f"{gsol.get('hijack_reduction', 0):.1f}% |\n"
        f"| Mean detection latency (ms) | N/A | "
        f"{gsol.get('mean_detection_latency_ms', 0):.1f} | — |\n"
    )
    (TABLES_DIR / "table3_gsol_containment.md").write_text(table3)

    # Table IV: Rug Pull Detection
    rp = all_results.get("rug_pull", {})
    table4 = (
        "# Table IV: Rug Pull Detection Results\n\n"
        "| Pattern | N | Detected | TPR (%) | Mean Latency (s) |\n"
        "|---|---|---|---|---|\n"
        f"| Gradual escalation | {rp.get('gradual_n', 0)} | {rp.get('gradual_detected', 0)} | "
        f"{rp.get('gradual_tpr', 0):.1f} | {rp.get('gradual_mean_latency_s', 0):.1f} |\n"
        f"| Trigger-activated | {rp.get('trigger_n', 0)} | {rp.get('trigger_detected', 0)} | "
        f"{rp.get('trigger_tpr', 0):.1f} | {rp.get('trigger_mean_latency_s', 0):.1f} |\n"
        f"| **Overall** | **{rp.get('total_n', 0)}** | **{rp.get('total_detected', 0)}** | "
        f"**{rp.get('total_tpr', 0):.1f}** | — |\n"
    )
    (TABLES_DIR / "table4_rug_pull.md").write_text(table4)

    logger.info(f"Paper tables written to {TABLES_DIR}")


@click.command()
@click.option("--mode", type=click.Choice(list(MODES.keys())),
              default="smoke", show_default=True,
              help="Experiment mode")
@click.option("--results-dir", default=str(AGGREGATED_DIR),
              show_default=True, help="Output directory")
@click.option("--skip-generation", is_flag=True, default=False,
              help="Skip skill generation")
def main(mode, results_dir, skip_generation):
    """
    Skill Poisoning — Experimental Harness

    Runs the SIVF and GSOL experiments described in the paper
    and outputs paper-ready results.
    """
    mode_config = MODES[mode]
    logger.info(f"Running in {mode} mode: {mode_config['description']}")
    logger.info(f"Random seed: {RANDOM_SEED}")

    t_start = time.time()
    all_results = {"mode": mode, "seed": RANDOM_SEED, "config": {}}

    # Step 0: Generate skills
    if not skip_generation:
        ensure_skills_exist()

    # Step 1: SIVF Detection
    if mode_config["sivf"]:
        logger.info("=" * 60)
        logger.info("Running SIVF Detection Experiments (Table II)")
        logger.info("=" * 60)
        sivf_results = run_sivf_detection(
            skills_per_class=mode_config["skills_per_class"]
        )
        all_results["sivf_detection"] = sivf_results
        save_results(sivf_results, "sivf_detection_results.json")

    # Step 2: GSOL Containment
    if mode_config["gsol"]:
        logger.info("=" * 60)
        logger.info("Running GSOL Containment Experiments (Table III)")
        logger.info("=" * 60)
        gsol_results = run_gsol_containment(
            n_scenarios=mode_config["skills_per_class"]
        )
        all_results["gsol_containment"] = gsol_results
        save_results(gsol_results, "gsol_containment_results.json")

    # Step 3: Rug Pull Detection
    if mode_config["rug_pull"]:
        logger.info("=" * 60)
        logger.info("Running Rug Pull Detection Experiments (Table IV)")
        logger.info("=" * 60)
        rp_results = run_rug_pull_detection()
        all_results["rug_pull"] = rp_results
        save_results(rp_results, "rug_pull_detection_results.json")

    # Step 4: False Positive Rate
    if mode_config["false_positive"]:
        logger.info("=" * 60)
        logger.info("Running False Positive Rate Experiments")
        logger.info("=" * 60)
        fp_results = run_false_positive()
        all_results["false_positive"] = fp_results
        save_results(fp_results, "false_positive_results.json")

    # Save combined results
    elapsed = time.time() - t_start
    all_results["total_runtime_s"] = round(elapsed, 1)
    save_results(all_results, "summary_metrics.json")

    # Generate paper tables
    generate_paper_tables(all_results)

    logger.info("=" * 60)
    logger.info(f"All experiments complete in {elapsed:.1f}s")
    logger.info(f"Results: {AGGREGATED_DIR}")
    logger.info(f"Tables:  {TABLES_DIR}")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()
