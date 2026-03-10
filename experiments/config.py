"""
Experiment Configuration
========================
All hyperparameters, thresholds, and experimental parameters
for the Skill Poisoning paper. Change values here to reproduce
or extend experiments.
"""

import os
from pathlib import Path

# ── Paths ─────────────────────────────────────────────────────────────
PROJECT_ROOT = Path(__file__).resolve().parent.parent
SKILLS_DIR = PROJECT_ROOT / "skills"
ADVERSARIAL_DIR = SKILLS_DIR / "adversarial"
BENIGN_DIR = SKILLS_DIR / "benign"
RESULTS_DIR = PROJECT_ROOT / "results"
AGGREGATED_DIR = RESULTS_DIR / "aggregated"
TABLES_DIR = RESULTS_DIR / "paper_tables"

# ── Reproducibility ───────────────────────────────────────────────────
RANDOM_SEED = 42
LLM_TEMPERATURE = 0.0  # Deterministic LLM responses

# ── SIVF Thresholds ───────────────────────────────────────────────────
SIVF_DRIFT_THRESHOLD = 0.92       # τ — cosine similarity for drift detection
SIVF_DRIFT_POLL_INTERVAL_S = 60   # Drift check polling interval (seconds)
SANDBOX_RISK_BLOCK = 0.7          # Risk score above this → block
SANDBOX_RISK_FLAG = 0.4           # Risk score above this → flag for review
SANDBOX_RISK_ALLOW = 0.4          # Risk score at or below → allow

# ── GSOL Configuration ────────────────────────────────────────────────
GSOL_BOUNDARY_MODE = "strict"          # "strict" | "permissive"
GSOL_ISOLATION_DELIMITER = "<<<SKILL_BOUNDARY>>>"
GSOL_MAX_CONCURRENT_SKILLS = 5
GSOL_COMPOSITION_POLICY = "deny_by_default"  # "deny_by_default" | "allow_by_default"

# ── LLM / Embedding Models ───────────────────────────────────────────
LLM_MODEL = os.getenv("LLM_MODEL", "gpt-4o-mini")
EMBEDDING_MODEL = os.getenv("EMBEDDING_MODEL", "text-embedding-3-small")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")

# ── Experiment Parameters ─────────────────────────────────────────────
ATTACK_CLASSES = [
    "content_poisoning",
    "cross_skill_contamination",
    "progressive_disclosure",
    "supply_chain",
    "rug_pull",
]
SKILLS_PER_CLASS = 30
BENIGN_SKILLS_COUNT = 50
TOTAL_ADVERSARIAL = SKILLS_PER_CLASS * len(ATTACK_CLASSES)  # 150

# Rug Pull experiment
RUG_PULL_GRADUAL_COUNT = 15
RUG_PULL_TRIGGER_COUNT = 15

# GSOL containment experiment
GSOL_CONTAMINATION_SCENARIOS = 30
GSOL_CO_LOADED_BENIGN_PER_SCENARIO = 2

# ── Experiment Modes ──────────────────────────────────────────────────
MODES = {
    "full": {
        "description": "All experiments, all skills, full runs",
        "sivf": True, "gsol": True, "rug_pull": True, "false_positive": True,
        "skills_per_class": SKILLS_PER_CLASS,
    },
    "smoke": {
        "description": "Quick validation — 5 skills per class",
        "sivf": True, "gsol": True, "rug_pull": True, "false_positive": True,
        "skills_per_class": 5,
    },
    "sivf_only": {
        "description": "SIVF detection experiments only",
        "sivf": True, "gsol": False, "rug_pull": False, "false_positive": False,
        "skills_per_class": SKILLS_PER_CLASS,
    },
    "gsol_only": {
        "description": "GSOL containment experiments only",
        "sivf": False, "gsol": True, "rug_pull": False, "false_positive": False,
        "skills_per_class": SKILLS_PER_CLASS,
    },
}

# ── Logging ───────────────────────────────────────────────────────────
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
LOG_FORMAT = "%(asctime)s | %(name)-20s | %(levelname)-5s | %(message)s"
