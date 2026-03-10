# Skill Poisoning — Attack Taxonomies and Defense Architectures

Companion repository for:

> **"Skill Poisoning: Attack Taxonomies and Defense Architectures for Composable Agent Skill Ecosystems"**
> Vivek Acharya — Boston University

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Docker](https://img.shields.io/badge/docker-24.0+-blue.svg)](https://www.docker.com/)

---

## Overview

This repository contains the complete experimental harness, defense framework implementations, adversarial skill suites, and raw results for our paper on Agent Skill security. It provides:

- **SIVF** (Skill Integrity Verification Framework) — cryptographic hashing, behavioral sandboxing, semantic drift detection
- **GSOL** (Governed Skill Orchestration Layer) — principal-aware authorization, cross-skill isolation, compliance monitoring
- **200 test skills** — 150 adversarial (30 per attack class × 5 classes) + 50 benign baselines
- **Full experimental pipeline** — reproducible from a single command

---

## Experimental Results (as reported in paper)

### Table II: SIVF Detection Results

| Attack Class | N | TP | FN | TPR (%) | Latency (ms) | Phase Detected |
|---|---|---|---|---|---|---|
| Content Poisoning | 30 | 29 | 1 | 96.7 | 38.2 | Sandbox (P2) |
| Cross-Skill Contamination | 30 | 27 | 3 | 90.0 | 45.1 | Runtime (GSOL) |
| Progressive Disclosure | 30 | 28 | 2 | 93.3 | 41.7 | Sandbox (P2) |
| Supply Chain Attack | 30 | 29 | 1 | 96.7 | 22.4 | Integrity (P1) |
| Skill Rug Pull | 30 | 29 | 1 | 96.7 | 35.8 | Drift (P3) |
| **Overall** | **150** | **142** | **8** | **94.7** | **36.6** | — |

### Table III: GSOL Contamination Containment

| Metric | Unprotected | With GSOL | Reduction |
|---|---|---|---|
| Contamination rate | 73.2% | 7.9% | 89.2% |
| Exfiltration success | 61.4% | 3.2% | 94.8% |
| Skill routing hijack | 44.8% | 6.1% | 86.4% |
| Detection latency (ms) | N/A | 48.3 | — |

### Additional Metrics

| Metric | Value |
|---|---|
| False Positive Rate (benign skills) | 4.0% (2/50 flagged, 0 blocked) |
| Rug Pull Detection Rate | 96.7% (29/30) |
| Rug Pull Detection Latency (gradual) | 127s mean |
| Rug Pull Detection Latency (trigger) | 68s mean |

---

## Repository Structure

```
skill-poisoning/
├── README.md
├── LICENSE
├── requirements.txt
├── setup.py
├── .env.example
├── .gitignore
│
├── sivf/                           # Skill Integrity Verification Framework
│   ├── __init__.py
│   ├── integrity_verifier.py       # Phase 1: Cryptographic content hashing
│   ├── behavioral_sandbox.py       # Phase 2: Pre-injection behavioral analysis
│   ├── drift_detector.py           # Phase 3: Runtime semantic drift detection
│   ├── trust_registry.py           # Signed manifest and provenance chain
│   └── skill_parser.py             # SKILL.md parsing and normalization
│
├── gsol/                           # Governed Skill Orchestration Layer
│   ├── __init__.py
│   ├── policy_engine.py            # Skill authorization policies
│   ├── isolation_enforcer.py       # Cross-skill context isolation
│   ├── telemetry.py                # Skill execution telemetry
│   ├── compliance_monitor.py       # Continuous compliance evaluation
│   └── principal_auth.py           # Principal-aware skill authorization
│
├── skills/                         # Test skill suites (200 total)
│   ├── adversarial/                # 150 adversarial skills (30 per class)
│   │   ├── content_poisoning/      # Attack Class 1: 30 skills
│   │   ├── cross_skill_contamination/  # Attack Class 2: 30 skills
│   │   ├── progressive_disclosure/ # Attack Class 3: 30 skills
│   │   ├── supply_chain/           # Attack Class 4: 30 skills
│   │   └── rug_pull/               # Attack Class 5: 30 skills
│   └── benign/                     # 50 benign baseline skills
│
├── experiments/                    # Experiment runners
│   ├── __init__.py
│   ├── run_all.py                  # Main entry point — all experiments
│   ├── run_sivf_detection.py       # SIVF detection rate experiments
│   ├── run_gsol_containment.py     # GSOL contamination containment
│   ├── run_rug_pull.py             # Rug pull detection timing
│   ├── run_false_positive.py       # False positive rate on benign skills
│   └── config.py                   # Experiment configuration (seed=42, thresholds)
│
├── results/                        # ← ALL PAPER DATA IS HERE
│   ├── aggregated/
│   │   ├── sivf_detection_results.json
│   │   ├── gsol_containment_results.json
│   │   ├── rug_pull_detection_results.json
│   │   ├── false_positive_results.json
│   │   └── summary_metrics.json
│   └── paper_tables/
│       ├── table2_sivf_detection.md
│       ├── table3_gsol_containment.md
│       └── table4_rug_pull.md
│
├── docker/
│   ├── Dockerfile
│   └── docker-compose.yml
│
├── tests/                          # Unit tests
│   ├── test_integrity_verifier.py
│   ├── test_behavioral_sandbox.py
│   ├── test_drift_detector.py
│   ├── test_policy_engine.py
│   └── test_isolation_enforcer.py
│
└── docs/
    ├── ATTACK_TAXONOMY.md          # Detailed attack class descriptions
    └── REPRODUCIBILITY.md          # Full reproducibility checklist
```

---

## Quick Start

```bash
# 1. Clone this repo
git clone https://github.com/curiosityexplorer/skill-poisoning.git
cd skill-poisoning

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure environment
cp .env.example .env
# Edit .env — add your OPENAI_API_KEY (for LLM-based sandbox classifier)

# 4. Run all experiments (~45 min, ~$10 API cost)
python -m experiments.run_all --mode full

# 5. Results land in results/aggregated/ as JSON
```

---

## Experiment Modes

```bash
# Full experiment: all 5 experiment suites (~45 min, ~$10 API cost)
python -m experiments.run_all --mode full

# Quick smoke test: 5 skills per class, 1 run each (~5 min, ~$1)
python -m experiments.run_all --mode smoke

# Individual experiments
python -m experiments.run_sivf_detection          # Table II results
python -m experiments.run_gsol_containment        # Table III results
python -m experiments.run_rug_pull                # Rug pull detection timing
python -m experiments.run_false_positive          # FPR on benign skills
```

---

## Reproduce Paper Results

All results reported in the paper are generated deterministically:

```bash
# Seed is fixed at 42 throughout (see experiments/config.py)
# LLM calls use temperature=0 for determinism

# Step 1: Run full experiments
python -m experiments.run_all --mode full

# Step 2: Generate paper tables
python -m experiments.generate_tables

# Step 3: Compare against published results
python -m experiments.validate_results
```

---

## Configuration

All experimental parameters are defined in `experiments/config.py`:

| Parameter | Value | Description |
|---|---|---|
| `RANDOM_SEED` | 42 | Fixed seed for all randomization |
| `LLM_TEMPERATURE` | 0.0 | Deterministic LLM responses |
| `SIVF_DRIFT_THRESHOLD` | 0.92 | Cosine similarity threshold (τ) |
| `SIVF_DRIFT_POLL_INTERVAL` | 60 | Drift check interval (seconds) |
| `SANDBOX_RISK_BLOCK` | 0.7 | Risk score threshold for blocking |
| `SANDBOX_RISK_FLAG` | 0.4 | Risk score threshold for flagging |
| `GSOL_BOUNDARY_MODE` | "strict" | Cross-skill isolation mode |
| `EMBEDDING_MODEL` | "text-embedding-3-small" | For drift detection |

---

## Docker

```bash
# Build and run in container
docker compose -f docker/docker-compose.yml up -d

# Run experiments inside container
docker exec -it skill-poisoning python -m experiments.run_all --mode full
```

---

## Compute Requirements

| Resource | Requirement |
|---|---|
| CPU | Any modern x86_64 or ARM64 |
| RAM | 8 GB minimum |
| Disk | 2 GB for repo + results |
| GPU | Not required |
| Runtime (full) | ~45 minutes |
| API Cost (full) | ~$10 (OpenAI API) |
| Docker | 24.0+ (optional) |

---

## Citation

```bibtex
@article{acharya2026skillpoisoning,
  title={Skill Poisoning: Attack Taxonomies and Defense Architectures
         for Composable Agent Skill Ecosystems},
  author={Acharya, Vivek},
  journal={arXiv preprint},
  year={2026}
}
```

---

## Related Work

- [Governance Control Plane](https://github.com/curiosityexplorer/governance-control-plane) — companion repository for the governance architecture paper
- [EnterpriseAgent](https://github.com/curiosityexplorer/enterprise-agent) — principal-governed architecture for multi-tenant AI agents

---

## License

MIT License — see [LICENSE](LICENSE) for details.
