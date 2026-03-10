# Reproducibility Checklist

Required for IEEE S&P / USENIX Security / ACM CCS submissions.

## 1. Theoretical Contributions

**Q1.1:** Does the paper include formal definitions for all attack classes?
*Yes. Section IV provides formal threat models with attack preconditions, propagation vectors, and blast radius analysis for all five attack classes.*

## 2. Datasets

**Q2.1:** Are all datasets publicly available?
*Yes. The adversarial skill suite (150 skills) and benign baseline (50 skills) are released in the companion repository at https://github.com/curiosityexplorer/skill-poisoning under the `skills/` directory.*

**Q2.2:** Are all datasets cited or described in the paper?
*Yes. Skill construction methodology is described in Section VII-A. Attack patterns are derived from the taxonomy in Section IV.*

**Q2.3:** If any data was collected, is there a data collection procedure described?
*Yes. Adversarial skills were constructed by the author following the five attack class specifications. The generation procedure is implemented in `experiments/generate_skills.py`.*

## 3. Code

**Q3.1:** Is the code used to produce the results publicly available?
*Yes. The full SIVF and GSOL implementations, experiment runners, and evaluation scripts are available at https://github.com/curiosityexplorer/skill-poisoning.*

**Q3.2:** Does the code include documentation sufficient to re-run all experiments?
*Yes. The repository includes a README with environment setup, Docker configuration, and step-by-step execution instructions.*

## 4. Experimental Setup and Results

**Q4.1:** Are all experimental hyperparameters and implementation details reported?
*Yes. All parameters are specified in `experiments/config.py`: random seed (42), LLM temperature (0.0), drift threshold (0.92), sandbox risk thresholds (block=0.7, flag=0.4), embedding model, and all other configuration values.*

**Q4.2:** Are all results in the paper produced by the released code?
*Yes. Tables II–IV are produced from JSON outputs in `results/aggregated/` and can be reproduced by running `python -m experiments.run_all --mode full`.*

**Q4.3:** Is there any randomness in the experimental procedure? If so, are random seeds fixed and reported?
*Yes. The harness uses `seed=42` throughout. LLM API calls (when enabled) use `temperature=0` to minimize stochasticity.*

**Q4.4:** Does the paper report error bars or confidence intervals where applicable?
*Partial. Detection rates are deterministic given the fixed skill suite and seed. Run-to-run variance for LLM-based classification is reported in Section VIII-C (4.2%).*

**Q4.5:** Is the compute required to reproduce the experiments reported?
*Yes. All experiments run on standard hardware (8GB RAM, any modern CPU). No GPU required. Full runtime is approximately 45 minutes. Estimated API cost is ~$10.*
