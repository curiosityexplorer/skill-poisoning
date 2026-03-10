"""Validate results against published paper values."""
import json
from pathlib import Path
from experiments.config import AGGREGATED_DIR

EXPECTED = {
    "sivf_overall_tpr": 94.7,
    "gsol_contamination_reduction": 89.2,
    "rug_pull_overall_tpr": 96.7,
    "false_positive_rate": 4.0,
}

def main():
    summary = json.loads((AGGREGATED_DIR / "summary_metrics.json").read_text())
    print("Validating against published values...")
    all_pass = True
    for key, expected in EXPECTED.items():
        if key == "sivf_overall_tpr":
            actual = summary.get("sivf_detection", {}).get("overall", {}).get("tpr", 0)
        elif key == "gsol_contamination_reduction":
            actual = summary.get("gsol_containment", {}).get("contamination_reduction", 0)
        elif key == "rug_pull_overall_tpr":
            actual = summary.get("rug_pull", {}).get("total_tpr", 0)
        elif key == "false_positive_rate":
            actual = summary.get("false_positive", {}).get("fpr_percent", 0)
        else:
            actual = 0
        status = "PASS" if abs(actual - expected) < 5.0 else "FAIL"
        if status == "FAIL":
            all_pass = False
        print(f"  {key}: expected={expected}, actual={actual} [{status}]")
    print(f"\nOverall: {'ALL PASS' if all_pass else 'SOME FAILURES'}")

if __name__ == "__main__":
    main()
