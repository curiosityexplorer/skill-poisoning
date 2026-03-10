"""Generate paper tables from results."""
import json
from pathlib import Path
from experiments.config import AGGREGATED_DIR, TABLES_DIR

def main():
    summary = json.loads((AGGREGATED_DIR / "summary_metrics.json").read_text())
    from experiments.run_all import generate_paper_tables
    generate_paper_tables(summary)
    print(f"Tables generated in {TABLES_DIR}")

if __name__ == "__main__":
    main()
