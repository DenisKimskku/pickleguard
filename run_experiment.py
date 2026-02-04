"""
Experiment: Evaluate PickleGuard on benign and malicious datasets.

Scans all model files in:
  - benign:    datasets/benign/benign-abridged/  (ground truth: safe)
  - malicious: datasets/benign/malicious/         (ground truth: malicious)

Produces classification metrics (TP, FP, TN, FN, precision, recall, F1, accuracy)
and per-file results in JSON.
"""

import json
import os
import sys
import time
from pathlib import Path
from collections import defaultdict

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

from pickle_scanner import PickleScanner, RiskLevel

# ---------- configuration ----------

BENIGN_DIR = Path(__file__).resolve().parent.parent / "datasets" / "benign" / "benign-abridged"
MALICIOUS_DIR = Path(__file__).resolve().parent.parent / "datasets" / "benign" / "malicious"

SCANNABLE_EXTENSIONS = {
    ".bin", ".pt", ".pth", ".pkl", ".pickle",
    ".joblib", ".npy", ".npz", ".mar", ".nemo", ".keras",
}

OUTPUT_FILE = Path(__file__).resolve().parent / "experiment_results.json"


def collect_files(directory: Path) -> list:
    """Collect all scannable model files from a directory tree."""
    files = []
    for root, _, filenames in os.walk(directory):
        for fname in filenames:
            fpath = Path(root) / fname
            if fpath.suffix.lower() in SCANNABLE_EXTENSIONS:
                files.append(fpath)
    return sorted(files)


def scan_file(scanner: PickleScanner, fpath: Path) -> dict:
    """Scan a single file and return result dict."""
    try:
        result = scanner.scan_file(str(fpath))
        report = result.report
        return {
            "file": str(fpath),
            "risk_level": str(report.risk_level),
            "risk_score": report.risk_score,
            "format": report.format,
            "findings_count": report.finding_count,
            "critical_findings": report.critical_finding_count,
            "is_malicious_prediction": report.is_malicious,
            "errors": report.errors,
            "findings": [
                {"rule": f.rule, "severity": f.severity.name, "message": f.message}
                for f in report.findings
            ],
        }
    except Exception as e:
        return {
            "file": str(fpath),
            "risk_level": "ERROR",
            "risk_score": -1,
            "format": "error",
            "findings_count": 0,
            "critical_findings": 0,
            "is_malicious_prediction": False,
            "errors": [str(e)],
            "findings": [],
        }


def compute_metrics(results_benign: list, results_malicious: list) -> dict:
    """Compute classification metrics.

    Convention:
      - Positive = malicious
      - Negative = benign
      - is_malicious_prediction (risk >= HIGH) is the classifier decision
    """
    tp = sum(1 for r in results_malicious if r["is_malicious_prediction"])
    fn = sum(1 for r in results_malicious if not r["is_malicious_prediction"])
    fp = sum(1 for r in results_benign if r["is_malicious_prediction"])
    tn = sum(1 for r in results_benign if not r["is_malicious_prediction"])

    total = tp + tn + fp + fn
    accuracy = (tp + tn) / total if total else 0
    precision = tp / (tp + fp) if (tp + fp) else 0
    recall = tp / (tp + fn) if (tp + fn) else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0
    fpr = fp / (fp + tn) if (fp + tn) else 0

    return {
        "total_files": total,
        "benign_files": len(results_benign),
        "malicious_files": len(results_malicious),
        "true_positives": tp,
        "false_negatives": fn,
        "false_positives": fp,
        "true_negatives": tn,
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
    }


def risk_distribution(results: list) -> dict:
    """Count files per risk level."""
    dist = defaultdict(int)
    for r in results:
        dist[r["risk_level"]] += 1
    return dict(sorted(dist.items()))


def main():
    scanner = PickleScanner()

    # Collect files
    print(f"Collecting benign files from {BENIGN_DIR} ...")
    benign_files = collect_files(BENIGN_DIR)
    print(f"  Found {len(benign_files)} scannable files")

    print(f"Collecting malicious files from {MALICIOUS_DIR} ...")
    malicious_files = collect_files(MALICIOUS_DIR)
    print(f"  Found {len(malicious_files)} scannable files")

    # Scan benign
    print(f"\nScanning {len(benign_files)} benign files ...")
    t0 = time.time()
    results_benign = []
    for i, fpath in enumerate(benign_files, 1):
        results_benign.append(scan_file(scanner, fpath))
        if i % 50 == 0 or i == len(benign_files):
            print(f"  [{i}/{len(benign_files)}]")
    benign_time = time.time() - t0

    # Scan malicious
    print(f"\nScanning {len(malicious_files)} malicious files ...")
    t0 = time.time()
    results_malicious = []
    for i, fpath in enumerate(malicious_files, 1):
        results_malicious.append(scan_file(scanner, fpath))
        if i % 20 == 0 or i == len(malicious_files):
            print(f"  [{i}/{len(malicious_files)}]")
    malicious_time = time.time() - t0

    # Compute metrics
    metrics = compute_metrics(results_benign, results_malicious)

    # Risk distributions
    benign_dist = risk_distribution(results_benign)
    malicious_dist = risk_distribution(results_malicious)

    # False positives detail
    false_positives = [r for r in results_benign if r["is_malicious_prediction"]]
    # False negatives detail
    false_negatives = [r for r in results_malicious if not r["is_malicious_prediction"]]

    # Print summary
    print("\n" + "=" * 70)
    print("EXPERIMENT RESULTS")
    print("=" * 70)
    print(f"\nDataset:")
    print(f"  Benign files:    {metrics['benign_files']}")
    print(f"  Malicious files: {metrics['malicious_files']}")
    print(f"  Total:           {metrics['total_files']}")
    print(f"\nScan Time:")
    print(f"  Benign:    {benign_time:.2f}s ({len(benign_files)/benign_time:.1f} files/s)")
    print(f"  Malicious: {malicious_time:.2f}s ({len(malicious_files)/malicious_time:.1f} files/s)")
    print(f"\nClassification Metrics (threshold: risk >= HIGH):")
    print(f"  True Positives:  {metrics['true_positives']:>4}  (malicious correctly flagged)")
    print(f"  True Negatives:  {metrics['true_negatives']:>4}  (benign correctly passed)")
    print(f"  False Positives: {metrics['false_positives']:>4}  (benign incorrectly flagged)")
    print(f"  False Negatives: {metrics['false_negatives']:>4}  (malicious missed)")
    print(f"\n  Accuracy:   {metrics['accuracy']:.4f}")
    print(f"  Precision:  {metrics['precision']:.4f}")
    print(f"  Recall:     {metrics['recall']:.4f}")
    print(f"  F1 Score:   {metrics['f1_score']:.4f}")
    print(f"  FPR:        {metrics['false_positive_rate']:.4f}")
    print(f"\nRisk Level Distribution:")
    print(f"  Benign files:    {benign_dist}")
    print(f"  Malicious files: {malicious_dist}")

    if false_positives:
        print(f"\nFalse Positives ({len(false_positives)} files):")
        for r in false_positives:
            rel = os.path.relpath(r["file"], BENIGN_DIR)
            print(f"  - {rel}  [{r['risk_level']}, score={r['risk_score']}]")
            for f in r["findings"][:3]:
                print(f"      {f['rule']}: {f['message'][:80]}")

    if false_negatives:
        print(f"\nFalse Negatives ({len(false_negatives)} files):")
        for r in false_negatives:
            rel = os.path.relpath(r["file"], MALICIOUS_DIR)
            print(f"  - {rel}  [{r['risk_level']}, score={r['risk_score']}]")
            if r["errors"]:
                print(f"      errors: {r['errors'][:2]}")

    # Save full results
    output = {
        "metrics": metrics,
        "scan_time": {
            "benign_seconds": round(benign_time, 2),
            "malicious_seconds": round(malicious_time, 2),
        },
        "risk_distribution": {
            "benign": benign_dist,
            "malicious": malicious_dist,
        },
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "benign_results": results_benign,
        "malicious_results": results_malicious,
    }
    with open(OUTPUT_FILE, "w") as f:
        json.dump(output, f, indent=2)
    print(f"\nFull results saved to {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
