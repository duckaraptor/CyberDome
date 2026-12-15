"""Regenerate retrospective CyberDome threshold analyses."""

import argparse
import csv
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ANALYSIS = ROOT / "analysis"


def load_scores(filename, expected):
    with (ANALYSIS / filename).open(
        encoding="utf-8-sig", newline=""
    ) as f:
        rows = list(csv.DictReader(f))

    assert len(rows) == expected

    values = [
        Decimal(row["risk_score"])
        for row in rows
    ]

    assert all(0 <= value <= 1 for value in values)

    return values


def percentage(count, total):
    value = Decimal(count) * 100 / Decimal(total)
    return format(value, ".2f")


def write_csv(path, fields, rows):
    with path.open(
        "x", encoding="utf-8", newline=""
    ) as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Generated: {path.name} ({len(rows)} rows)")


def main():
    parser = argparse.ArgumentParser(
        description="Regenerate threshold analysis CSV files."
    )

    parser.add_argument(
        "--output",
        required=True,
        type=Path,
        help="New directory for generated analysis files"
    )

    args = parser.parse_args()
    output = args.output.expanduser().resolve()

    normal = load_scores(
        "Section8_FPR_Data.csv", 1415
    )

    automated = load_scores(
        "Threshold_Automated_Data.csv", 640
    )

    # Standard thresholds from 0.00 to 1.00.
    standard = [
        Decimal(i) / 100
        for i in range(101)
    ]

    # Preserve the original sensitivity threshold grid.
    with (ANALYSIS / "Threshold_Sensitivity.csv").open(
        encoding="utf-8-sig", newline=""
    ) as f:
        sensitivity_thresholds = [
            Decimal(row["threshold"])
            for row in csv.DictReader(f)
        ]

    assert len(sensitivity_thresholds) == 119
    assert len(set(sensitivity_thresholds)) == 119
    assert all(
        0 <= t <= 1
        for t in sensitivity_thresholds
    )

    fpr_rows = []

    for threshold in standard:
        fp = sum(score >= threshold for score in normal)
        tn = len(normal) - fp

        fpr_rows.append({
            "threshold": format(threshold, ".2f"),
            "false_positives": fp,
            "true_negatives": tn,
            "fpr_percent": percentage(fp, len(normal))
        })

    sensitivity_rows = []

    for threshold in sensitivity_thresholds:
        fp = sum(score >= threshold for score in normal)
        tn = len(normal) - fp

        detected = sum(
            score >= threshold for score in automated
        )

        missed = len(automated) - detected

        sensitivity_rows.append({
            "threshold": str(threshold),
            "FP": fp,
            "TN": tn,
            "detected": detected,
            "missed": missed,
            "FPR_pct": percentage(fp, len(normal)),
            "detection_pct": percentage(
                detected, len(automated)
            ),
            "missed_pct": percentage(
                missed, len(automated)
            )
        })

    output.mkdir(parents=True, exist_ok=False)

    write_csv(
        output / "Section8_FPR_Thresholds.csv",
        list(fpr_rows[0]),
        fpr_rows
    )

    write_csv(
        output / "Threshold_Sensitivity.csv",
        list(sensitivity_rows[0]),
        sensitivity_rows
    )

    print("\nLegitimate observations:", len(normal))
    print("Automated observations:", len(automated))
    print("Generated threshold rows:", 220)
    print("Overall: PASS")


if __name__ == "__main__":
    main()
