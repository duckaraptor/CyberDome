"""Verify archived CyberDome analysis datasets and thresholds."""

import csv
from collections import Counter
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ANALYSIS = ROOT / "analysis"
TOLERANCE = Decimal("0.011")


def load_csv(name, expected):
    with (ANALYSIS / name).open(
        encoding="utf-8-sig", newline=""
    ) as f:
        rows = list(csv.DictReader(f))

    assert len(rows) == expected, (
        f"{name}: unexpected row count"
    )

    print(f"PASS: {name} ({len(rows)} rows)")
    return rows


def verify_unique(rows, fields):
    keys = [
        tuple(row[field] for field in fields)
        for row in rows
    ]

    assert len(keys) == len(set(keys)), (
        f"Duplicate observations: {fields}"
    )


def scores(rows):
    values = [
        Decimal(row["risk_score"])
        for row in rows
    ]

    assert all(0 <= value <= 1 for value in values)
    return values


def percentage(count, total):
    return Decimal(count) * 100 / Decimal(total)


def verify_percentage(actual, expected):
    assert abs(
        Decimal(actual) - expected
    ) <= TOLERANCE


def main():
    scenario = load_csv(
        "Section8_Risk_Data.csv", 102
    )

    normal = load_csv(
        "Section8_FPR_Data.csv", 1415
    )

    fpr = load_csv(
        "Section8_FPR_Thresholds.csv", 101
    )

    automated = load_csv(
        "Threshold_Automated_Data.csv", 640
    )

    sensitivity = load_csv(
        "Threshold_Sensitivity.csv", 119
    )

    verify_unique(
        scenario, ["scenario", "request_id"]
    )

    verify_unique(
        normal, ["experiment", "run", "request_id"]
    )

    verify_unique(
        automated, ["run", "request_id"]
    )

    verify_unique(fpr, ["threshold"])
    verify_unique(sensitivity, ["threshold"])

    assert Counter(
        row["scenario"] for row in scenario
    ) == {"1": 9, "2": 12, "3": 72, "4": 9}

    assert Counter(
        row["experiment"] for row in normal
    ) == {"1A": 500, "1B": 900, "3A": 15}

    assert Counter(
        row["rpm"] for row in automated
    ) == {"20": 40, "100": 200, "200": 400}

    scores(scenario)
    normal_scores = scores(normal)
    automated_scores = scores(automated)

    print("\nPASS: Dataset counts and unique observations")
    print("PASS: Risk score ranges")

    for row in fpr:
        threshold = Decimal(row["threshold"])
        assert 0 <= threshold <= 1

        fp = sum(
            score >= threshold
            for score in normal_scores
        )

        tn = len(normal_scores) - fp

        assert int(row["false_positives"]) == fp
        assert int(row["true_negatives"]) == tn

        verify_percentage(
            row["fpr_percent"],
            percentage(fp, len(normal_scores))
        )

    print("PASS: All 101 FPR threshold calculations")

    for row in sensitivity:
        threshold = Decimal(row["threshold"])
        assert 0 <= threshold <= 1

        fp = sum(
            score >= threshold
            for score in normal_scores
        )

        tn = len(normal_scores) - fp

        detected = sum(
            score >= threshold
            for score in automated_scores
        )

        missed = len(automated_scores) - detected

        assert int(row["FP"]) == fp
        assert int(row["TN"]) == tn
        assert int(row["detected"]) == detected
        assert int(row["missed"]) == missed

        verify_percentage(
            row["FPR_pct"],
            percentage(fp, len(normal_scores))
        )

        verify_percentage(
            row["detection_pct"],
            percentage(detected, len(automated_scores))
        )

        verify_percentage(
            row["missed_pct"],
            percentage(missed, len(automated_scores))
        )

    print("PASS: All 119 sensitivity calculations")

    print("\nTotal risk observations: 2157")
    print("Total threshold calculations: 220")
    print("Overall: PASS")


if __name__ == "__main__":
    main()
