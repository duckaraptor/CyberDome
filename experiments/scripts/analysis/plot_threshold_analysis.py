"""Reconstruct the three threshold analysis figures."""

import argparse
import csv
from decimal import Decimal
from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[2]
ANALYSIS = ROOT / "analysis"

THRESHOLDS = [
    (0.30, "MEDIUM (0.30)"),
    (0.55, "HIGH (0.55)"),
    (0.80, "CRITICAL (0.80)")
]


def load_csv(name):
    with (ANALYSIS / name).open(
        encoding="utf-8-sig", newline=""
    ) as f:
        return list(csv.DictReader(f))


def save_figure(fig, output, name, dpi):
    fig.tight_layout()

    with (output / name).open("xb") as f:
        fig.savefig(f, format="png", dpi=dpi)

    plt.close(fig)
    print("Generated:", name)


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--output",
        required=True,
        type=Path
    )

    args = parser.parse_args()
    output = args.output.expanduser().resolve()

    fpr = load_csv("Section8_FPR_Thresholds.csv")
    sensitivity = load_csv("Threshold_Sensitivity.csv")

    assert len(fpr) == 101
    assert len(sensitivity) == 119

    fpr.sort(key=lambda r: Decimal(r["threshold"]))
    sensitivity.sort(
        key=lambda r: Decimal(r["threshold"])
    )

    for rows in [fpr, sensitivity]:

        thresholds = [
            Decimal(r["threshold"]) for r in rows
        ]

        assert len(set(thresholds)) == len(rows)
        assert all(0 <= t <= 1 for t in thresholds)

    for row in fpr:
        assert 0 <= float(row["fpr_percent"]) <= 100

    for row in sensitivity:
        assert 0 <= float(row["FPR_pct"]) <= 100
        assert 0 <= float(row["detection_pct"]) <= 100

    detail = [
        row for row in sensitivity
        if Decimal("0.09")
        <= Decimal(row["threshold"])
        <= Decimal("0.11")
    ]

    assert detail

    output.mkdir(parents=True, exist_ok=False)

    # Figure 1: False-positive threshold analysis.

    fig, ax = plt.subplots(figsize=(12, 6.75))

    ax.plot(
        [float(r["threshold"]) for r in fpr],
        [float(r["fpr_percent"]) for r in fpr],
        color="tab:blue",
        label="Offline score classification"
    )

    for threshold, label in THRESHOLDS:
        ax.axvline(
            threshold,
            linestyle="--",
            color="tab:blue",
            linewidth=1,
            label=label
        )

    ax.set_title("False-positive rate vs. risk threshold")
    ax.set_xlabel("Hypothetical risk threshold")
    ax.set_ylabel("False-positive rate (%)")
    ax.set_xlim(0, 1)
    ax.set_ylim(-3, 103)
    ax.grid(alpha=0.25)
    ax.legend(loc="upper right")

    save_figure(
        fig, output,
        "Section8_False_Positive_Threshold.png",
        200
    )

    # Figure 2: Full threshold sensitivity.

    fig, ax = plt.subplots(figsize=(11.1, 4.95))

    ax.plot(
        [float(r["threshold"]) for r in sensitivity],
        [float(r["detection_pct"]) for r in sensitivity],
        color="tab:blue",
        label="Automated workload detection"
    )

    ax.plot(
        [float(r["threshold"]) for r in sensitivity],
        [float(r["FPR_pct"]) for r in sensitivity],
        color="tab:orange",
        label="Legitimate workload FPR"
    )

    for threshold, _ in THRESHOLDS:
        ax.axvline(
            threshold,
            linestyle=":",
            color="gray",
            linewidth=1
        )

        ax.text(
            threshold + 0.008,
            80,
            f"{threshold:.2f}"
        )

    ax.set_xlabel("Hypothetical risk threshold")
    ax.set_ylabel("Rate (%)")
    ax.set_xlim(0, 1)
    ax.set_ylim(-3, 103)
    ax.grid(alpha=0.25)
    ax.legend(loc="upper right")

    save_figure(
        fig, output,
        "Threshold_Sensitivity.png",
        200
    )

    # Figure 3: Detailed threshold sensitivity.

    fig, ax = plt.subplots(figsize=(11.1, 4.65))

    ax.plot(
        [float(r["threshold"]) for r in detail],
        [float(r["detection_pct"]) for r in detail],
        marker="o",
        color="tab:blue",
        label="Automated workload detection"
    )

    ax.plot(
        [float(r["threshold"]) for r in detail],
        [float(r["FPR_pct"]) for r in detail],
        marker="s",
        color="tab:orange",
        label="Legitimate workload FPR"
    )

    ax.set_xlabel("Hypothetical risk threshold")
    ax.set_ylabel("Rate (%)")
    ax.set_xlim(0.089, 0.111)
    ax.set_ylim(-3, 103)
    ax.grid(alpha=0.25)
    ax.legend(loc="upper right")

    save_figure(
        fig, output,
        "Threshold_Sensitivity_Detail.png",
        200
    )

    print("\nFPR threshold observations:", len(fpr))
    print("Sensitivity observations:", len(sensitivity))
    print("Detailed sensitivity observations:", len(detail))
    print("Figures generated: 3")
    print("Overall: PASS")


if __name__ == "__main__":
    main()
