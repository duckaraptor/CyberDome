"""Reconstruct automated workload intensity figures."""

import argparse
import csv
import json
from decimal import Decimal
from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[2]

ANALYSIS = ROOT / "analysis"

RUNS = (
    ROOT / "results/section-6"
    / "scenario-3-extension/runs"
)

MEDIUM_THRESHOLD = Decimal("0.30")


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--output",
        required=True,
        type=Path
    )

    args = parser.parse_args()
    output = args.output.expanduser().resolve()

    with (ANALYSIS / "Threshold_Automated_Data.csv").open(
        encoding="utf-8-sig", newline=""
    ) as f:
        rows = list(csv.DictReader(f))

    assert len(rows) == 640

    intensities = [20, 100, 200]

    detection_rates = []
    mean_risks = []
    maximum_risks = []

    for rpm in intensities:

        selected = [
            row for row in rows
            if int(row["rpm"]) == rpm
        ]

        assert len(selected) == rpm * 2

        scores = [
            Decimal(row["risk_score"])
            for row in selected
        ]

        assert all(0 <= score <= 1 for score in scores)

        for repetition in [1, 2]:

            run = f"B-detection-{rpm}-{repetition:02d}"

            run_scores = [
                Decimal(row["risk_score"])
                for row in selected
                if row["run"] == run
            ]

            assert len(run_scores) == rpm

            summary = json.loads(
                (RUNS / run / "analysis.json").read_text(),
                parse_float=Decimal
            )

            assert summary["verified"] is True
            assert summary["complete"] is True
            assert summary["scored"] == rpm
            assert summary["target_rpm"] == rpm

            detected = sum(
                score >= MEDIUM_THRESHOLD
                for score in run_scores
            )

            assert detected == summary["detected"]
            assert max(run_scores) == summary["max_risk"]

            mean = sum(run_scores) / len(run_scores)

            assert abs(
                mean - Decimal(str(summary["mean_risk"]))
            ) <= Decimal("0.000001")

        detected = sum(
            score >= MEDIUM_THRESHOLD
            for score in scores
        )

        rate = Decimal(detected) * 100 / len(scores)
        mean = sum(scores) / len(scores)
        maximum = max(scores)

        detection_rates.append(float(rate))
        mean_risks.append(float(mean))
        maximum_risks.append(float(maximum))

        print(f"\nTarget RPM: {rpm}")
        print("Observations:", len(scores))
        print("Threshold exceedances:", detected)
        print("Detection rate (%):", rate)
        print("Mean risk:", mean)
        print("Maximum risk:", maximum)

    output.mkdir(parents=True, exist_ok=False)

    # Figure 1: Detection intensity.

    fig, ax = plt.subplots(figsize=(11.1, 5.4))

    ax.plot(
        intensities,
        detection_rates,
        marker="o",
        color="tab:blue",
        label="Detection rate"
    )

    ax.set_xlabel("Target requests per minute")
    ax.set_ylabel("Detection rate (%)")
    ax.set_xticks(intensities)
    ax.set_ylim(-3, 100)
    ax.grid(alpha=0.25)
    ax.legend(loc="upper right")

    fig.tight_layout()

    with (output / "Section8_Detection_Intensity.png").open(
        "xb"
    ) as f:
        fig.savefig(f, format="png", dpi=200)

    plt.close(fig)

    # Figure 2: Risk intensity.

    fig, ax = plt.subplots(figsize=(11.1, 5.4))

    ax.plot(
        intensities,
        mean_risks,
        marker="o",
        color="tab:blue",
        label="Mean risk"
    )

    ax.plot(
        intensities,
        maximum_risks,
        marker="o",
        color="tab:orange",
        label="Maximum risk"
    )

    ax.plot(
        intensities,
        [float(MEDIUM_THRESHOLD)] * len(intensities),
        marker="o",
        linestyle="--",
        color="tab:green",
        label="MEDIUM threshold"
    )

    ax.set_xlabel("Target requests per minute")
    ax.set_ylabel("Risk score")
    ax.set_xticks(intensities)
    ax.set_ylim(0, 0.35)
    ax.grid(alpha=0.25)
    ax.legend(loc="lower left")

    fig.tight_layout()

    with (output / "Section8_Risk_Intensity.png").open(
        "xb"
    ) as f:
        fig.savefig(f, format="png", dpi=200)

    plt.close(fig)

    print("\nGenerated: Section8_Detection_Intensity.png")
    print("Generated: Section8_Risk_Intensity.png")
    print("Figures generated: 2")
    print("Overall: PASS")


if __name__ == "__main__":
    main()
