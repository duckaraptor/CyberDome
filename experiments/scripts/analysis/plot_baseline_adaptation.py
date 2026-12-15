"""Reconstruct the baseline adaptation figure."""

import argparse
import csv
from decimal import Decimal
from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[2]
ANALYSIS = ROOT / "analysis"


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--output",
        required=True,
        type=Path
    )

    args = parser.parse_args()
    output = args.output.expanduser().resolve()

    with (
        ANALYSIS / "Scenario3_Baseline_Adaptation.csv"
    ).open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))

    assert len(rows) == 6
    assert len({row["run"] for row in rows}) == 6

    intensities = [20, 100, 200]

    initial_values = []
    final_values = []

    for rpm in intensities:

        selected = [
            row for row in rows
            if int(row["target_rpm"]) == rpm
        ]

        assert len(selected) == 2

        assert {
            int(row["repetition"])
            for row in selected
        } == {1, 2}

        for row in selected:

            repetition = int(row["repetition"])

            assert row["run"] == (
                f"B-detection-{rpm}-{repetition:02d}"
            )

            assert (
                int(row["final_requests"])
                - int(row["initial_requests"])
                == rpm + 10
            )

        initial = [
            Decimal(row["initial_usual_requests"])
            for row in selected
        ]

        final = [
            Decimal(row["final_usual_requests"])
            for row in selected
        ]

        assert initial[0] == initial[1]
        assert final[0] == final[1]

        assert all(
            value.is_finite() and value >= 0
            for value in initial + final
        )

        initial_mean = sum(initial) / len(initial)
        final_mean = sum(final) / len(final)

        initial_values.append(float(initial_mean))
        final_values.append(float(final_mean))

        print(f"\nTarget RPM: {rpm}")
        print("Formal repetitions:", len(selected))
        print("Initial baseline:", initial_mean)
        print("Final baseline:", final_mean)
        print("Repetition consistency: PASS")

    assert len(set(initial_values)) == 1

    output.mkdir(parents=True, exist_ok=False)

    fig, ax = plt.subplots(figsize=(11.1, 5.4))

    ax.plot(
        intensities,
        initial_values,
        marker="o",
        color="tab:blue",
        label="Initial baseline"
    )

    ax.plot(
        intensities,
        final_values,
        marker="o",
        color="tab:orange",
        label="Final baseline"
    )

    ax.set_xlabel("Target requests per minute")
    ax.set_ylabel("Learned baseline (usual_requests)")
    ax.set_xticks(intensities)
    ax.set_ylim(0, 220)
    ax.grid(alpha=0.25)
    ax.legend(loc="upper left")

    fig.tight_layout()

    path = output / "Scenario3_Baseline_Adaptation.png"

    with path.open("xb") as f:
        fig.savefig(f, format="png", dpi=200)

    plt.close(fig)

    print("\nGenerated:", path.name)
    print("Formal runs:", len(rows))
    print("Figures generated: 1")
    print("Overall: PASS")


if __name__ == "__main__":
    main()
