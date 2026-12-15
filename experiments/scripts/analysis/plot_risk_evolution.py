"""Reconstruct the four scenario risk evolution figures."""

import argparse
import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[2]
ANALYSIS = ROOT / "analysis"

SCENARIOS = {
    1: "Credential compromise simulation",
    2: "Privilege abuse",
    3: "High-frequency requests",
    4: "Context change"
}

EXPECTED_COUNTS = {
    1: 9,
    2: 12,
    3: 72,
    4: 9
}


def main():
    parser = argparse.ArgumentParser(
        description="Generate scenario risk evolution figures."
    )

    parser.add_argument(
        "--output",
        required=True,
        type=Path
    )

    args = parser.parse_args()
    output = args.output.expanduser().resolve()

    with (ANALYSIS / "Section8_Risk_Data.csv").open(
        encoding="utf-8-sig", newline=""
    ) as f:
        rows = list(csv.DictReader(f))

    assert len(rows) == 102

    output.mkdir(parents=True, exist_ok=False)

    for scenario, title in SCENARIOS.items():

        selected = [
            row for row in rows
            if int(row["scenario"]) == scenario
        ]

        assert len(selected) == EXPECTED_COUNTS[scenario]

        selected.sort(
            key=lambda row: (
                float(row["elapsed_seconds"]),
                int(row["request_id"])
            )
        )

        elapsed = [
            float(row["elapsed_seconds"]) / 60
            for row in selected
        ]

        risk = [
            float(row["risk_score"])
            for row in selected
        ]

        fig, ax = plt.subplots(figsize=(11, 5.225))

        ax.plot(
            elapsed,
            risk,
            color="tab:blue",
            marker="o",
            markersize=3,
            linewidth=1.2,
            label="Recorded risk"
        )

        for threshold, label in [
            (0.30, "MEDIUM threshold"),
            (0.55, "HIGH threshold"),
            (0.80, "CRITICAL threshold")
        ]:
            ax.axhline(
                threshold,
                color="tab:blue",
                linestyle=":",
                linewidth=1,
                label=label
            )

        markers = [
            ("full", "Full reauthentication required",
             "tab:blue"),
            ("otp", "OTP required", "tab:orange"),
            ("passed", "Step-up passed", "tab:green")
        ]

        for step, label, color in markers:

            events = [
                row for row in selected
                if row["step_up"] == step
            ]

            if events:
                ax.scatter(
                    [
                        float(row["elapsed_seconds"]) / 60
                        for row in events
                    ],
                    [
                        float(row["risk_score"])
                        for row in events
                    ],
                    marker="^",
                    s=55,
                    color=color,
                    label=label,
                    zorder=5
                )

        ax.set_title(f"Scenario {scenario}: {title}")
        ax.set_xlabel("Elapsed time (min)")
        ax.set_ylabel("Risk score")
        ax.set_ylim(0, 1)
        ax.legend(loc="upper right", fontsize=8)

        fig.tight_layout()

        path = output / f"Section8_Risk_Scenario_{scenario}.png"

        with path.open("xb") as f:
            fig.savefig(f, format="png", dpi=160)

        plt.close(fig)

        print(
            f"Generated: {path.name} "
            f"({len(selected)} observations)"
        )

    print("\nFigures generated: 4")
    print("Overall: PASS")


if __name__ == "__main__":
    main()
