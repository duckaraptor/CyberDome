"""Reconstruct the response volume comparison figure."""

import argparse
import json
from pathlib import Path
from statistics import mean
from collections import Counter
from math import isclose, isfinite

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "results"


def measured_times(data):

    requests = data["requests"]

    warmup = [
        r for r in requests
        if r["phase"] == "warmup"
    ]

    measured = [
        r for r in requests
        if r["phase"] == "measured"
    ]

    assert len(warmup) == 10
    assert len(requests) == len(warmup) + len(measured)

    times = [
        float(r["response_time_ms"])
        for r in measured
    ]

    assert all(
        isfinite(t) and t >= 0 for t in times
    )

    return measured, times


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--output",
        required=True,
        type=Path
    )

    args = parser.parse_args()
    output = args.output.expanduser().resolve()

    volume = sorted(
        (RESULTS / "section-8").rglob("*results.json")
    )

    resource = sorted(
        path
        for path in (RESULTS / "section-7").rglob(
            "*results.json"
        )
        if "-resource-" in path.name
        and "-pilot-" not in str(path)
    )

    assert len(volume) == 9
    assert len(resource) == 10

    points = []

    # Section 8: formal and exploratory volume runs.

    for path in volume:

        data = json.loads(path.read_text())
        summary = data["summary"]

        run = path.name.removesuffix("_results.json")
        system = run[0]

        assert system in ("A", "B")

        measured, times = measured_times(data)

        target = summary["target_requests_per_second"]

        assert target in (1, 3, 20)

        assert len(measured) == summary["requests_attempted"]
        assert len(times) == summary["requests_completed"]

        assert summary["request_errors"] == 0

        # Reproduce the archived successful-request latency.
        successful = [
            r for r in measured
            if str(r["http_status"]) == "200"
            and r["decision"] == "ALLOW"
        ]

        successful_times = [
            float(r["response_time_ms"])
            for r in successful
        ]

        assert successful_times

        assert (
            len(successful)
            == summary["requests_successful"]
        )

        assert (
            len(measured) - len(successful)
            == summary["requests_not_allowed"]
        )

        average = mean(successful_times)

        assert isclose(
            average,
            summary["average_response_time_ms"],
            rel_tol=0,
            abs_tol=0.000001
        )

        assert (
            summary["requests_attempted"]
            + summary["missed_slots"]
            + summary["unprocessed_slots"]
            == summary["requests_expected"]
        )

        if "-pilot-" in run:

            if summary["completed_successfully"]:
                category = "Complete pilot"
            else:
                category = "Incomplete pilot"

        else:

            assert summary["completed_successfully"]
            assert target == 1

            category = "Formal volume"

        if category != "Incomplete pilot":

            assert summary["workload_completed"]
            assert summary["missed_slots"] == 0
            assert summary["unprocessed_slots"] == 0
            assert summary["requests_not_allowed"] == 0

        points.append({
            "run": run,
            "system": system,
            "target_rps": target,
            "mean_response_ms": average,
            "category": category
        })

        print(
            f"PASS: {run} | "
            f"{category} | "
            f"{target} RPS | "
            f"{average:.6f} ms"
        )

    # Section 7: formal Experiment 1B resource runs.
    # These used a sequential workload scheduled at 3 RPS.

    for path in resource:

        data = json.loads(path.read_text())

        run = path.name.removesuffix("_results.json")
        system = run[0]

        assert system in ("A", "B")

        measured, times = measured_times(data)

        assert len(measured) == 180
        assert len(times) == 180

        assert all(
            str(r["http_status"]) == "200"
            and r["decision"] == "ALLOW"
            for r in measured
        )

        average = mean(times)

        points.append({
            "run": run,
            "system": system,
            "target_rps": 3,
            "mean_response_ms": average,
            "category": "Formal resource (1B)"
        })

        print(
            f"PASS: {run} | "
            f"Formal resource (1B) | "
            f"3 RPS | "
            f"{average:.6f} ms"
        )

    assert len(points) == 19
    assert len({p["run"] for p in points}) == 19

    counts = Counter(
        p["category"] for p in points
    )

    assert counts == {
        "Formal volume": 3,
        "Formal resource (1B)": 10,
        "Complete pilot": 3,
        "Incomplete pilot": 3
    }

    output.mkdir(parents=True, exist_ok=False)

    colors = {
        "A": "tab:blue",
        "B": "tab:orange"
    }

    markers = {
        "Formal volume": "o",
        "Formal resource (1B)": "s",
        "Complete pilot": "o",
        "Incomplete pilot": "x"
    }

    fig, ax = plt.subplots(figsize=(11, 5.1857142857))

    for system in ("A", "B"):

        for category, marker in markers.items():

            selected = [
                p for p in points
                if p["system"] == system
                and p["category"] == category
            ]

            if not selected:
                continue

            ax.scatter(
                [
                    p["target_rps"]
                    + (-0.15 if system == "A" else 0.15)
                    for p in selected
                ],
                [p["mean_response_ms"] for p in selected],
                **(
                    {
                        "facecolors": "none",
                        "edgecolors": colors[system]
                    }
                    if category == "Complete pilot"
                    else {"color": colors[system]}
                ),
                marker=marker,
                s=55,
                alpha=0.85,
                label=f"System {system}: {category}"
            )

    ax.set_xlabel("Target requests per second")
    ax.set_ylabel("Mean successful response time (ms)")
    ax.set_xticks([1, 3, 20])
    ax.set_ylim(0, 700)
    ax.grid(alpha=0.25)

    ax.legend(
        loc="upper left",
        fontsize=8
    )

    fig.tight_layout()

    path = output / "Section8_Response_Volume.png"

    with path.open("xb") as f:
        fig.savefig(f, format="png", dpi=140)

    plt.close(fig)

    print("\n--- Response volume verification ---")

    for category, count in counts.items():
        print(f"{category}: {count}")

    print("Verified runs:", len(points))
    print("Generated:", path.name)
    print("Figures generated: 1")
    print("Overall: PASS")


if __name__ == "__main__":
    main()
