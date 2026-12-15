"""Verify all fields in the archived scenario analysis."""

import csv
import json
from pathlib import Path
from datetime import datetime
from decimal import Decimal
from collections import Counter

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "results/section-6"
ANALYSIS = ROOT / "analysis"

TIME_TOLERANCE = Decimal("0.000001")

EXPECTED_IDS = {
    1: set(range(87, 96)),
    2: set(range(100, 112)),
    3: set(range(112, 184)),
    4: set(range(184, 193))
}

FIELDS = [
    "scenario",
    "request_id",
    "local_time",
    "elapsed_seconds",
    "risk_score",
    "policy_outcome",
    "step_up"
]


def load_jsonl(path):
    return [
        json.loads(line, parse_float=Decimal)
        for line in path.read_text().splitlines()
        if line.strip()
    ]


def main():
    with (ANALYSIS / "Section8_Risk_Data.csv").open(
        encoding="utf-8-sig", newline=""
    ) as f:
        reader = csv.DictReader(f)
        assert reader.fieldnames == FIELDS
        rows = list(reader)

    assert len(rows) == 102

    totals = Counter()
    max_difference = Decimal("0")

    for scenario, expected_ids in EXPECTED_IDS.items():

        folder = RESULTS / f"scenario-{scenario}"

        selected = [
            r for r in rows
            if r["scenario"] == str(scenario)
        ]

        ids = {int(r["request_id"]) for r in selected}

        assert ids == expected_ids
        assert len(selected) == len(ids)

        risk_index = {}
        audit_index = {}
        extra_audit = []

        for record in load_jsonl(
            folder / "risk_events.jsonl"
        ):
            request_id = record.get("request_id")

            if request_id not in ids:
                continue

            assert request_id not in risk_index
            risk_index[request_id] = record

        for record in load_jsonl(folder / "audit.log"):
            request_id = record.get("request_id")

            if request_id not in ids:
                continue

            if record.get("decided_by") != "Policy Engine":
                extra_audit.append(record)
                continue

            assert request_id not in audit_index
            audit_index[request_id] = record

        assert set(risk_index) == ids
        assert set(audit_index) == ids

        start = min(
            datetime.fromisoformat(r["time"])
            for r in risk_index.values()
        )

        counts = Counter()

        for row in selected:

            request_id = int(row["request_id"])
            risk = risk_index[request_id]
            audit = audit_index[request_id]

            elapsed = Decimal(str(
                (
                    datetime.fromisoformat(risk["time"])
                    - start
                ).total_seconds()
            ))

            audit_step = audit.get("step_up")
            risk_step = risk.get("step_up")

            if audit_step and risk_step:
                assert audit_step == risk_step

            expected = {
                "scenario": str(scenario),
                "request_id": str(risk["request_id"]),
                "local_time": risk["time"],
                "elapsed_seconds": elapsed,
                "risk_score": Decimal(str(risk["risk"])),
                "policy_outcome": audit["outcome"],
                "step_up": audit_step or risk_step or ""
            }

            for field in FIELDS:

                actual = row[field]

                if field in (
                    "elapsed_seconds", "risk_score"
                ):
                    actual = Decimal(actual)

                if field == "elapsed_seconds":
                    difference = abs(
                        actual - expected[field]
                    )

                    max_difference = max(
                        max_difference, difference
                    )

                    if difference == 0:
                        counts["exact"] += 1
                    else:
                        assert difference <= TIME_TOLERANCE
                        counts["precision"] += 1

                else:
                    assert actual == expected[field], (
                        f"Mismatch: scenario {scenario}, "
                        f"request {request_id}, field {field}"
                    )

                    counts["exact"] += 1

            counts["observations"] += 1

        # Preserve the distinction between policy decisions
        # and additional Web UI outcomes.
        if scenario == 1:
            assert len(extra_audit) == 1

            event = extra_audit[0]

            assert event["request_id"] == 91
            assert event["decided_by"] == "Web UI"
            assert event["decision"] == "DENY"
            assert event["outcome"] == "DENY"

            print(
                "PASS: Additional Web UI denial "
                "for request 91"
            )
        else:
            assert not extra_audit

        totals.update(counts)

        print(
            f"PASS: Scenario {scenario} "
            f"({counts['observations']} observations)"
        )

    assert totals["observations"] == 102
    assert totals["exact"] + totals["precision"] == 714

    print("\n--- Overall scenario verification ---")
    print("Observations:", totals["observations"])
    print("Exact field matches:", totals["exact"])
    print("Accepted precision differences:", totals["precision"])
    print("Verified field values:", 714)
    print("Maximum timing difference:", max_difference)
    print("Timing tolerance:", TIME_TOLERANCE)
    print("Overall: PASS")


if __name__ == "__main__":
    main()
