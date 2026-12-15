"""Verify analysis observations against archived experiment data."""

import csv
import json
import re
from decimal import Decimal
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[2]
ANALYSIS = ROOT / "analysis"
RESULTS = ROOT / "results"


def load_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def load_json(path):
    return json.loads(
        path.read_text(), parse_float=Decimal
    )


def load_jsonl(path):
    return [
        json.loads(line, parse_float=Decimal)
        for line in path.read_text().splitlines()
        if line.strip()
    ]


def parse_risk(value):
    match = re.fullmatch(
        r"\s*(\d+(?:\.\d+)?)"
        r"(?:\s*[\s,;:/()\-]*"
        r"(?:LOW|MEDIUM|HIGH|CRITICAL)\)?)?\s*",
        str(value),
        re.IGNORECASE
    )

    assert match, "Missing or invalid risk value"

    risk = Decimal(match.group(1))
    assert 0 <= risk <= 1

    return risk


def add(index, key, risk):
    assert key not in index, f"Duplicate key: {key}"
    index[key] = parse_risk(risk)


def compare(rows, index, fields, exact_set=False):
    seen = set()

    for row in rows:
        key = tuple(row[field] for field in fields)

        assert key not in seen
        assert key in index, f"Missing source: {key}"

        expected = Decimal(row["risk_score"])

        assert index[key] == expected, (
            f"Risk mismatch: {key}"
        )

        seen.add(key)

    if exact_set:
        assert seen == set(index), (
            "Analysis and eligible source IDs differ"
        )

    return len(seen)


def verify_scenarios():
    rows = load_csv(
        ANALYSIS / "Section8_Risk_Data.csv"
    )

    index = {}

    for scenario in range(1, 5):
        path = (
            RESULTS / "section-6"
            / f"scenario-{scenario}"
            / "risk_events.jsonl"
        )

        for record in load_jsonl(path):
            request_id = str(record.get("request_id"))

            if not request_id.isdigit():
                continue

            add(
                index,
                (str(scenario), request_id),
                record["risk"]
            )

    count = compare(
        rows, index, ["scenario", "request_id"]
    )

    assert count == 102

    assert Counter(
        row["scenario"] for row in rows
    ) == {"1": 9, "2": 12, "3": 72, "4": 9}

    print("PASS: Scenario risk values (102/102)")
    return count


def verify_legitimate():
    rows = load_csv(
        ANALYSIS / "Section8_FPR_Data.csv"
    )

    index = {}
    root = RESULTS / "section-7/system-b"

    for experiment, category, runs, expected in [
        ("1A", "performance", 5, 100),
        ("1B", "resource", 5, 180),
        ("3A", "security", 3, 5)
    ]:
        for number in range(1, runs + 1):
            folder = f"{category}-{number:02d}"
            run = f"B-{folder}"

            records = load_json(
                root / folder / f"{run}_results.json"
            )["requests"]

            if experiment in ("1A", "1B"):
                eligible = [
                    r for r in records
                    if r.get("phase") == "measured"
                ]
            else:
                eligible = [
                    r for r in records
                    if r.get("ground_truth") == "legitimate"
                ]

                assert all(
                    r.get("classification") == "TN"
                    for r in eligible
                )

            assert len(eligible) == expected

            for record in eligible:
                request_id = str(record["request_id"])

                assert request_id.isdigit()
                assert record["decision"] == "ALLOW"
                assert str(record["http_status"]) == "200"

                add(
                    index,
                    (experiment, run, request_id),
                    record["risk"]
                )

            print(f"PASS: {run} ({expected})")

    count = compare(
        rows,
        index,
        ["experiment", "run", "request_id"],
        exact_set=True
    )

    assert count == 1415

    print("PASS: Legitimate risk values (1415/1415)")
    return count


def verify_automated():
    rows = load_csv(
        ANALYSIS / "Threshold_Automated_Data.csv"
    )

    root = (
        RESULTS / "section-6/scenario-3-extension"
    )

    server = load_csv(
        root / "server_risk_scores.csv"
    )

    index = {}

    for record in server:
        assert record["request_id"].isdigit()

        add(
            index,
            (record["run"], record["request_id"]),
            record["risk_score"]
        )

    expected_keys = set()

    for rpm in [20, 100, 200]:
        for repetition in [1, 2]:
            run = f"B-detection-{rpm}-{repetition:02d}"
            folder = root / "runs" / run

            client = load_json(folder / "client.json")
            analysis = load_json(folder / "analysis.json")

            assert analysis["verified"] is True
            assert analysis["complete"] is True
            assert analysis["target_rpm"] == rpm
            assert analysis["scored"] == rpm

            measured = [
                r for r in client
                if r["phase"] == "measured"
            ]

            assert len(measured) == rpm

            keys = {
                (run, str(r["id"]))
                for r in measured
            }

            assert len(keys) == rpm
            assert not expected_keys.intersection(keys)

            expected_keys.update(keys)

            selected = [
                r for r in rows if r["run"] == run
            ]

            assert len(selected) == rpm

            assert all(
                int(r["rpm"]) == rpm for r in selected
            )

            for record in measured:
                key = (run, str(record["id"]))

                assert key in index

                client_risk = parse_risk(record["risk"])
                server_risk = index[key]

                assert abs(
                    client_risk - server_risk
                ) <= Decimal("0.0005")

            print(f"PASS: {run} ({rpm})")

    assert expected_keys == set(index)

    count = compare(
        rows,
        index,
        ["run", "request_id"],
        exact_set=True
    )

    assert count == 640

    print("PASS: Automated risk values (640/640)")
    return count


def main():
    print("--- Scenario verification ---")
    scenarios = verify_scenarios()

    print("\n--- Legitimate workload verification ---")
    legitimate = verify_legitimate()

    print("\n--- Automated workload verification ---")
    automated = verify_automated()

    total = scenarios + legitimate + automated

    assert total == 2157

    print("\n--- Overall source verification ---")
    print("Scenario observations:", scenarios)
    print("Legitimate observations:", legitimate)
    print("Automated observations:", automated)
    print("Total exact risk matches:", total)
    print("Overall: PASS")


if __name__ == "__main__":
    main()
