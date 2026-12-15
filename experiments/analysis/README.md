# Analysis and Verification

## Archived datasets

| File | Content |
|---|---|
| Section8_Risk_Data.csv | 102 scenario observations |
| Section8_FPR_Data.csv | 1415 legitimate workload observations |
| Section8_FPR_Thresholds.csv | 101 FPR threshold calculations |
| Threshold_Automated_Data.csv | 640 automated workload observations |
| Threshold_Sensitivity.csv | 119 sensitivity calculations |
| Scenario3_Baseline_Adaptation.csv | Six formal adaptation runs |

## Verification commands

Run from the repository root:

    python experiments/scripts/analysis/verify_source_data.py
    python experiments/scripts/analysis/verify_scenario_data.py
    python experiments/scripts/analysis/verify_analysis.py

Source-data verification covers 2157 risk observations:

- 102 scenario observations.
- 1415 legitimate workload observations.
- 640 automated workload observations.

Scenario verification additionally checks 714 field values.

Six elapsed-time values contain negligible floating-point
differences. The maximum difference is 2e-13 seconds,
within the tolerance of 0.000001 seconds.

Policy Engine outcomes are distinguished from subsequent Web UI
outcomes. Request 91 includes an additional Web UI denial.

## Reconstruct threshold calculations

    python experiments/scripts/analysis/generate_threshold_analysis.py --output /tmp/cyberdome-threshold-reproduction

Use a new output directory for each reconstruction.

Threshold classification uses risk scores greater than or equal
to the hypothetical threshold.

The standard FPR grid contains 101 values.
The sensitivity calculation reuses the archived grid of 119 values.

The reconstruction was compared against 220 archived threshold rows.
Integer classification counts matched, with only accepted
percentage rounding differences.

## Interpretation and limitations

Threshold analysis is retrospective and does not replay the
complete authorization policy or adaptive learning process.

Automated workload detection refers to threshold exceedance
for simulated automated requests, not a validated true-positive
rate for real malicious activity.

The legitimate workload FPR is an offline score-classification
measure, not necessarily the operational false-positive rate.

Automated server risk scores and baseline adaptation values
were extracted from the private original runtime archives.

The published extracts exclude user identifiers.

Independent verification of these extracts against the complete
original runtime archives requires access to the private material.
