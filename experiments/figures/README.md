# Experimental Figures

This directory contains 11 original figures and 11 reconstructed
figures.

Original figures preserve the original experimental presentation.

Reconstructed figures were generated using archived datasets
and Python visualization scripts.

## Reconstruction commands

Run from the repository root with the analysis environment active.
Each command requires a new output directory.

    python experiments/scripts/analysis/plot_risk_evolution.py --output /tmp/cyberdome-scenarios

    python experiments/scripts/analysis/plot_detection_intensity.py --output /tmp/cyberdome-intensity

    python experiments/scripts/analysis/plot_baseline_adaptation.py --output /tmp/cyberdome-baseline

    python experiments/scripts/analysis/plot_response_volume.py --output /tmp/cyberdome-volume

    python experiments/scripts/analysis/plot_threshold_analysis.py --output /tmp/cyberdome-threshold-figures

## Figure inventory

| Figure | Source |
|---|---|
| Section8_Risk_Scenario_1.png | Scenario risk dataset |
| Section8_Risk_Scenario_2.png | Scenario risk dataset |
| Section8_Risk_Scenario_3.png | Scenario risk dataset |
| Section8_Risk_Scenario_4.png | Scenario risk dataset |
| Section8_Detection_Intensity.png | Automated workload dataset |
| Section8_Risk_Intensity.png | Automated workload dataset |
| Scenario3_Baseline_Adaptation.png | Baseline adaptation dataset |
| Section8_Response_Volume.png | Section 7 and 8 results |
| Section8_False_Positive_Threshold.png | FPR threshold dataset |
| Threshold_Sensitivity.png | Threshold sensitivity dataset |
| Threshold_Sensitivity_Detail.png | Detailed sensitivity interval |

## Presentation differences

The reconstructed figures are not pixel-identical to the originals.

Differences include fonts, markers, legends, line styles and layout.

Scenario figures distinguish OTP, full reauthentication and
successful step-up events.

The baseline adaptation figure identifies the learned profile
parameter as usual_requests.

The response volume figure uses mean successful response time,
including only HTTP 200 and ALLOW observations.

System A and System B are horizontally separated for readability.
This does not change their actual target request rates.

Complete and incomplete pilot runs are displayed separately.

Some individual markers overlap because measured values are close.

All 11 reconstructed figures were visually compared with their
original counterparts. Numerical verification was performed
separately.
