# CyberDome Experimental Reproducibility

This directory preserves the experimental material used to evaluate
CyberDome's static and adaptive Zero Trust authorization mechanisms.

System A represents static authorization with MFA support.
System B represents adaptive risk-based authorization.

## Repository structure

| Directory | Purpose |
|---|---|
| analysis/ | Analysis datasets and threshold calculations |
| baseline/ | Pseudonymized baseline reference material |
| figures/original/ | Original experimental figures |
| figures/reconstructed/ | Reconstructed experimental figures |
| results/section-6/ | Scenario and detection experiments |
| results/section-7/ | Comparative system experiments |
| results/section-8/ | Response volume experiments |
| scripts/ | Experimental and analysis scripts |

## Experimental implementation

Original base commit:

`efce1732b77879ccb47d6b6f2d2b94bab30f0301`

Experimental application commit:

`6fcf3104aad2a7e670c024c47761fe6b0318c4e5`

The experimental changes include laboratory country simulation,
authorization latency instrumentation and policy configuration.

The experimental configuration should not automatically be treated
as the final production configuration.

## Analysis environment

The analysis scripts were tested using Python 3.11.0.

Run the following commands from the repository root:

    python3 -m venv .venv-analysis
    source .venv-analysis/bin/activate
    python -m pip install -r experiments/requirements-analysis.txt
    python -m pip check

The analysis environment is separate from the application and
experimental execution environments.

## Quick verification

    python experiments/scripts/analysis/verify_source_data.py
    python experiments/scripts/analysis/verify_scenario_data.py
    python experiments/scripts/analysis/verify_analysis.py

These commands verify the archived risk observations, scenario
fields and threshold calculations.

## Reproducibility scope

The archive supports verification and reconstruction of available
experimental results without starting CyberDome.

Re-executing the original experiments requires compatible test
accounts, supporting services and a local runtime baseline.

The pseudonymized baseline is not a complete restorable environment.

Reconstructed figures preserve the experimental results but are
not intended to be pixel-identical to the original figures.

See the individual README files for further instructions.

## Original experimental execution environment

The following installed versions were verified in the original
application environment:

| Dependency | Version |
|---|---|
| Playwright | 1.65.3 |
| psutil | 7.2.2 |
| Flask | 3.1.3 |
| Requests | 2.34.2 |
| PyYAML | 6.0.3 |
| Docker | 29.8.2 |
| Docker Compose | 5.6.0 |

These versions document the inspected environment.
They are not a complete application dependency lockfile.

The original experiments used a macOS laboratory environment
with Docker-hosted supporting services.

The application environment must be configured separately
from the analysis environment.

The command-line help of all seven experimental Python entry
points was successfully checked.

This confirms dependency availability and command-line
argument parsing, not full experimental replication.
