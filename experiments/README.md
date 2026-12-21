# CyberDome Experimental Reproducibility

This directory preserves the experimental material used to evaluate
CyberDome's static and adaptive Zero Trust authorization mechanisms.

System A is static authorization: Task 1's policies (`riskMode: static`), with no MFA prompts.
System B represents adaptive risk-based authorization.
System A+MFA (`riskMode: static-mfa`) is the third system, added on
19 December 2026. It asks for an OTP once per session on admin pages.

Correction (2026-12-21): this README first said that System A is
"static authorization with MFA support" and runs in `static-mfa` mode.
All 23 System A runs recorded `mode: static`, so the data is plain Task 1,
which is what Task 2 compares. Only the text was wrong.

## Repository structure

| Directory | Purpose |
|---|---|
| analysis/ | Analysis datasets and threshold calculations |
| baseline/ | Pseudonymized baseline reference material |
| config/ | The lab policy configuration that every run starts from |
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

The lab configuration is kept in `config/policyConfiguration.lab.yml`.
On the original branch it was committed as the app's own
`policyConfiguration.yml`, which made the app start in adaptive mode
for everyone. Since 2026-12-21, `policyConfiguration.yml` has the app's
defaults again, and `prepare_run.py` copies the lab configuration over
it before each run. Lab mode itself is explained in `docs/lab-mode.md`.

## Two sets of results

The results in `results/` come from the first runs, from 26 November to
9 December 2026, with the code at the experimental application commit
above. We keep all of them.

After those runs, the code changed in two ways that matter for the results:

1. **The burst fix (2026-12-21, PR #6).** The Scenario 3 extension showed
   that System B never flagged request bursts: the risk stayed at or below
   0.105, even at 200 requests per minute. The cause was in the risk model.
   It learned the user's usual number of requests on every allowed request,
   so the usual number followed the burst. Now it is learned once per
   finished 5-minute window. This changes the access frequency feature (F1)
   for every System B request, so **every System B run has to be done again**.
   The full explanation is in `docs/risk-model.md`, "Why the usual request
   rate is learned per window".
2. **System A+MFA (2026-12-19, PR #5)** became the third system. It needs a
   new experiment that counts MFA prompts per session.

What this means for each part of the archive:

| Results | Status |
|---|---|
| System A, all sections | Still valid. Static mode doesn't use the risk model, so the fix doesn't change it. Not run again |
| System B, all sections | Kept as the first results. Run again with the fixed code, in a separate folder |
| Scenario 3 extension | Kept. It is the result that showed the flaw |
| System A+MFA on the existing experiments | Same as System A, because no existing run opens an admin page that the user's role allows (`docs/system-a-mfa.md`). Not run |
| Prompt count and admin attack (new) | New runs in all three systems |

The new runs go in `results/after-fix/`, with the same layout as `results/`.
The report shows the first and the new System B results side by side where
they differ, and bases its conclusions on the new ones.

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
