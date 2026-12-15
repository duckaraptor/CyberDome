# Section 6: Adaptive Risk Scenarios

## Scenario experiments

| Scenario | Description | Observations |
|---|---|---:|
| 1 | Credential compromise simulation | 9 |
| 2 | Privilege abuse | 12 |
| 3 | High-frequency requests | 72 |
| 4 | Context change | 9 |

The archived scenario logs contain cumulative runtime histories.

Records from different scenario archives must not automatically
be treated as independent observations.

The scenario analysis dataset selects the relevant request IDs.

The verification script checks selected observations against
risk events and Policy Engine audit records.

## Scenario 3 extension

Additional automated workload experiments evaluated three
target request intensities:

- 20 requests per minute.
- 100 requests per minute.
- 200 requests per minute.

Two formal repetitions were conducted at each intensity.

Each run included ten warmup requests, followed by the measured
workload. Warmup requests are excluded from the detection
and threshold analysis datasets.

The six formal runs contain 640 measured observations.

At the configured MEDIUM threshold of 0.30, none of these
observations reached or exceeded the threshold.

The maximum observed risk score was 0.105.

The learned baseline adapted to the workload intensity.

This observation does not independently establish that an
attacker can manipulate or poison the adaptive risk model.

## Experimental script

    experiments/scripts/section-6/run_detection.py

The original workflow requires the private runtime baseline,
compatible identity-provider accounts and application services.

The script uses CYBERDOME_EXPERIMENT_ROOT and validates the
original risk-profile hash.

Use the experimental execution environment with Playwright
installed, rather than the analysis-only environment.

After configuring the environment variable, inspect options:

    python experiments/scripts/section-6/run_detection.py --help

The archived results can be analyzed without rerunning workloads.

## Laboratory simulation

Country changes were simulated through laboratory mechanisms,
rather than physical relocation or an actual IP change.

Relevant environment variables:

- CYBERDOME_LAB_MODE
- CYBERDOME_TEST_COUNTRY

Laboratory simulation should only be enabled in an isolated
experimental environment.

The original manual scenario procedures are not all available
as standalone executable scripts.

## Detection script execution examples

The following command-line options were verified:

- --pilot: execute the pilot workload.
- --all: execute the formal workload sequence.
- --analyze: analyze locally archived detection runs.

Example commands from the repository root:

    venv/bin/python experiments/scripts/section-6/run_detection.py --pilot

    venv/bin/python experiments/scripts/section-6/run_detection.py --all

    venv/bin/python experiments/scripts/section-6/run_detection.py --analyze

These commands require the original experimental prerequisites.

The formal sequence requires a successfully completed pilot.

The analysis option operates on the local experimental archive
and is distinct from the standalone published analysis scripts.

The detection workflow requires the original baseline hash,
compatible test accounts and available application services.

Do not execute these commands against an existing experiment
archive without reviewing output paths and existing run IDs.
