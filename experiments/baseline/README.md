# Experimental Baseline

The pseudonymized directory contains selected reference material
from the experimental runtime baseline.

## Included files

- access_requests.jsonl
- audit.log
- auth_data.json
- known_devices.json
- risk_events.jsonl
- risk_profiles.json

Identifiers were consistently pseudonymized across the selected
baseline and scenario files.

Risk scores, timestamps, policy outcomes and relevant behavioral
features were preserved.

Pseudonymization is not equivalent to anonymization. Exact
timestamps, browser information and behavioral patterns remain.

## Important limitation

This directory is not a complete runnable CyberDome baseline.

The original environment also depended on identity-provider
accounts, user records, authentication events and runtime state.

Pseudonymized identifiers do not necessarily correspond to
accounts in a newly configured Keycloak environment.

The complete original runtime snapshot remains private.

## Preparing new experiments

Use a dedicated laboratory environment with compatible test
accounts, supporting services and a local runtime baseline.

Set CYBERDOME_EXPERIMENT_ROOT to the actual local experiment
directory before running experimental preparation scripts.

Example:

    export CYBERDOME_EXPERIMENT_ROOT=/absolute/path/to/local/experiments

Replace the example path with the actual local path.

The expected baseline location is:

    $CYBERDOME_EXPERIMENT_ROOT/section-7/baseline/runtime-data

Do not substitute the published pseudonymized directory for
this runtime baseline.

The original detection script also checks the original
risk-profile hash. A newly generated baseline may not satisfy
this check.

Such differences must be documented when conducting new
experimental replications.
