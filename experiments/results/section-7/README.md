# Section 7: Comparative Evaluation

Section 7 compares static authorization (System A, `riskMode: static`)
and adaptive risk-based authorization (System B).

Correction (2026-12-21): this README first said that System A has MFA
support and uses `static-mfa` mode. All System A runs used `static`.
See "Two sets of results" in experiments/README.md.

## Experiment inventory

| Experiment | Purpose |
|---|---|
| 1A | Sequential response and authorization performance |
| 1B | Resource usage under scheduled request workload |
| 2 | Authentication performance |
| 3A | Security classification and authorization outcomes |
| 3B | Exploratory adaptive security behavior |

The archive includes formal measurements, pilot attempts,
verification runs and selected experiment metadata.

These categories must be distinguished during analysis.

## Performance experiments

Experiment 1A contains five formal runs per system, with
100 measured requests per run.

Experiment 1B contains five formal runs per system, with
180 measured requests per run at a scheduled rate of 3 RPS.

Warmup requests are excluded from performance calculations.

Resource measurements include Python process monitoring and
Docker container monitoring.

Authorization latency and end-to-end response latency are
different measurements.

## Authentication and security

Authentication experiments used fresh browser contexts.

The formal security classification experiment contains three
runs per system.

Each formal security run includes five legitimate requests,
five role-restricted requests and one anonymous request.

Exploratory adaptive experiments and failed pilot attempts
must not be merged into formal classification totals.

## Available scripts

Located in experiments/scripts/section-7/:

- benchmark.js
- benchmark_final.js
- benchmark_final_v1.js
- benchmark_pilot.js
- benchmark_resource.js
- benchmark_authentication.py
- benchmark_security.py
- benchmark_security_pilot_v1.py
- resource_monitor.py
- docker_monitor.py
- prepare_run.py

JavaScript benchmarks were designed for execution in an
authenticated browser context.

Authentication and security Python scripts require browser
automation dependencies and compatible test accounts.

The analysis requirements file does not install all application
or experimental execution dependencies.

## Preparing a new run

Configure CYBERDOME_EXPERIMENT_ROOT and prepare a compatible
local runtime baseline.

Inspect preparation options:

    python experiments/scripts/section-7/prepare_run.py --help

Supported modes are static, adaptive and static-mfa.

The preparation script defaults to a dry run unless --apply
is provided.

Use a new run identifier and stop the relevant application
processes before restoring a runtime baseline.

Do not apply preparation operations to a production environment.

Some exploratory runs are represented by metadata only.
The archive does not contain every original runtime artifact.

## Experimental execution examples

The following commands illustrate the original workflow.
They are examples for new laboratory runs, not commands
that must be executed to verify the published archive.

Activate the application environment:

    source venv/bin/activate

Configure CYBERDOME_EXPERIMENT_ROOT to the actual local
experimental directory.

### Prepare a run

System A uses static mode.
System B uses adaptive mode.
System A+MFA uses static-mfa mode.

Dry-run examples:

    python experiments/scripts/section-7/prepare_run.py --mode static --run A-resource-06

    python experiments/scripts/section-7/prepare_run.py --mode adaptive --run B-resource-06

Review the proposed operation before adding --apply.

The apply operation restores runtime data and modifies the
experimental policy configuration. Stop the application
processes and preserve existing runtime data first.

### Start the application

With the supporting services configured and available,
the original application startup scripts were:

    bash scripts/runAll.sh

    bash scripts/runWebUI.sh

These scripts were executed in separate terminals with the
application environment activated.

Authorization latency instrumentation uses the environment
variable CYBERDOME_AUTHZ_METRICS to specify a CSV output path.

Set it to a new writable output file before starting the Web UI.

### Browser benchmarks

Execute the appropriate JavaScript benchmark in the browser
developer console after authenticating with a laboratory account.

The formal sequential performance workload uses
benchmark_final.js.

The scheduled resource workload uses benchmark_resource.js.

Preserve the resulting JSON and associated monitoring files
under the corresponding experiment run directory.

### Authentication benchmark

    python experiments/scripts/section-7/benchmark_authentication.py --run A-auth-06 --output /tmp/A-auth-06_results.json

### Security benchmark

    python experiments/scripts/section-7/benchmark_security.py --run A-security-04 --output /tmp/A-security-04_results.json

### Resource monitoring

    python experiments/scripts/section-7/resource_monitor.py --output /tmp/python-resource-usage.csv --interval 1

    python experiments/scripts/section-7/docker_monitor.py --output /tmp/docker-resource-usage.csv --interval 1

Run monitors in separate terminals during the intended
measurement period and stop them after the workload.

Use new output paths for each experiment.

The command-line parameters were verified using --help.
The example workloads were not re-executed during archive
preparation.

## Benchmark identity protection

The actual_user field in 19 authentication and security
result files was consistently replaced with user_benchmark_01.

All other JSON values were verified against the private
original result files and remain unchanged.

This pseudonym is specific to the benchmark result archive.
No verified identity mapping to the pseudonymized scenario
or baseline records is asserted.

JSON formatting may differ from the original files.
