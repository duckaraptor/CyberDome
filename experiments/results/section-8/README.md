# Section 8: Response Volume and Analysis

## Response volume experiments

The response volume archive contains nine Section 8 result files:

- Three formal runs at 1 RPS.
- Two complete pilot runs at 3 RPS.
- One complete pilot run at 20 RPS.
- Three incomplete pilot runs at 20 RPS.

The response volume visualization additionally includes ten
formal Section 7 Experiment 1B runs at 3 RPS.

Each individual run is retained as a separate observation.

## Response time calculation

Mean successful response time includes measured requests
with HTTP status 200 and an ALLOW decision.

Warmup requests and denied requests are excluded from the
successful-response latency calculation.

Denied requests remain in the original result records.

The reconstruction verifies the nine archived Section 8
mean response times against individual observations.

Incomplete pilots remain visible and are not treated as
equivalent to completed formal experiments.

## Workload interpretation

Target requests per second represents the scheduled workload,
not necessarily achieved throughput.

High-volume pilot attempts include missed scheduling slots
and incomplete workloads.

High-load differences should therefore be interpreted as
exploratory performance evidence rather than a controlled
comparison of completed equivalent workloads.

## Experimental scripts

    experiments/scripts/section-8/benchmark_volume.js
    experiments/scripts/section-8/prepare_run.py

The benchmark was executed in an authenticated browser context
using a scheduled workload and a concurrency limit.

The preparation script requires a compatible local runtime
baseline and CYBERDOME_EXPERIMENT_ROOT.

Inspect its options:

    python experiments/scripts/section-8/prepare_run.py --help

Supported modes are static, adaptive and static-mfa.

Use unique run identifiers and a dedicated laboratory environment.

## Reconstruct the response volume figure

    python experiments/scripts/analysis/plot_response_volume.py --output /tmp/cyberdome-response-volume

The output directory must not already exist.

See experiments/analysis/README.md for false-positive and
threshold sensitivity analyses.

## Experimental execution examples

Use the configured application environment and a compatible
local runtime baseline.

Dry-run preparation examples:

    python experiments/scripts/section-8/prepare_run.py --mode static-mfa --run A-volume-01-03

    python experiments/scripts/section-8/prepare_run.py --mode adaptive --run B-volume-01-03

Review the preparation operation before adding --apply.

Start the application using the original startup scripts
described in the Section 7 documentation.

Authenticate with the laboratory test account and execute
benchmark_volume.js in the browser developer console.

The original benchmark used:

- Ten warmup requests.
- A nominal measurement duration of 60 seconds.
- A maximum of 20 concurrent requests.
- A request timeout of 15000 milliseconds.

Formal volume experiments used a target of 1 RPS.
Exploratory pilots evaluated 3 and 20 RPS.

Preserve the individual request records, summary statistics
and authorization latency measurements.

Use unique run identifiers and output paths.

The preparation command-line parameters were verified.
No additional volume workloads were executed during archive
preparation.
