(async () => {
    const WARMUP = 10;
    const REQUESTS = 100;
    const RESOURCE = "/resource-1";

    const runName = prompt("Enter run name, e.g. A-run-01");

    if (!runName || !/^[A-Za-z0-9_-]+$/.test(runName)) {
        console.error("Invalid run name.");
        return;
    }

    const results = [];
    let benchmarkStart = null;
    let benchmarkEnd = null;
    let duration = null;
    let errorMessage = null;

    async function sendRequest(phase, number) {
        const timestampStart = new Date().toISOString();
        const start = performance.now();

        const response = await fetch(RESOURCE, {
            credentials: "same-origin",
            cache: "no-store",
            redirect: "manual"
        });

        await response.arrayBuffer();

        const elapsed = performance.now() - start;

        return {
            run: runName,
            phase: phase,
            request_number: number,
            timestamp_start: timestampStart,
            timestamp_end: new Date().toISOString(),
            request_id: response.headers.get(
                "X-CyberDome-Request-Id"
            ),
            response_time_ms: elapsed.toFixed(4),
            http_status: response.status,
            response_type: response.type,
            decision: response.headers.get(
                "X-CyberDome-Decision"
            ),
            policy: response.headers.get(
                "X-CyberDome-Policy"
            ),
            risk: response.headers.get(
                "X-CyberDome-Risk"
            ),
            step_up: response.headers.get(
                "X-CyberDome-Step-Up"
            )
        };
    }

    function allowed(result) {
        return result.http_status === 200 &&
               result.decision === "ALLOW";
    }

    function download(content, filename, type) {
        const blob = new Blob([content], {type});
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");

        link.href = url;
        link.download = filename;
        link.click();

        setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    try {
        console.log("Starting warm-up...");

        for (let i = 0; i < WARMUP; i++) {
            const result = await sendRequest("warmup", i + 1);
            results.push(result);

            if (!allowed(result)) {
                throw new Error("Unexpected warm-up response.");
            }
        }

        console.log("Starting measured workload...");

        benchmarkStart = new Date().toISOString();
        const start = performance.now();

        try {
            for (let i = 0; i < REQUESTS; i++) {
                const result = await sendRequest(
                    "measured", i + 1
                );

                results.push(result);

                if (!allowed(result)) {
                    throw new Error(
                        "Unexpected measured response."
                    );
                }
            }
        } finally {
            duration = (performance.now() - start) / 1000;
            benchmarkEnd = new Date().toISOString();
        }

    } catch (error) {
        errorMessage = String(error);
        console.error(errorMessage);
    }

    const measured = results.filter(
        r => r.phase === "measured"
    );

    const successful = measured.filter(allowed);

    const times = successful.map(
        r => Number(r.response_time_ms)
    );

    const summary = {
        run: runName,
        benchmark_start: benchmarkStart,
        benchmark_end: benchmarkEnd,
        warmup_expected: WARMUP,
        warmup_completed: results.filter(
            r => r.phase === "warmup"
        ).length,
        requests_expected: REQUESTS,
        requests_completed: measured.length,
        requests_successful: successful.length,
        duration_seconds: duration,
        average_response_time_ms: times.length
            ? times.reduce((a, b) => a + b, 0) / times.length
            : null,
        requests_per_second: duration
            ? measured.length / duration
            : null,
        successful_requests_per_second: duration
            ? successful.length / duration
            : null,
        completed_successfully:
            errorMessage === null &&
            successful.length === REQUESTS,
        error: errorMessage
    };

    console.table(results);
    console.log(summary);

    if (results.length) {
        const columns = Object.keys(results[0]);

        const csv = [
            columns.join(","),
            ...results.map(row =>
                columns.map(key =>
                    '"' + String(row[key] ?? "")
                        .replace(/"/g, '""') + '"'
                ).join(",")
            )
        ].join("\n");

        download(
            csv,
            runName + "_requests.csv",
            "text/csv"
        );
    }

    download(
        JSON.stringify(summary, null, 2),
        runName + "_summary.json",
        "application/json"
    );
})();
