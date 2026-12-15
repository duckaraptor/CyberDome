(async () => {
    const WARMUP = 5;
    const REQUESTS = 20;
    const RESOURCE = "/resource-1";
    const results = [];

    async function sendRequest() {
        const start = performance.now();

        const response = await fetch(RESOURCE, {
            credentials: "same-origin",
            cache: "no-store",
            redirect: "manual"
        });

        await response.arrayBuffer();

        const elapsed = performance.now() - start;

        return {
            timestamp: new Date().toISOString(),
            request_id: response.headers.get(
                "X-CyberDome-Request-Id"
            ),
            response_time_ms: elapsed.toFixed(4),
            http_status: response.status,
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

    console.log("Starting warm-up...");

    for (let i = 0; i < WARMUP; i++) {
        const result = await sendRequest();

        if (result.http_status !== 200 ||
            result.decision !== "ALLOW") {
            console.error("Warm-up failed:", result);
            return;
        }
    }

    console.log("Starting measured workload...");

    const benchmarkStart = performance.now();

    for (let i = 0; i < REQUESTS; i++) {
        try {
            const result = await sendRequest();
            results.push(result);

            if (result.http_status !== 200 ||
                result.decision !== "ALLOW") {
                console.warn("Unexpected response:", result);
                break;
            }
        } catch (error) {
            console.error("Request failed:", error);
            break;
        }
    }

    const duration =
        (performance.now() - benchmarkStart) / 1000;

    const successful = results.filter(
        r => r.http_status === 200 &&
             r.decision === "ALLOW"
    );

    const times = successful.map(
        r => Number(r.response_time_ms)
    );

    const average = times.length
        ? times.reduce((a, b) => a + b, 0) / times.length
        : null;

    console.table(results);

    console.log({
        requested: REQUESTS,
        completed: results.length,
        successful: successful.length,
        duration_seconds: duration,
        average_response_time_ms: average,
        requests_per_second: results.length / duration,
        successful_requests_per_second:
            successful.length / duration
    });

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

        const blob = new Blob([csv], {
            type: "text/csv"
        });

        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");

        link.href = url;
        link.download = "benchmark_results.csv";
        link.click();

        setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
})();
