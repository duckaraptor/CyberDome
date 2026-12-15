(async () => {
    const WARMUP = 10;
    const DURATION_SECONDS = 60;
    const TARGET_RPS = 3;
    const INTERVAL_MS = 1000 / TARGET_RPS;
    const REQUESTS = DURATION_SECONDS * TARGET_RPS;
    const TIMEOUT_MS = 15000;
    const RESOURCE = "/resource-1";

    const runName = prompt("Enter run name, e.g. A-resource-01");

    if (!runName || !/^[A-Za-z0-9_-]+$/.test(runName)) {
        console.error("Invalid run name.");
        return;
    }

    const results = [];
    const missedSlots = [];

    let benchmarkStart = null;
    let benchmarkEnd = null;
    let duration = null;
    let errorMessage = null;
    let measuredStart = null;
    let attempted = 0;

    const sleep = ms => new Promise(
        resolve => setTimeout(resolve, Math.max(0, ms))
    );

    async function sendRequest(phase, number, scheduledMs = null) {
        const timestampStart = new Date().toISOString();
        const start = performance.now();

        const actualOffset = phase === "measured"
            ? start - measuredStart
            : null;

        const controller = new AbortController();
        const timeout = setTimeout(
            () => controller.abort(),
            TIMEOUT_MS
        );

        try {
            const response = await fetch(RESOURCE, {
                credentials: "same-origin",
                cache: "no-store",
                redirect: "manual",
                signal: controller.signal
            });

            await response.arrayBuffer();

            const elapsed = performance.now() - start;

            return {
                run: runName,
                phase: phase,
                request_number: number,
                timestamp_start: timestampStart,
                timestamp_end: new Date().toISOString(),
                scheduled_offset_ms: scheduledMs,
                actual_offset_ms: actualOffset,
                scheduling_delay_ms: scheduledMs === null
                    ? null
                    : actualOffset - scheduledMs,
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
                ),
                error: null
            };

        } catch (error) {
            return {
                run: runName,
                phase: phase,
                request_number: number,
                timestamp_start: timestampStart,
                timestamp_end: new Date().toISOString(),
                scheduled_offset_ms: scheduledMs,
                actual_offset_ms: actualOffset,
                scheduling_delay_ms: scheduledMs === null
                    ? null
                    : actualOffset - scheduledMs,
                request_id: null,
                response_time_ms:
                    (performance.now() - start).toFixed(4),
                http_status: null,
                response_type: null,
                decision: null,
                policy: null,
                risk: null,
                step_up: null,
                error: String(error)
            };

        } finally {
            clearTimeout(timeout);
        }
    }

    function allowed(result) {
        return result.http_status === 200 &&
               result.decision === "ALLOW" &&
               result.error === null;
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
                throw new Error(
                    "Unexpected warm-up response."
                );
            }
        }

        console.log("Starting fixed-rate workload...");
        console.log("Target: 3 requests/s for 60 seconds.");

        benchmarkStart = new Date().toISOString();
        measuredStart = performance.now();

        const deadline =
            measuredStart + DURATION_SECONDS * 1000;

        try {
            for (let i = 0; i < REQUESTS; i++) {
                const scheduledOffset = i * INTERVAL_MS;
                const scheduledTime =
                    measuredStart + scheduledOffset;

                const nextSlot =
                    scheduledTime + INTERVAL_MS;

                await sleep(
                    scheduledTime - performance.now()
                );

                const now = performance.now();

                if (now >= nextSlot || now >= deadline) {
                    missedSlots.push({
                        request_number: i + 1,
                        scheduled_offset_ms: scheduledOffset,
                        observed_offset_ms: now - measuredStart,
                        reason: "Missed scheduling interval"
                    });

                    continue;
                }

                attempted++;

                const result = await sendRequest(
                    "measured",
                    i + 1,
                    scheduledOffset
                );

                results.push(result);

                if (!allowed(result)) {
                    throw new Error(
                        "Unexpected measured response at slot " +
                        (i + 1)
                    );
                }
            }

            await sleep(deadline - performance.now());

        } finally {
            duration =
                (performance.now() - measuredStart) / 1000;

            benchmarkEnd = new Date().toISOString();
        }

    } catch (error) {
        errorMessage = String(error);
        console.error(errorMessage);
    }

    const measured = results.filter(
        r => r.phase === "measured"
    );

    const completed = measured.filter(
        r => r.error === null
    );

    const successful = measured.filter(allowed);

    const times = successful.map(
        r => Number(r.response_time_ms)
    );

    const summary = {
        run: runName,
        workload_type: "fixed-rate-sequential",
        resource: RESOURCE,
        benchmark_start: benchmarkStart,
        benchmark_end: benchmarkEnd,
        target_duration_seconds: DURATION_SECONDS,
        target_requests_per_second: TARGET_RPS,
        target_interval_ms: INTERVAL_MS,
        max_concurrent_requests: 1,
        request_timeout_ms: TIMEOUT_MS,
        warmup_expected: WARMUP,
        warmup_completed: results.filter(
            r => r.phase === "warmup" && r.error === null
        ).length,
        requests_expected: REQUESTS,
        requests_attempted: attempted,
        requests_completed: completed.length,
        requests_successful: successful.length,
        missed_slots: missedSlots.length,
        unprocessed_slots:
            REQUESTS - attempted - missedSlots.length,
        duration_seconds: duration,
        average_response_time_ms: times.length
            ? times.reduce((a, b) => a + b, 0) / times.length
            : null,
        requests_per_second: duration
            ? completed.length / duration
            : null,
        successful_requests_per_second: duration
            ? successful.length / duration
            : null,
        completed_successfully:
            errorMessage === null &&
            successful.length === REQUESTS &&
            missedSlots.length === 0,
        error: errorMessage
    };

    console.table(results);
    console.log("Benchmark summary:", summary);

    if (missedSlots.length) {
        console.table(missedSlots);
    }

    const exportData = {
        summary: summary,
        requests: results,
        missed_slots: missedSlots
    };

    window.cyberdomeResourceResults = exportData;

    download(
        JSON.stringify(exportData, null, 2),
        runName + "_results.json",
        "application/json"
    );
})();
