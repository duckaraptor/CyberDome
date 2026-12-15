import csv
import time
import psutil
import argparse
from pathlib import Path
from datetime import datetime

parser = argparse.ArgumentParser()
parser.add_argument("--output", required=True)
parser.add_argument("--interval", type=float, default=1.0)
args = parser.parse_args()

if args.interval <= 0:
    parser.error("Interval must be positive")

components = {
    "engines/trust_engine.py": "Trust/Risk Engine",
    "engines/policy_engine.py": "Policy Engine",
    "engines/access_proxy.py": "Access Proxy",
    "app.py": "Web UI"
}

repo = Path(__file__).resolve().parents[3]
output = Path(args.output).expanduser()
output.parent.mkdir(parents=True, exist_ok=True)

tracked = {}

def discover_processes():
    found = {}

    for proc in psutil.process_iter(["pid", "cmdline"]):
        try:
            cmd = proc.info["cmdline"] or []

            if not cmd or "python" not in cmd[0].lower():
                continue

            cwd = Path(proc.cwd()).resolve()

            for script, component in components.items():
                expected = repo / (
                    "web/app.py" if script == "app.py" else script
                )

                if any(
                    (cwd / arg).resolve() == expected
                    for arg in cmd[1:]
                    if arg.endswith(".py")
                ):
                    found[proc.pid] = (proc, component)
                    break

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    return found

print("CyberDome resource monitor started.")
print(f"Output: {output}")
print("Press Ctrl+C to stop.")

try:
    with output.open("x", newline="") as file:
        writer = csv.writer(file)

        writer.writerow([
            "timestamp",
            "component",
            "pid",
            "cpu_percent",
            "memory_mib"
        ])

        while True:
            found = discover_processes()

            for pid in list(tracked):
                if pid not in found:
                    del tracked[pid]

            for pid, (proc, component) in found.items():
                if pid not in tracked:
                    try:
                        proc.cpu_percent(None)
                        tracked[pid] = (proc, component)
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue

            time.sleep(args.interval)

            timestamp = datetime.now().isoformat()
            total_cpu = 0.0
            total_memory = 0.0
            sampled = 0

            for pid, (proc, component) in list(tracked.items()):
                try:
                    cpu = proc.cpu_percent(None)
                    memory = proc.memory_info().rss / (1024 ** 2)

                    total_cpu += cpu
                    total_memory += memory
                    sampled += 1

                    writer.writerow([
                        timestamp,
                        component,
                        pid,
                        round(cpu, 4),
                        round(memory, 4)
                    ])

                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    del tracked[pid]

            if sampled:
                writer.writerow([
                    timestamp,
                    "TOTAL",
                    "",
                    round(total_cpu, 4),
                    round(total_memory, 4)
                ])

                print(
                    f"CPU: {total_cpu:.2f}% | "
                    f"RAM: {total_memory:.2f} MiB | "
                    f"Processes: {sampled}"
                )
            else:
                print("No CyberDome processes found.")

            file.flush()

except KeyboardInterrupt:
    print("\nResource monitoring stopped.")
    print(f"Results saved to: {output}")
