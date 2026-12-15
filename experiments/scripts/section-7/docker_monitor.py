import csv
import time
import subprocess
import argparse
from pathlib import Path
from datetime import datetime

parser = argparse.ArgumentParser()
parser.add_argument("--output", required=True)
parser.add_argument("--interval", type=float, default=1.0)
args = parser.parse_args()

if args.interval <= 0:
    parser.error("Interval must be positive")

containers = [
    "cyberdome-keycloak-1",
    "cyberdome-postgres-1",
    "cyberdome-openldap-1",
    "cyberdome-phpldapadmin-1"
]

output = Path(args.output).expanduser()
output.parent.mkdir(parents=True, exist_ok=True)

def to_mib(value):
    units = {
        "GiB": 1024,
        "MiB": 1,
        "KiB": 1 / 1024,
        "B": 1 / (1024 ** 2)
    }

    for unit, factor in units.items():
        if value.endswith(unit):
            return float(value[:-len(unit)]) * factor

    raise ValueError(f"Unknown memory unit: {value}")

print("Docker resource monitor started.")
print(f"Output: {output}")
print("Press Ctrl+C to stop.")

try:
    with output.open("x", newline="") as file:
        writer = csv.writer(file)

        writer.writerow([
            "timestamp",
            "container",
            "cpu_percent",
            "memory_mib",
            "collection_duration_seconds"
        ])

        while True:
            started = time.monotonic()

            result = subprocess.run(
                [
                    "docker", "stats", "--no-stream",
                    "--format",
                    "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}",
                    *containers
                ],
                capture_output=True,
                text=True,
                check=True
            )

            duration = time.monotonic() - started
            timestamp = datetime.now().isoformat()

            total_cpu = 0.0
            total_memory = 0.0
            seen = set()

            for line in result.stdout.splitlines():
                name, cpu, memory = line.split("|")

                cpu = float(cpu.rstrip("%"))
                memory = to_mib(
                    memory.split("/")[0].strip()
                )

                seen.add(name)
                total_cpu += cpu
                total_memory += memory

                writer.writerow([
                    timestamp,
                    name,
                    round(cpu, 4),
                    round(memory, 4),
                    round(duration, 4)
                ])

            if seen == set(containers):
                writer.writerow([
                    timestamp,
                    "TOTAL",
                    round(total_cpu, 4),
                    round(total_memory, 4),
                    round(duration, 4)
                ])

                print(
                    f"Docker CPU: {total_cpu:.2f}% | "
                    f"RAM: {total_memory:.2f} MiB"
                )
            else:
                print("Incomplete Docker sample.")

            file.flush()
            time.sleep(args.interval)

except KeyboardInterrupt:
    print("\nDocker monitoring stopped.")
    print(f"Results saved to: {output}")
