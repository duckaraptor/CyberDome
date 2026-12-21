import os
import argparse
import shutil
import subprocess
import re
import hashlib
import json
from pathlib import Path
from datetime import datetime

parser = argparse.ArgumentParser()

parser.add_argument(
    "--mode",
    required=True,
    choices=["static", "adaptive", "static-mfa"]
)

parser.add_argument("--run", required=True)
parser.add_argument("--apply", action="store_true")

args = parser.parse_args()

repo = Path(__file__).resolve().parents[3]
root = Path(os.environ["CYBERDOME_EXPERIMENT_ROOT"]).expanduser().resolve() / "section-8"

baseline = root.parent / "section-7/baseline/runtime-data"
data = repo / "data"
config = repo / "policyConfiguration.yml"
# Every run starts from the lab configuration (docs/lab-mode.md), not from whatever
# policyConfiguration.yml holds now, so all runs use the same settings.
lab_config = repo / "experiments/config/policyConfiguration.lab.yml"

folders = {
    "static": "system-a",
    "adaptive": "system-b",
    "static-mfa": "system-a-mfa"
}

if not re.fullmatch(r"[A-Za-z0-9_-]+", args.run):
    raise SystemExit("Invalid run name.")

if "-pilot-" in args.run:
    run_dir = root / "pilots" / args.run
else:
    run_dir = root / folders[args.mode] / args.run

if run_dir.exists():
    raise SystemExit("Run directory already exists.")

if not baseline.is_dir() or not data.is_dir():
    raise SystemExit("Required data directory missing.")

required = [
    "risk_profiles.json",
    "risk_state.json",
    "known_devices.json",
    "access_requests.jsonl",
    "risk_events.jsonl",
    "audit.log",
    "auth_data.json",
    "events.json"
]

for name in required:
    if not (baseline / name).is_file():
        raise SystemExit(f"Baseline file missing: {name}")

ports = subprocess.run(
    ["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"],
    capture_output=True,
    text=True
)

if ports.returncode not in (0, 1):
    raise SystemExit("Port check failed.")

if re.search(
    r":(?:5000|8001|8002|8003|8004)\s",
    ports.stdout
):
    raise SystemExit("Stop CyberDome before continuing.")

if not lab_config.is_file():
    raise SystemExit(f"Lab configuration missing: {lab_config}")

source = lab_config.read_text()

updated, count = re.subn(
    r"(?m)^(\s*riskMode:\s*)"
    r"(static-mfa|static|adaptive)\b",
    lambda match: match.group(1) + args.mode,
    source
)

if count != 1:
    raise SystemExit("Could not identify riskMode safely.")

print(f"System mode: {args.mode}")
print(f"Lab configuration: {lab_config}")
print(f"Baseline: {baseline}")
print(f"Run directory: {run_dir}")

if not args.apply:
    print("DRY RUN: No files changed.")
    raise SystemExit(0)

run_dir.mkdir(parents=True, exist_ok=False)

shutil.copytree(data, run_dir / "previous-runtime-data")
shutil.copy2(config, run_dir / "previous-policy.yml")

shutil.copytree(
    baseline,
    data,
    dirs_exist_ok=True
)

config.write_text(updated)

verification = subprocess.run(
    ["diff", "-qr", str(data), str(baseline)],
    capture_output=True,
    text=True
)

if verification.returncode != 0:
    print(verification.stdout)
    raise SystemExit("Baseline verification failed.")

metadata = {
    "prepared_at": datetime.now().isoformat(),
    "mode": args.mode,
    "run": args.run,
    "baseline": str(baseline),
    "baseline_verified": True,
    "profile_sha256": hashlib.sha256(
        (data / "risk_profiles.json").read_bytes()
    ).hexdigest()
}

(run_dir / "metadata.json").write_text(
    json.dumps(metadata, indent=4)
)

shutil.copy2(config, run_dir / "policyConfiguration.yml")

print("Baseline restored and verified.")
print("System mode configured successfully.")
print(f"Results directory: {run_dir}")
