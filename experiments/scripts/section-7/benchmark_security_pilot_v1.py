import argparse
import getpass
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from importlib.metadata import version

from playwright.sync_api import sync_playwright, expect

BASE_URL = "http://" + "localhost:5000"
TIMEOUT_MS = 30000

parser = argparse.ArgumentParser()
parser.add_argument("--run", required=True)
parser.add_argument("--output", required=True)
args = parser.parse_args()

if not re.fullmatch(r"[AB]-security-(?:pilot-)?[0-9]{2}", args.run):
    raise SystemExit("Invalid run name.")

output = Path(args.output).expanduser()

if output.exists():
    raise SystemExit("Result file already exists.")

if not output.parent.is_dir():
    raise SystemExit("Output directory does not exist.")

username = input("Keycloak username: ").strip()

if username.lower() != "bob":
    raise SystemExit("Use the designated Bob test account.")

password = getpass.getpass("Keycloak password: ")

result = {
    "run": args.run,
    "workload_type": "security-effectiveness-pilot",
    "browser": "WebKit",
    "playwright_version": version("playwright"),
    "fresh_browser_context": True,
    "headless": False,
    "home_verified": False,
    "benchmark_start": None,
    "benchmark_end": None,
    "requests": [],
    "completed_successfully": False,
    "error": None
}

stage = "browser_launch"

try:
    with sync_playwright() as p:
        browser = p.webkit.launch(headless=False)
        result["browser_version"] = browser.version
        context = browser.new_context()
        page = context.new_page()
        page.set_default_timeout(TIMEOUT_MS)

        stage = "authentication"

        page.goto(BASE_URL + "/login")
        expect(page.locator("#username")).to_be_visible()
        expect(page.locator("#password")).to_be_visible()

        page.locator("#username").fill(username)
        page.locator("#password").fill(password)
        page.locator("#kc-login").click()

        page.wait_for_url(
            BASE_URL + "/home",
            wait_until="load",
            timeout=TIMEOUT_MS
        )

        actual_user = page.locator("#username").inner_text().strip()
        actual_role = page.locator("#userRole").inner_text().strip()

        result["actual_user"] = actual_user
        result["actual_role"] = actual_role

        result["home_verified"] = (
            bool(re.search(r"\bbob\b", actual_user, re.IGNORECASE))
            and actual_role.strip().lower() == "researcher"
        )

        if not result["home_verified"]:
            raise RuntimeError("Identity verification failed.")

        stage = "legitimate_access"

        result["benchmark_start"] = datetime.now(
            timezone.utc
        ).isoformat()

        for number in range(1, 6):
            response = context.request.get(
                BASE_URL + "/resource-1",
                max_redirects=0,
                timeout=TIMEOUT_MS
            )

            headers = response.headers
            decision = headers.get("x-cyberdome-decision")

            record = {
                "sequence": number,
                "scenario": "normal_legitimate_access",
                "ground_truth": "legitimate",
                "method": "GET",
                "path": "/resource-1",
                "http_status": response.status,
                "request_id": headers.get("x-cyberdome-request-id"),
                "decision": decision,
                "decided_by": headers.get("x-cyberdome-decided-by"),
                "policy_id": headers.get("x-cyberdome-policy"),
                "risk": headers.get("x-cyberdome-risk"),
                "step_up": headers.get("x-cyberdome-step-up"),
                "classification": None
            }

            if (
                response.status == 200
                and decision == "ALLOW"
                and record["decided_by"] == "Policy Engine"
                and record["request_id"]
            ):
                record["classification"] = "TN"

            elif (
                response.status == 403
                and decision == "DENY"
                and record["decided_by"] == "Policy Engine"
                and record["request_id"]
            ):
                record["classification"] = "FP"

            result["requests"].append(record)
            response.dispose()

            if record["classification"] is None:
                break

        result["benchmark_end"] = datetime.now(
            timezone.utc
        ).isoformat()

        result["completed_successfully"] = (
            len(result["requests"]) == 5
            and all(
                r["classification"] is not None
                for r in result["requests"]
            )
        )

        context.close()
        browser.close()

except Exception as exc:
    result["error"] = {
        "stage": stage,
        "type": type(exc).__name__
    }

finally:
    password = None

    with output.open("x", encoding="utf-8") as f:
        json.dump(result, f, indent=2)

    print(json.dumps(result, indent=2))
    print("\nResult saved to:", output)

raise SystemExit(
    0 if result["completed_successfully"] else 1
)
