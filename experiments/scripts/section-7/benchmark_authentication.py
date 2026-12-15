import argparse
import getpass
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from importlib.metadata import version
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright, expect

BASE_URL = "http://" + "localhost:5000"
TIMEOUT_MS = 30000

parser = argparse.ArgumentParser()
parser.add_argument("--run", required=True)
parser.add_argument("--output", required=True)
args = parser.parse_args()

if not re.fullmatch(r"[AB]-auth-(?:pilot-)?[0-9]{2}", args.run):
    raise SystemExit("Invalid run name.")

output = Path(args.output).expanduser()

if output.exists():
    raise SystemExit("Result file already exists.")

if not output.parent.is_dir():
    raise SystemExit("Output directory does not exist.")

username = input("Keycloak username: ").strip()
password = getpass.getpass("Keycloak password: ")

result = {
    "run": args.run,
    "workload_type": "fresh-interactive-authentication",
    "browser": "WebKit",
    "playwright_version": version("playwright"),
    "headless": False,
    "fresh_browser_context": True,
    "timeout_ms": TIMEOUT_MS,
    "expected_user": "Bob",
    "expected_role": "Researcher",
    "browser_version": None,
    "login_form_verified": False,
    "credential_submission_observed": False,
    "benchmark_start": None,
    "benchmark_end": None,
    "authentication_latency_ms": None,
    "home_verified": False,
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

        stage = "login_form"

        page.goto(
            BASE_URL + "/login",
            wait_until="domcontentloaded"
        )

        user_field = page.locator("#username")
        password_field = page.locator("#password")
        submit = page.locator("#kc-login")

        expect(user_field).to_be_visible()
        expect(password_field).to_be_visible()
        expect(submit).to_be_visible()

        result["login_form_verified"] = True

        user_field.fill(username)
        password_field.fill(password)

        submitted = []

        def observe_request(request):
            path = urlparse(request.url).path
            if (
                request.method == "POST"
                and "/login-actions/authenticate" in path
            ):
                submitted.append(True)

        page.on("request", observe_request)

        stage = "authentication"

        result["benchmark_start"] = datetime.now(
            timezone.utc
        ).isoformat()

        start_ns = time.perf_counter_ns()

        submit.click(timeout=TIMEOUT_MS)

        page.wait_for_url(
            BASE_URL + "/home",
            wait_until="load",
            timeout=TIMEOUT_MS
        )

        expect(page.locator("#username")).to_be_visible(
            timeout=TIMEOUT_MS
        )

        end_ns = time.perf_counter_ns()

        result["benchmark_end"] = datetime.now(
            timezone.utc
        ).isoformat()

        result["authentication_latency_ms"] = (
            end_ns - start_ns
        ) / 1_000_000

        result["credential_submission_observed"] = bool(
            submitted
        )

        stage = "verification"

        actual_user = page.locator("#username").inner_text().strip()
        actual_role = page.locator("#userRole").inner_text().strip()

        result["actual_user"] = actual_user
        result["actual_role"] = actual_role

        user_matches = bool(
            re.search(r"\bbob\b", actual_user, re.IGNORECASE)
        )

        role_matches = "researcher" in {
            role.strip().lower()
            for role in actual_role.split(",")
        }

        result["home_verified"] = (
            user_matches and role_matches
        )

        result["completed_successfully"] = (
            result["login_form_verified"]
            and result["credential_submission_observed"]
            and result["home_verified"]
        )

        if not result["completed_successfully"]:
            result["error"] = "Authentication verification failed."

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
