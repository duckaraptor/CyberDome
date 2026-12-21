# Lab mode

Lab mode is for the Task 2 experiments only. It gives every request a simulated country, so we can test the location rules on one laptop. Hanna and Josefine added it on `feat-experimental-reproducibility` (commit `6fcf310`, 15 December 2026), together with a file that records how long each authorization takes. On 21 December 2026 we kept their lab settings in a file of their own and added a warning at start (see [What we changed on 21 December](#what-we-changed-on-21-december)).

## Why we need it

In the lab, every request comes from localhost. `location_of()` in `web/request_context.py` gives localhost the location `LOCAL`, which counts as low risk (`docs/trust-model.md`). So without lab mode, no experiment could test a medium-risk or a high-risk country. A VPN would change the real IP, but it is slow to switch, and we don't control which country it gives.

## The settings

All four are environment variables. The Web UI reads the first three, and the experiment scripts read the fourth.

| Variable | Read by | What it does |
| --- | --- | --- |
| `CYBERDOME_LAB_MODE` | Web UI, `web/request_context.py` | `1` turns lab mode on. Anything else, or not set, means off. `true` or `yes` don't turn it on |
| `CYBERDOME_TEST_COUNTRY` | Web UI, `web/request_context.py` | The country every request gets: `SE`, `KE` or `ZZ`, in any case. Any other value does nothing, and the real location is used |
| `CYBERDOME_AUTHZ_METRICS` | Web UI, `web/proxy_client.py` | A file path. Each authorization adds a line with its latency (see [The latency file](#the-latency-file)). It works without lab mode |
| `CYBERDOME_EXPERIMENT_ROOT` | The experiment scripts only | The folder outside the repo with the runtime baseline and the run folders (`experiments/baseline/README.md`). The app doesn't read it |

The three countries, with the lab configuration:

| Country | Risk list in the lab configuration | System A and A+MFA (policy P3) | System B (feature F7) |
| --- | --- | --- | --- |
| `SE` | `lowRiskLocations` | No effect | No effect |
| `KE` | `mediumRiskLocations` | Deny for privileged roles | 0.5 (medium-risk country) |
| `ZZ` | `highRiskLocations` | Deny for everyone | 1.0, so the risk is at least HIGH (floor) |

**Example.** Bob logs in on the lab laptop. Without lab mode, his requests have the location `LOCAL`. With `CYBERDOME_LAB_MODE=1` and `CYBERDOME_TEST_COUNTRY=ZZ`, every request has the location `ZZ`. In System A, P3 denies with "The request comes from ZZ, a high-risk location". In System B, F7 is 1.0 and its floor raises the risk to at least HIGH.

## How to use it

1. Stop CyberDome.
2. Run `prepare_run.py` for the section (`experiments/scripts/section-7/` or `section-8/`) with the run's mode. With `--apply`, it restores the baseline, and writes the lab configuration with that mode as `policyConfiguration.yml`.
3. Start the Web UI with the lab variables set in the same shell, for example:

   ```bash
   export CYBERDOME_LAB_MODE=1
   export CYBERDOME_TEST_COUNTRY=ZZ
   ./scripts/runWebUI.sh
   ```

4. Check the warning at start (see [The warning at start](#the-warning-at-start)).
5. To change the country, stop the Web UI and start it again with the new value. A running process doesn't see a new value.
6. After the runs, put the app's defaults back with `git restore policyConfiguration.yml`. `prepare_run.py` doesn't do that.

`experiments/scripts/section-6/run_detection.py` starts CyberDome without the two lab variables, so the detection runs use the real location, `LOCAL`.

Please set the variables only in the shell for a run. `cyberdome/settings.py` also reads the `.env` file in the repo root into the environment. So I think a `CYBERDOME_LAB_MODE=1` line there would turn lab mode on every time, and it would be easy to forget. I haven't tested this.

## The lab configuration

The lab configuration is `experiments/config/policyConfiguration.lab.yml`. It is the configuration of the first runs (26 November to 9 December 2026), as Hanna and Josefine committed it. It differs from the app's `policyConfiguration.yml` in two settings:

| Setting | App default | Lab configuration |
| --- | --- | --- |
| `highRiskLocations` | `KP` | `ZZ` |
| `riskMode` | `static` (System A) | Set by `prepare_run.py` for each run. The file has `adaptive`, from the last run |

The rest is the same, apart from YAML indentation.

**Why ZZ.** Lab mode can only simulate `SE`, `KE` and `ZZ`, and the default high-risk country `KP` isn't one of them. So the lab configuration puts `ZZ` on the high-risk list. ISO 3166 keeps `ZZ` for user-assigned use, and never gives it to a real country. So no real IP gets `ZZ`, and the high-risk case can only come from lab mode.

## The warning at start

`web/app.py` checks lab mode right after the imports. When `CYBERDOME_LAB_MODE` is `1`, it prints one of two lines:

| Situation | The line |
| --- | --- |
| The country is allowed | `WARNING: lab mode is on. Every request gets the country ZZ. For the experiments only, see docs/lab-mode.md` |
| The country is missing or not allowed | `WARNING: lab mode is on, but CYBERDOME_TEST_COUNTRY is not one of ['KE', 'SE', 'ZZ'], so the real location is used. See docs/lab-mode.md` |

The second line catches a typo, like `CYBERDOME_TEST_COUNTRY=Z`, before a whole run uses the wrong location. `app.run(debug=True)` starts Flask's reloader, which loads `app.py` twice. So I think the warning shows twice. That is expected.

## The latency file

`request_access_decision()` in `web/proxy_client.py` measures the time from sending a request to the Access Proxy until the verdict comes back, or until it times out after 10 seconds. When `CYBERDOME_AUTHZ_METRICS` names a file, it adds one line per request:

| Column | What it holds |
| --- | --- |
| `timestamp` | Unix time in seconds |
| `request_id` | The access request's ID, the same as in the audit log |
| `authorization_latency_ms` | The time in milliseconds, rounded to 4 decimals |
| `decision` | The verdict, or `TIMEOUT` |
| `policy_id` | The policy that decided, empty on a timeout |
| `timeout` | `True` when no verdict came in time |

The header is written when the file is empty. A lock keeps parallel requests from mixing their lines. If the file can't be written, the Web UI prints the error and goes on. When the Access Proxy can't be reached, the Web UI fails closed before it starts measuring, so those requests have no line.

## Security

In a real system, lab mode would be a hole:

- Anyone who can set the Web UI's environment can make every request look like it comes from Sweden, even an attacker in a high-risk country. Then P3 and F7 stop working.
- It changes every request of every user, not only the test accounts.
- The audit log shows the simulated country as the location, with nothing to say it was simulated. So a log from a lab run looks like a real one.

So we use it only on a lab laptop, with test accounts, and the warning at start makes it hard to miss. The latency file is a smaller risk. It holds request IDs, verdicts and policy IDs, but no user names or tokens.

## What we changed on 21 December

### The lab configuration has its own file

**Before:** on `feat-experimental-reproducibility`, the lab configuration was committed as the app's own `policyConfiguration.yml`. Merged into `master`, that would change the app for everyone. CyberDome would start as System B (`riskMode: adaptive`) instead of System A. And `KP` would no longer be on the high-risk list, so a real request from North Korea would no longer count as high risk: P3 wouldn't deny it, and F7 would be 0.

**Now:** the lab configuration is kept, unchanged, in `experiments/config/policyConfiguration.lab.yml`, with a comment at the top. `policyConfiguration.yml` has the app's defaults again. Both `prepare_run.py` scripts read the lab file, set `riskMode`, and write the result as `policyConfiguration.yml`. Before, they set `riskMode` in whatever `policyConfiguration.yml` held at that moment. Now every run starts from the same settings. They stop with an error if the lab file is missing.

### The lab check is its own function

**Before:** the check was inside `location_of()`:

```python
@functools.lru_cache(maxsize=1024)
def location_of(ip):
    # Local testing only: simulate a country without changing IP.
    if os.environ.get("CYBERDOME_LAB_MODE") == "1":
        simulated_country = os.environ.get("CYBERDOME_TEST_COUNTRY", "").upper()
        if simulated_country in {"SE", "KE", "ZZ"}:
            return simulated_country
    ...
```

**Now:** the same check is `lab_country()`, and the countries are `LAB_COUNTRIES`:

```python
LAB_COUNTRIES = {"SE", "KE", "ZZ"}


def lab_country():
    # The simulated country when lab mode is on and the country is allowed, otherwise None
    if os.environ.get("CYBERDOME_LAB_MODE") != "1":
        return None
    simulated_country = os.environ.get("CYBERDOME_TEST_COUNTRY", "").upper()
    return simulated_country if simulated_country in LAB_COUNTRIES else None
```

`location_of()` calls it first, so it behaves as before. **Why:** the warning at start needs the same check. With one function, the warning can't say "lab mode is on" while `location_of()` does something else.

### The warning at start

**Before:** nothing showed that lab mode was on. **Now:** the warning in [The warning at start](#the-warning-at-start).

## Limits and future work

- **The countries are fixed in the code.** To test another country, add it to `LAB_COUNTRIES`.
- **One country for everything.** All users and all requests get the same country until the Web UI restarts. So we can't have Alice in `SE` and Bob in `ZZ` at the same time. A change of country inside a session needs a restart, and we haven't tested whether the session survives it. `location_of()` also caches its answer per IP, which is one more reason a restart is needed.
- **The audit log doesn't mark simulated locations.** A field like `location_source: lab` in the access request would fix that.
- **Only the variable guards it.** Lab mode doesn't check that the Web UI only listens on localhost. A future check could refuse lab mode otherwise.
- **The latency code sits inside `request_access_decision()`.** It could be its own small function, which would be easier to read and to test.

## Tests

There are no unit tests for lab mode yet. On 21 December 2026 we checked `lab_country()` and `location_of()` by hand, from the repo root, with the app's Python:

```bash
CYBERDOME_LAB_MODE=1 CYBERDOME_TEST_COUNTRY=zz PYTHONPATH=web python -c "import request_context as r; print(r.lab_country(), r.location_of('127.0.0.1'))"
```

| `CYBERDOME_TEST_COUNTRY` | IP given to `location_of()` | Result | Why |
| --- | --- | --- | --- |
| `zz` | `127.0.0.1` | `ZZ ZZ` | Allowed, and the case doesn't matter |
| `zz` | `KP` (not a real IP) | `ZZ ZZ` | Lab mode answers before the IP is checked, so any IP gets the lab country |
| `KP` | `127.0.0.1` | `None LOCAL` | Not a lab country, so the real location is used |

The warning at start uses the same `lab_country()`. We still need to see it once when we start the stack for the new runs.
