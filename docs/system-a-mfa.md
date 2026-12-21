# System A+MFA

A third system for the experiments: Task 1's static policies, plus "admin pages need MFA", once per session. It is the baseline for counting MFA prompts in our research question (Proposal 3). Since 19 December 2026 it is also the third system in our Task 2 results, next to System A and System B (see [In the Task 2 results](#in-the-task-2-results)).

The code is policy M1 in `cyberdome/policy.py`. It runs with `riskMode: static-mfa` in `policyConfiguration.yml`.

## Why we need it

Our research question asks whether adaptive authentication (System B) asks for MFA less often, without losing security. System A (Task 1) never asks for MFA. So any number of prompts in System B is "more" than System A, and the comparison says nothing.

Real systems that don't use risk usually ask for MFA on admin pages. System A+MFA is that system. Now we can compare:

| System | `riskMode` | When it asks for MFA |
| --- | --- | --- |
| A (Task 1) | `static` | Never |
| A+MFA | `static-mfa` | The first admin page in each session |
| B (Task 2) | `adaptive` | When the session's risk is MEDIUM or higher (admin pages count one level higher) |

## How it works

The policies run in this order: P1 to P5 as in Task 1, then **M1 Admin MFA**, then P6.

| Situation | Decision |
| --- | --- |
| A Task 1 policy denies | The same deny as System A. No prompt for a request that is refused anyway |
| Not an admin resource | P6 allows, as in System A |
| An admin resource, and MFA was used in this login (the token's `acr` is in `riskModel.mfaAcrValues`, by default `2`) | P6 allows |
| An admin resource, and no MFA in this login | M1: `STEP_UP_REQUIRED`, `otp` |

The step-up itself is the same as in System B (`step-up.md`): the Web UI sends the user to Keycloak with `acr_values=2`, Keycloak asks for the OTP, and the new token has `acr` 2. From then on, M1 lets the session through. The audit entry has `step_up: otp` and the `session_id`, so the experiments count prompts per session in the same way for A+MFA and B.

Node 2 stays the Trust Engine in this mode, and no risk is calculated. The monitor thread pulls Keycloak's events, as in System A, but doesn't score sessions.

Example:

```text
ALLOW    P6  Role Administrator may access resource_2, and trust score 0.90 meets the minimum of 0.75
STEP_UP  M1  logging is an admin resource, and MFA was not used in this login (acr 1), so a one-time code (OTP) is needed once per session
ALLOW    P6  Role Administrator may access logging, and trust score 0.90 meets the minimum of 0.6     (after the OTP)
```

## Why once per session, not on every admin page

Asking on every admin page request would give System A+MFA many more prompts, so System B would look much better. But no one would build a real system that way, so the comparison would be unfair, and a reviewer could call it a weak baseline.

Once per session is how most real systems do admin MFA. It also matches System B, where a passed step-up covers its level for the rest of the session (`policies.md`). So both systems are measured under the same rule, and the difference in prompts comes from the risk model only.

## In the Task 2 results

**Decided on 19 December 2026:** A+MFA is the third system in our Task 2 results, next to System A and System B. When we built it, we planned it only for Proposal 3.

**Why:** the task asks us to compare the static and the adaptive approach, and our research question is about MFA prompts. System A never asks for MFA, so it can't show whether System B asks too often. A+MFA can.

**What it means for each experiment:**

| Experiment | A+MFA | Why |
| --- | --- | --- |
| 1A, 1B and the response-volume runs | Same results as System A, no new runs | They only request `/resource-1`, which is not an admin page |
| 3A (access control) | Same results as System A | The admin requests come from bob, who doesn't have the role. P2 denies them before M1 runs |
| Scenarios 1 to 4 | Same results as System A | They all use bob, who can't open admin pages |
| Prompt count (new) | Runs in all three systems | Normal sessions: charlie's admin sessions, bob's normal sessions, and a few unusual but normal ones (a new laptop, travel). We count prompts per session and per hour |
| Admin attack (new) | Runs in all three systems | For example Scenario 1 with charlie's stolen password. Without it, we never test "without losing security" against A+MFA |

The report gives the reason for each "same results" row, so we don't need to run those again.

For the new runs, the experiment scripts must pass the OTP. Today they stop at `STEP_UP_PENDING`. If a script doesn't pass the OTP, every later admin request in the session asks again, and the count comes out too high.

**What we expect:** for normal sessions, System B can't ask for fewer prompts than A+MFA with our settings. Both systems start from a login with a password only (`acr` 1). In System B an admin page is always at least MEDIUM (`adminLevelBump`), so the first admin page in a session asks for an OTP in both systems. After that, B can ask more often (at HIGH, or at MEDIUM on a normal page), but not less. So the results should show how many more prompts B asks for, and what B catches that A+MFA doesn't. For example, A+MFA never asks bob for anything, even when someone else uses his password on normal pages.

## Choices and limits

- **M1 only runs on requests the Task 1 policies allow.** A denied request is denied without a prompt, in both A+MFA and B. So A and A+MFA block the same requests, and A+MFA only adds friction.
- **If `riskModel.mfaAcrValues` is empty, M1 doesn't ask.** An empty list is our fallback if OTP doesn't work (then no `acr` value means "MFA used"). M1 would then ask on every admin page forever, so it lets the request through instead. We would see this in the results, because A+MFA would show no prompts.
- **The token's `acr` stays 2 for the whole session,** also after a token refresh. That is what "once per session" means here. A new login starts with `acr` 1 again.

## Tests

`tests/test_policies.py` has 6 tests for this mode: the prompt on an admin page, no prompt after MFA in the login, normal resources, Task 1 denies coming first, the empty `mfaAcrValues` fallback, and the mode names (`static-mfa` and `static_mfa` both work, anything unknown is `static`).
