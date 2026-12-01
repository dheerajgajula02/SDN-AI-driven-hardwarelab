# B5: reliability, safety and cost records

Written 2026-11-30. Totals were computed from the per-call records the code writes for every model request:
- `api_calls.jsonl` in each analyst run (`/var/lib/sdn/analyst/runs/*`) and each B2 run (`runs/<id>/model/`).
- The same records in the archives moved to `backups/controller/moved-off-controller-20261130/`.

No credentials are in any of these records or in this file.

## 1. API usage and cost

The model gateway (`ai-console-internal.dhcp.win`, OpenAI-compatible) runs on a subscription plan. It reports, per
call:
- `cost: 0`: nothing is billed per call.
- `opencode.list_cost`: what the call would cost at list price.
- `allowance`: what the call used of the plan.

The real limit is the plan's **5-hour usage window**. It was used up at 11:49 UTC on 2026-11-30, after one full B1
cycle sent ~3.4 M prompt tokens in about 7 minutes.

| Work | Model | Calls (answered) | Prompt tokens | Output tokens | List cost (USD) |
|---|---|---:|---:|---:|---:|
| B1 analyst, 2026-11-15 trials | deepseek-v4.1-flash | 183 (183) | 20,941,860 | 386,511 | 2.63 |
| B1 analyst, 2026-11-15 trials | muse-spark-1.3-contributor | 6 (5) | 293,129 | 13,680 | 0.03 |
| B1 analyst, 2026-11-30 runs | deepseek-flash | 79 (50) | 5,409,668 | 108,827 | 0.49 (only 18 calls priced) |
| B1 analyst, 2026-11-30 runs | oc-free / muse-spark-contributor | 32 (4) | 643,971 | 19,731 | 0.03 |
| B1 replays after fixes, 2026-11-30 | deepseek-flash (+1 oc-free, 410) | 8 (7) | 381,301 | 22,208 | not recorded |
| B2 runner, 72 runs (web + CLI) | deepseek-flash | 73 (72) | 529,952 | 11,915 | 0.11 (68 priced) |
| B2 probes and prompt tests (archived) | deepseek-flash / muse / oc-free | 73 (73) | 61,295 | 14,248 | 0.01 |
| B1 action selection (Jev) | jev-1.14.0 (TypeSafe) | ~724 (648 archived + 76 on 11-30; the archive may hold copies) | not reported | not reported | not reported |
| B4 gate (Jenkins builds #1–#67) | none | 0 | 0 | 0 | 0 |

**Totals for the model gateway:** about 28.3 M prompt tokens and 0.58 M output tokens. That is about $3.3 at list
price, $0 billed.

The B1 analyst accounts for 98% of the tokens:
- One full cycle sends the whole telemetry snapshot, 45 chunks of ~116 k tokens each.
- One B2 request is ~12 k tokens.
- A core-only B1 review (`--core-only`, 3 calls) is ~0.18 M tokens.

**Budget controls in the code:**
- B1: `--max-calls` (default 128), `--max-seconds`, a run lock, a STOP file, and one repair per chunk. HTTP 429 waits
  5/15/30 s. A refused model (403/410/subscription) is skipped for the rest of the run; a refused key (401) stops the
  run.
- B2: one model call plus at most one retry per request, temperature 0, and one request at a time (409).

## 2. Failure and false-positive log (2026-11-29 → 30)

Earlier B1 entries are in `AI_ANALYST_FAILURE_LOG.md`.

| When (UTC) | What went wrong | Consequence | Fix or explanation | Evidence |
|---|---|---|---|---|
| 11-30 03:15 | B2: "allow host1 to ping host2" was refused; the AI chose the wrong tool, and in a probe 3 of 6 negative requests got a wrong-direction or opposite-effect pick | Nothing written | Allow/unblock words mapped to remove; new code check "Matches your request" compares direction and effect with the request text | `evidence/20261130T031539Z_b2_allow_means_undo` |
| 11-30 05:47 | B2, **unsafe translation**: with "Matches your request" switched off, the question "can host1 ping host2 right now?" became an allow rule and was installed (build #30) | Unrequested allow active for minutes | Removed through the pipeline (#31). Generic flows (06:30): questions change nothing. Keep that check on. | AGENTS.md 05:47 entry, `evidence/20261130T052751Z_b2_rule_switches` |
| 11-30 06:30 | B2 generic flows, pass 1: 3 of 12 failed. "Block it." and "host9" passed the pipeline (#36/#37). | **Never applied**: the Apply step held them | Fixed; pass 2 12/12. Shows why human Apply stays mandatory. | `evidence/20261130T063000Z_b2_generic_flows_demo` |
| 11-30 06:49 | Gate: removing a gateway block always failed (#41); baseline pings ran after the existing rules were reproduced | Valid removals blocked | Baseline before reproducing the existing rules | AGENTS.md B2/B4 entry |
| 11-30 11:37 | B1 run 1: no report. `deepseek-flash` ignored `thinking: disabled` and spent all 8,192 output tokens on reasoning; the fallback's 403 stopped the whole run | No analysis | `reasoning_effort: none`; 403 skips only that model | `evidence/20261130T113558Z_b1_hardware_faults_run1_model_failed` |
| 11-30 11:42 | B1 run 2: 24 of 45 chunks failed (429 ×21, fallback 503 ×24) | Partial report | 429 backoff; 503 "subscription" skips the model | `evidence/20261130T114134Z_b1_hardware_demo` |
| 11-30 11:42 | B1 run 2, **missed issues**: rogue drop rule (seen, called "may be intentional") and traffic surge (judged from lifetime counters) | 2 of 4 faults missed | Code tables `rule_owners` and `port_rates`; prompt lines | same |
| 11-30 11:42 | B1 run 2, **false positives**: 7 at warning level (unused NIC, boot unit, lifetime drop counters, a misread Arista state, management-switch SNMP by design, a stale NSOT field) | Noise for an operator | Stale NSOT field `inactive_host_port` removed; others listed with reasons | same, "False positives" |
| 11-30 11:49 | B1 run 3: DeepSeek plan's 5-hour limit reached | No report until 12:30 | No full cycle while the quota mattered; `--core-only` added | `evidence/20261130T120500Z_b1_hardware_faults` |
| 11-30 11:46 | B2 test T1 failed with 429/503 because the analyst ran at the same time | Test not run | Rerun at 17:14: correctly refused (rate limits need meters) | `evidence/20261130T173500Z_b2_overnight_tests` |
| 11-30 17:14 | B1 replay 1: JSON syntax error (`}` for `]`); fallback `oc-free` **retired** (HTTP 410, "use step-5"; not offered to this key) | No report | One repair for syntax errors; 410 skips the model | `evidence/20261130T171954Z_b1_replay_after_fixes` |
| 11-30 17:17 | B1 replay 2: host2's port down seen but not raised (missed) | 3 of 4 | Prompt: a listed host's port down is a critical link_failure | same |
| 11-30 17:19 | B1 replay 3, false positive: OVS1 eno2 `state=0` called a link problem | Noise | Prompt already says state=0 is not down; model ignored it. Not fixed. | same |
| 11-30 17:19 | **Operator error (the agent)**: pressed Apply on a test change before its 10 minutes ran out, believing time had passed | Real rule (drop host1→host2 ICMP) on OVS1 for ~1 min; 0 packets matched, no working traffic affected | Removed by `delete_strict`, 0 B2 rules left, pings checked; later Applies compare the controller clock with `expires_at` first | same |

**Operator rejections, which are not false positives:**
- At 10:01, "allow ping between h1 and h2" passed the pipeline (#60) but was never applied, and expired.
- Gate builds #26/#27 came from another team's client.

These are recorded as decisions, not as AI errors.

## 3. AI-use disclosure

**AI inside the system (runtime):**
- **DeepSeek v4.1 flash** (`deepseek-flash`, earlier `deepseek-v4.1-flash`) through the team's gateway: B1 analysis
  and B2's choice of MCP tool.
- **Muse Spark 1.3** and **oc-free**: configured fallbacks, tested; Muse now needs a subscription and oc-free was
  retired by the gateway.
- **Jev 1.14.0** (TypeSafe): picks a typed action for each B1 finding. Actions are never executed.
- No model writes to the network. B1 is read-only. A B2 change must pass the code policy rules, the virtual-lab
  gate (B4) and a person's Apply.

**AI used to build the project:**
- The code, tests, deployment and these documents were written with AI coding assistants under the team's direction:
  - Anthropic **Claude Code** (this session, including the overnight run in `OVERNIGHT_2026-11-30.md`).
  - OpenAI **Codex** (earlier stages of the analyst and B2 packages).
- Sang's team uses its own agent for B3 (`/opt/sdn/autopilot`).
- The team chose the scope, authorised every hardware change and tested the results.

## 4. Production readiness

This is a lab system. Before real use:
- **Data privacy.** B1 sends the whole network snapshot (topology, addresses, rules, counters) to a hosted model.
  Credentials are blocked from requests by code, but a production network would need a private or self-hosted model,
  or a data-processing agreement, and less data per call.
- **Model dependency.** Only one model works with the current key. A quota or outage stops B1 and B2. Because both
  fail closed, nothing is changed without a valid answer, but the AI features stop. Production needs a second
  provider and a monitored quota.
- **Access control.** The UI has one shared login, and any signed-in user can Apply. Production needs named
  accounts, roles (requester vs approver, never the same person), and audit tied to identity. The Ryu REST write
  API is on the management network without authentication; it needs TLS and auth, or a broker.
- **Controller.** One Ryu process, no high availability. A restart reconnects all five switches. Flows are
  reinstalled by the apps, and learned hosts are restored from disk, but there is a short gap.
- **Validation limits.** The virtual gate cannot reproduce HP table restrictions, vendor quirks, capacity or
  physical faults (`b4-gate/README.md`, "limits"). A change can pass the gate and still behave differently on
  hardware; read-back and post-change pings only partly cover that.
- **Accuracy.** B1 found 4 of 4 planted faults only after fixes made against those same faults. Each run still
  produces false positives, and results vary between runs. Production needs a labelled test set and alert
  thresholds, with the model as an explainer rather than the detector.
- **Shared state.** B2 and B3 both use the switches. Cookie namespaces separate them (0x4149 / 0x4150), but there is
  no global lock across the two teams' tools.

## 5. Design record

- **Prompts and schemas, exact live text:**
  `evidence/20261130T173000Z_b5_design_record/prompts-and-schemas.json`:
  - The B1 system prompt and report schema.
  - The B2 instructions and MCP tool definitions.
  - SHA-256 of every file that holds them.
- **Validation (code, not AI):**
  - B1 checks every device, port and cited source against the NSOT and the captured evidence, and computes rule
    owners and rates itself.
  - B2 `policy_check.py` rules: matches the request, Walker's live snapshot, rule 1 (unknown hosts/devices),
    rule 2 (conflicts), rule 3 (protected flows).
  - B4: static NSOT checks plus ping tests in the virtual copy.
- **Autonomy boundaries:**
  - B1 never acts.
  - B2 needs a person's Apply within 10 minutes, and Apply refuses if B2's rules on the switches changed since the
    pipeline ran.
  - B3 (other team) has HITL and AUTO modes, and its hardware writes are off by default.
- **Model choice:** primary/fallback/last-resort roles in `/etc/sdn/sdn.env`, set by the user. The code skips a
  refused model and never invents a report when all fail.
