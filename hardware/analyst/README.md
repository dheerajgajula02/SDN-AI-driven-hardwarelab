# B1 read-only JSON analyst

This is the first AI implementation stage the user selected: repeatedly read existing SDN observations, ask the configured model for a structured report and recommended actions, and save JSON. There is no enforcement, approval UI, B2 intent implementation, B3 responder or DevOps pipeline in this package.

## Data path

1. Read the physical NSOT from `/etc/sdn/nsot.json` and the existing collector's atomic `raw/latest.json`.
2. Read the entire SDN Prometheus instant vector with explicit `project="sdn-hardware",job="sdn_hardware"` selectors. Read the SDN Grafana dashboard and its 32 ordinary dashboard query results. The collapsed raw SNMP panel is an explicit duplicate view of the full Prometheus vector, rather than downloading its 41k series twice.
3. Preserve the complete captured input in private `input.json.gz`. Cached source observations keep their original timestamps; queries are captured at a recorded evaluation time. A current-state report is not a claim to have sent all historical archives to the model.
4. Reversibly pack repeated JSON keys, constant metric labels/timestamps and SNMP line prefixes. Split large records into numbered continuations. Every continuation repeats decoding context; no values, source failures or unusual counters are discarded. Full partition reassembly and Prometheus unpacking are checked in code.
5. Review the core NSOT/flow/port evidence first. Review every supplementary chunk, using the core as context. Per-chunk prompts include explicit allowed source references, with nested NSOT references resolved only for fields actually supplied.
6. Use `primary-model` from the private `/etc/sdn/sdn.env`. A returned JSON object failing code validation gets at most one primary-format repair with the exact validation errors. If that fails, or a primary request fails, try `fallback-model` once. There are no unbounded retries. Valid reports do not trigger the fallback. Both roles remain swappable in `.env`; no Anthropic settings are used.
7. Validate JSON schema, device/port identity, supplied evidence references and health/finding consistency. Save original provider responses separately from validated reports. An invalid result remains a visible failure, never a fabricated healthy report.
8. Merge validated chunk findings, preserve all chunk reports and mark `analysis_complete:false` if any chunk fails. Schema validation does not prove a model's diagnosis is factually correct; inspect evidence and the fixture score.
9. Save the final report and API usage records. Wait **30 seconds after the completed analysis**, then collect the next cycle. Analyses do not overlap. Bulk review can take several minutes; this is not a promise of a full model report every 30 seconds.

The package never polls switches directly, runs SNMP/SSH, modifies forwarding or calls Ryu write endpoints. Grafana's datasource query POST is a read-only metrics query. API calls go only to the user-configured HTTPS gateway. Slow model work runs outside Ryu.

## Report files

Runs are under `/var/lib/sdn/analyst/runs/<run-id>/`:

| File | Meaning |
|---|---|
| `run.json` | Bounds, interval, cycle outcomes and terminal run status |
| `latest.json` | Most recently completed cycle's report |
| `api_calls.jsonl` | Every model request, role, latency, usage and validation outcome |
| `responses/*.json` | Original provider envelopes, including failed/truncated outputs |
| `cycle-NNN/input.json.gz` | Full captured input, including all raw observations supplied through the model evidence path |
| `cycle-NNN/manifest.json` | Input hash, source hashes, aliases and complete chunk/source map |
| `cycle-NNN/core-report.json` | Early core-only result; not a completed review of all inputs |
| `cycle-NNN/chunks/*.json` | Each validated report or explicit failure |
| `cycle-NNN/report.json` | Combined report, findings, recommended actions and coverage status |
| `cycle-NNN/ground-truth-private.json` | Fixture scoring truth; excluded from model input |

Report fields include `network_health`, `findings`, `recommended_actions`, `analysis_complete`, `read_only:true` and `actions_executed:[]`. Each finding has category, severity, known device/port or null, evidence references, observation, explanation and advisory actions. Recommendations remain plain text; no executor exists.

Original large counters remain exact integers in the raw input. Prometheus's original value strings are retained, including its floating-point rounding; its derived view never replaces the originals. Failures and unavailable data are preserved.

All generated files use private permissions. No credentials are copied into prompts, source code, browser code or API logs. Existing `.env` and Grafana token permissions are checked. Existing monitoring services, dashboard, Ryu and teammate apps are not restarted or altered.

## Run a bounded, attended test

On the controller:

```sh
cd /opt/sdn/analyst
python3 -m sdn_analyst.run --cycles 2 --interval 30 --max-calls 128 --max-seconds 1200 --workers 4
```

Defaults are two cycles, a 30-second completion-to-next-start pause, 128 total model requests, a 20-minute maximum, and four concurrent chunk reviews within a cycle. There is a single-process lock. Ctrl-C/SIGTERM or creating `<run-directory>/STOP` stops further calls; current bounded requests finish/timeout. No service is enabled to leave an unattended inference loop running after the verification.

DeepSeek requests disable reasoning and allow up to 8,192 output tokens. Muse requests use the supported OpenAI `reasoning_effort=low` option and allow up to 12,288 output tokens so reasoning cannot consume the original 4,096-token answer budget. Its gateway adapter rejects the DeepSeek-specific `thinking` parameter, so that field is not sent to Muse. Per-request timeout is 90 seconds, bounded further by the remaining run deadline. Every actual attempt, including a format repair or fallback, counts against the run call budget.

For the labelled copied-data test:

```sh
python3 -m sdn_analyst.run --cycles 2 --interval 30 --fixture-first --max-calls 128 --max-seconds 1200
```

Only cycle 1 receives three overlays in a copied collector snapshot: Arista1 Ethernet19 down, OVS2 DPID/statistics absent and an unexpected high-priority DNS drop on Arista2. Other source observations retain their original values/times; the model must handle differing source freshness. The fault list is kept outside prompts. Cycle 2 reads unmodified live observations. No devices are faulted. These fixtures do not complete B1's separately scoped hardware fault demonstration.

## Verification and limits

```sh
python3 -m unittest discover -s tests -p test_analyst.py -v
```

Tests cover lossless source packing/reassembly, exact integers and label presence, repeated decoding headers, source isolation, fixture immutability, model roles/fallback, budgets/stops, schema and evidence identity, complete coverage and honest failed-chunk reporting.

Gateway `usage.cost` is logged as provider-reported; zero does not establish zero list-price consumption. The full returned usage object retains the gateway's list cost and allowance fields when supplied. Missing prices remain unavailable; no invented dollar estimate is used.

Initial trial failures are retained in their original run directory. See the project `AI_ANALYST_STATUS.md` for the final tested run, the actual JSON files, model/fallback outcomes and remaining limitations.

## Changes on 2026-11-30 (hardware fault demo)

Found by the blind hardware demo (`evidence/20261130T114134Z_b1_hardware_demo` in the team workspace). Run 2 found
the redundant-link failure and the host port down, but missed a rogue drop rule and a traffic surge.

- **Code tables in the shared core** (`evidence.py`). The model now gets two tables that code computes, and reads
  them instead of working them out:
  - `capture/rule_owners`: each installed rule's application, from its cookie and the NSOT `default_flows`
    (gateway `0x444A4757…`, DNS `0x444A444E…`, DHCP `0x40`/`0x41`, B2 `0x4149…`, B3 autopilot `0x4150…`, switch
    default `0`). `unknown_owner_rules` lists every other rule with its match, actions and counters. On the demo
    input it lists exactly the planted rule.
  - `capture/port_rates`: per OpenFlow port, packets/s and bytes/s over the last 2 minutes, the same rate averaged
    over the hour before (ending 5 minutes ago), and `*_times_usual` (ratio, with a 1 packet/s floor). At the demo
    moment, OVS1 port 4 ran 267 packets/s against a usual 2.6.
  - The raw observations are unchanged. Inputs saved before this change still work (`available: false`).
- **Prompt** (`model.py`): it no longer says host1 may be unplugged, and it points at the two tables. An
  unknown-owner rule is a warning `flow_anomaly`; a port far above its usual rate (for example 10×) is a
  `traffic_flood`. The `port_scan`/`traffic_flood` lines the B3 team added are unchanged.
- **Model gateway** (`model.py`, earlier the same night):
  - DeepSeek also gets `reasoning_effort: none`. The gateway's new `deepseek-flash` ignores `thinking: disabled`
    and spent the whole 8,192-token budget on reasoning.
  - HTTP 403, or a 503 that mentions a subscription, skips only that model for the rest of the run; 401 still
    stops the run.
  - HTTP 429 waits 5, 15, then 30 s and retries the same model.
- **Tests:** `tests/test_owners_rates.py` (8 tests).
- **Backups** (team workspace): `backups/controller/analyst-model.py.before-gateway-fix-20261130T114126Z` and
  `backups/controller/analyst-before-owners-rates-20261130T120027Z/`.
