# Jev action selection

The user authorized this stage on 2026-11-15 after providing a separate Jev API key in the controller's private `.env`. This extends the read-only B1 analyst. It does not add an executor, an approval workflow, an AI UI or B2/B3/DevOps behavior.

The pipeline runs under `/home/sdn/dj/sdn-analyst`:

1. Collect the physical NSOT and current SDN collector/Prometheus/Grafana evidence using the existing isolated queries. Preserve the entire original snapshot.
2. DeepSeek, with the existing Muse fallback, identifies findings and writes explanations. Their configured roles remain unchanged.
3. Application code builds complete candidate bundles for each finding, using the NSOT and original observations rather than interpreting a suggested shell command.
4. Jev receives the evidence view and candidates in one `Choice` question. It selects a candidate ID and returns probabilities/confidence.
5. Code checks that response, then expands the ID into the exact offered target/parameters. It saves the original findings and new `structured_actions` together. Every recommendation has `execution_allowed:false` and `executed:false`.
6. When another cycle is requested, wait 30 seconds after analysis **and action selection** finish. Runs have finite cycle, time and request limits; no unattended service is installed.

The configured Jev key is read from `jev-api-key`. Optional `jev-model` and `jev-base-url` override the defaults `jev-1.14.0` and `https://api.typesafe.ai/v1`. The shared `.env` was not rewritten. Auth headers and keys are excluded from artifacts. The OpenAI-compatible gateway settings remain unchanged; Jev uses its separate official `/systemone` API.

The allowed recommendation types are `no_change`, `inspect_evidence`, `set_port_admin_state`, `inspect_openflow_connection` and `inspect_flow`. The only configuration recommendation offered in this stage is admin-up for a known, mapped, administratively disabled **data** interface with a successful recent observation at capture time. Management, unknown, unmapped, stale and already-admin-up ports do not receive that candidate. Missing datapaths and suspicious flows receive precise inspection choices. No rule deletion, service restart, SNMP polling or CLI command is dispatched.

This catalogue covers the discussed example and the existing three copied faults. Additional remedies and any future application behavior require a separate design discussion.

## Evidence boundaries

Jev receives the full NSOT, original finding, normalized observed datapaths/ports and a bounded view of that finding's cited original records. Large cited records are explicitly marked omitted with hashes and an archive pointer; they remain intact in the complete analyst input and were included in the primary analyst's lossless chunk review. Jev is not claimed to reread all bulk telemetry for every finding. Exact large integers use reversible decimal-string transport tags. Missing/odd observations are not corrected or discarded.

A typed action may still be a poor recommendation. Jev confidence is retained as reported, without an execution threshold or a claim of calibrated operational success. Earlier repeated/incorrect analyst findings remain in the report. A `no_change` choice does not erase a finding. Historical replays are labelled and every selection requires current-state revalidation before any possible future action.

## Verification

The saved fixture/live replay completed 421 selections and preserved all 421 original findings. The first three fixture choices matched the expected types: inspect the missing OVS2 connection; recommend admin-up for copied Arista1 Ethernet19; inspect the copied DNS-drop rule by table/cookie/match. This is a small known-case check, not a measurement of overall diagnostic accuracy or a comparison proving Jev is better than DeepSeek/Muse.

Controller tests: 34 existing analyst tests plus 29 Jev/integration tests passed. The fresh live pipeline reviewed 43/43 chunks and generated 206 findings, all preserved with 206 Jev selections. Across saved and fresh runs, all 627 responses were valid and all selected bundles exactly matched offered candidates. The replay pause measured 30.059 seconds. Both trials are stopped. Final flow semantics, port states and all five controller datapaths matched the pretrial baseline. Four normal framed SSH screenshots were visually checked. The acceptance record is linked below.

Evidence directory: `evidence/20261115T191033Z_jev_action_selection/`. The original B1 evidence is unchanged.

## Running a bounded live trial

From `/home/sdn/dj/sdn-analyst`:

```sh
python3 -m sdn_analyst.run --cycles 2 --interval 30 --max-calls 128 --max-jev-calls 512 --max-seconds 1200
```

This command makes new inference calls. The implementation checks `.env` automatically for Jev and retains DeepSeek/Muse configuration. Each run gets a private directory under `runs/`. Use Ctrl-C or create `STOP` in that run directory to stop. `analysis_complete` describes primary evidence review; `action_selection.complete` describes Jev; `pipeline_complete` requires both. A failed choice remains explicitly `not_selected`, and the process returns a failure status for incomplete pipelines. No implicit action is substituted.

For historical comparisons, `python3 -m sdn_analyst.replay_actions --sources <saved-cycle-1> <saved-cycle-2> --output <new-run-directory>` makes only new Jev calls and labels the reports historical. It preserves input hashes and the original primary findings; it does not claim fresh monitoring.

## Subsequent selector comparison

The user requested a read-only Jev versus DeepSeek/Muse native-function comparison. All three returned six valid choices, five preferred and six conservative acceptable choices in the supported profile. See [SELECTOR_COMPARISON.md](SELECTOR_COMPARISON.md) for exact cases, interface/latency limits and Muse compatibility errors. This comparison did not replace Jev in B1 or enable execution. The selector and future HITL/AUTO gate are independent, as discussed in [AI_EXECUTION_MODES_REVIEW.md](AI_EXECUTION_MODES_REVIEW.md).
