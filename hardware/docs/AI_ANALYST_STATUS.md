# B1 JSON analyst — current implementation status

**New mode/UI milestone:** [AI_MODES_STATUS.md](AI_MODES_STATUS.md) records the user-selected HITL/Jev and AUTO Jev/MCP simulation page. Approval/history and real local MCP simulation calls are tested; no device writer or unattended loop was enabled. The original B1 CLI and historical milestones below remain intact.


**Jev update (2026-11-15):** the authorized structured-action selection stage is deployed and verified. DeepSeek/Muse findings feed code-built candidates, Jev selects an ID, and code saves the exact typed bundle with execution disabled. All 627 saved/fresh selections validated; three known copied-fault choices matched expectations. Fresh review covered 43/43 chunks; 63 controller tests passed. Both bounded trials are stopped, and flow/port/five-datapath state is unchanged. See [implementation and limitations](JEV_IMPLEMENTATION_STATUS.md) and [reviewed evidence](evidence/20261115T191033Z_jev_action_selection/README.md). This does not establish overall diagnostic accuracy. The original milestone below remains its historical record.

Updated 2026-11-15. **The selected read-only JSON-loop milestone is deployed and verified.** Two complete cycles finished; this does not complete B1's hardware fault demonstrations or establish diagnostic accuracy for every model alert.

## Authorized stage

The user selected a read-only analyst loop, with a **30-second pause after each analysis**, returning JSON findings and recommended actions without applying them. Use the configured DeepSeek primary and Muse fallback. The user confirmed that planted errors for this first test should be overlays in **labelled copies of telemetry**, leaving devices untouched. No approval UI, intent application, responder or DevOps gate belongs in this stage.

Code is deployed at `/home/sdn/dj/sdn-analyst`. Design/operation details: [package README](sdn_analyst/README.md). All current collector observations, the physical NSOT, all scoped Prometheus samples and the SDN Grafana views are represented without silently dropping values. Data is losslessly packed and split into review chunks; exact originals and provider responses are saved privately.

## Verified run

- Completed controller run: `/home/sdn/dj/sdn-analyst/runs/20261115T103013Z-acceptance`.
- Current local pointer: `setup-evidence/analyst-active-run.json` (private).
- Run completed two cycles: fixture overlay first, then unmodified live data. Each reviewed **43/43 chunks**. The configured 30-second pause measured **30.113 seconds**. Trial bounds were 256 requests, 1,200 seconds and four concurrent chunk reviews; the bounded trial is now stopped. No inference service is enabled for unattended operation.
- The revised fixture core returned valid JSON using the primary model after one citation-format repair. It identified the missing OVS2 datapath, Arista1 Ethernet19 redundant-link failure and the unexpected Arista2 DNS drop.
- Full supplementary review and the second cycle both passed schema/identity/reference and coverage checks. Inputs contained 54,064 and 54,085 SDN Prometheus series respectively, with the current collector records and all five OpenFlow inventories, plus 32 ordinary Grafana expressions and its duplicate raw-SNMP panel view. Series counts can change between snapshots.
- Local and final controller tests: **34 passed**. A separate real Muse request also returned schema-valid JSON. That explicit fallback availability probe is distinct from an actual primary-provider outage; automatic transition/repair behavior is covered in tests.
- Fresh read-only Ryu checks confirm flow semantics, port config/state and all five connected datapaths match the preflight baseline. No device port, management interface, rule, Ryu service or monitoring configuration was changed by this work.
- Trial plus Muse probe used **126 requests**, with gateway-reported cost `0.0` and list-price metadata `1.71909136`. Across the two retained failed trials and final run: 139 requests, list-price metadata `1.83402302`; one failed request has unavailable cost. Zero reported charge is not zero allowance/list-price consumption.
- Final checked evidence: [index and four screenshots](evidence/20261115T103013Z_b1_json_analyst/README.md), [complete fixture JSON](evidence/20261115T103013Z_b1_json_analyst/fixture-report.json), [complete live JSON](evidence/20261115T103013Z_b1_json_analyst/live-report.json), [acceptance audit](evidence/20261115T103013Z_b1_json_analyst/acceptance.json).
- Screenshot presentation was subsequently corrected at the user's request: all four main images now show normal interactive SSH windows with real frames, prompts and ordinary `jq`/`curl` output. Scripted capture labels were removed from the presentation. The saved reports and inference results are unchanged; old labelled images are archived privately.

## Earlier trials retained

1. `runs/20261115T102027Z-acceptance`: stopped after a nested NSOT citation mismatch and Muse exhausting a 4,096-token answer budget. This partial trial is not acceptance evidence.
2. `runs/20261115T102556Z-acceptance`: stopped at failed core validation. DeepSeek omitted `coverage_notes`/emitted an invented reference; Muse's gateway rejected the DeepSeek-specific `thinking` option when converting to its Responses backend.

Fixes preserve the failures: resolve only actual nested NSOT fields, provide allowed references and parsed observed datapath/port facts, add at most one primary format-repair using code errors, use Muse's supported `reasoning_effort=low` and a larger output budget, and stop spending on bulk review if the core cannot validate. Source and decoding headers are repeated for every continuation.

## Completed acceptance work

- [x] Complete fixture/live reports and all 86 chunk checks; three fixture faults found, none missed by the presence/category score.
- [x] Real configured primary responses and a real configured Muse availability check.
- [x] Fresh flow/port/datapath preservation checks against the saved baseline.
- [x] Usage/cost metadata, initial failed trials and an honest [failure/limitations log](AI_ANALYST_FAILURE_LOG.md).
- [x] Actual JSON files and four visually checked direct-SSH terminal screenshots, with clear names/captions and source hashes. These are not Guacamole images or rendered output cards.
- [x] Source/configuration references, private artifacts and final deployment documentation under the controller project.

The report validator checks structure, references and identity; it does not prove every diagnosis or suggested operator command is correct. The full reports retain **242 fixture and 179 live model findings**, including repeated/informational/unverified alerts. Both model summaries say `critical`; this is not an independently confirmed outage assessment. The known overlays were recognized, but severity, extra findings and vendor-specific advice still need accuracy work. See the failure log. Nothing recommended by the models is executed.

The full B1 rubric still requires separately scoped **hardware** fault demonstrations; copied fixtures do not complete that requirement. B2/B3 and B4 implementation remain pending.
