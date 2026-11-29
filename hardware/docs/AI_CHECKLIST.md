# Entire AI scope — checklist and source map

**Mode/UI prototype completed:** the user selected HITL fixed to Jev and AUTO with Jev/MCP options. The authenticated saved-scenario simulator, approval gate and history are deployed and verified; live B3 detection/remediation, continuous hardware trials and B2 application remain unchecked. See [AI_MODES_STATUS.md](AI_MODES_STATUS.md).

Reviewed 2026-11-15 against a fresh Google Doc export, the full meeting review/transcript, and reference GitHub commit `b2116ec`. This is the detailed checklist for Part B; the numbered whole-lab checklist remains [CHECKLIST.md](CHECKLIST.md).

**All AI work belongs to Dheeraj.** Walker owns DHCP, Sang owns DNS, and they own the network/forwarding build. We integrate with their work without implementing or changing their components. See [current ownership](OUR_WORK_PLAN.md).

## 1. The whole AI part at a glance

| Objective | What it does in plain language | Required demonstration | Points | Hardware AI status |
|---|---|---|---:|---|
| **B1 — Analyst** | Looks at the network and explains what seems wrong. Recommendations are advisory. | At least three planted issues, including redundant-link failure; show findings and misses. | 8 | JSON loop tested with copied faults/live observations; hardware fault demos and accuracy work pending |
| **B2 — Intent controller** | Turns your written request into a checked policy that you explicitly approve before application. | At least four accepted intents, covering vendor and OVS targets, plus separate bad requests. | 9 | Not implemented |
| **B3 — Closed-loop responder** | Repeatedly observes threats and responds in human-approved or autonomous mode. | Scan, flood, unauthorized flow and link-failure detection; actions on both OVS servers and a vendor switch; at least five continuous minutes. | 10 | Not implemented |
| **B4 — Advanced technique** | Our selected direction tests candidate changes in a virtual lab before hardware. | TA/instructor approval before building, a working demonstration, and comparison with a baseline. | 8 | Selected for discussion; approval and implementation pending |
| **B5 — Reliability, safety and cost** | Keeps the evidence explaining errors, API usage, costs, decisions and production limitations. | Failure/false-positive log, cost log, AI-use disclosure and readiness analysis. | 5 | B1 failure/usage records started; final disclosure/readiness analysis pending |

**Total: 40 points.** B1, B2 and B3 are the three main behaviors. B4 is the advanced validation technique, and B5 runs alongside all development. Shared model access, validation, evidence and UI support those behaviors; they are not extra grading objectives.

**Status key:** `[x]` means supported by our saved hardware/configuration evidence; `[ ]` means unfinished. Unlabelled tasks below implement a lab requirement. **Decide together** marks a behavior we have not agreed. **Adaptation** marks proposed implementation/verification work beyond the rubric's exact wording. **Team plan** comes from the discussion or annotations. **Bonus** is optional credit. A completed virtual-reference implementation does not check off a hardware task.

This document records the scope for discussion. It does not approve new AI behavior, hardware writes, fault injection or the B4 build.

## 2. Foundations already available

- [x] **F01 — Physical inventory:** one physical NSOT with the real five OpenFlow switches, DPIDs, ports, links and protected-traffic definitions. [NSOT](nsot.json)
- [x] **F02 — Controller path:** OpenFlow 1.3 connections and private Ryu REST are available. [Setup status](setup-status.md)
- [x] **F03 — Trace evidence:** BFS/router prediction plus installed-flow comparison are deployed. This does not prove packet delivery. [Trace status](trace-implementation-status.md)
- [x] **F04 — Monitoring:** all eight assigned devices are monitored through the existing stack; SDN jobs/labels/dashboard are isolated from the traditional labs. [Monitoring acceptance](MONITORING_STATUS.md)
- [x] **F05 — Original observations:** raw records retain source identity, timestamps, unusual counters and collection failures; the value audit documents Prometheus precision limits. [Value audit](evidence/20261115T055714_sdn_monitoring/VALUE_AUDIT.md)
- [x] **F06 — UI foundation:** shared authentication, controller-hosted UI workspaces and the authenticated Grafana route exist. AI screens do not exist yet. [UI deployment](UI.md)
- [x] **F07 — Model configuration:** the private controller `.env` has the OpenAI-compatible gateway and selected model IDs: DeepSeek `deepseek-v4.1-flash` primary, Muse `muse-spark-1.3-contributor` fallback. The roles can be swapped in configuration.
- [x] **F08 — Source review:** previous AI code and design are available as a virtual-lab reference. See the cross-links under each objective below.

**New verified milestone:** [B1 JSON loop](AI_ANALYST_STATUS.md) completed two full 43-chunk cycles, recognized three copied faults, used the configured primary and verified Muse availability, and saved four actual SSH screenshots. Runtime primary/repair/fallback code is tested; all extra model diagnoses are not independently verified. Hardware fault demonstrations, B2 enforcement/validation and B3 response loops remain unfinished.

**Authorized Jev extension:** implemented after explicit user approval. The analyst's original findings are preserved; Jev chooses from complete, NSOT-bound recommendation bundles with no execution. Verified 421 historical plus 206 fresh selections, three expected fixture choices, 63 controller tests and four normal SSH screenshots. See [Jev status](JEV_IMPLEMENTATION_STATUS.md). Hardware demonstrations, general diagnostic accuracy and enforcement remain pending.

## 3. Shared AI components — build once, reuse across B1–B3

Sources: [Google Doc: ground rules and integration][doc] · [meeting: shared API/UI and bounded operation][t-shared] · [reference model client][r-client] · [reference collector][r-collector] · [reference validator][r-validator].

| Processing step | Component responsible | What the model may do |
|---|---|---|
| Read intended state and observations | Physical NSOT plus collector | Nothing; these are inputs, not model inventions. |
| Explain an observation or interpret a request | Configured model through our backend | Return a structured explanation or proposed policy. |
| Check output and construct an allowed plan | Application code | The model cannot overrule schema, identity, protection or capability checks. |
| Permit an action | Human for B2; agreed HITL/AUTO policy for B3 | A recommendation is not permission to execute. |
| Apply and check the result | Same Ryu/controller path, read-back and audit code | No direct model SSH, arbitrary commands or bypass of the controller. |

- [ ] **S01 — Decide together:** review new stages' evidence, schemas, supported actions, approval/autonomy behavior and limits before implementing them. The user has selected and tested the B1 JSON-loop scope, superseding the earlier [on-demand B1 proposal](B1_DESIGN_REVIEW.md). The [B2 plan](AI_INTENT_PLAN.md) remains a discussion draft; its action/approval choices are not approved by the B1 work.
- [x] **S02 — Model client:** B1 reads the private `.env` keys and primary/fallback roles through the OpenAI-compatible interface. Both configured models returned real validated JSON; primary/repair/fallback paths and bounds are tested. No secrets are exposed to the browser or logs. No model training is required.
- [ ] **S03 — Decide together:** set timeouts, token/call budgets, repair/retry limits and fallback triggers. Implement the chosen bounds and explicit stop conditions. A valid refusal or failed policy check must not be bypassed by asking the fallback for permission.
- [ ] **S04 — Structured output:** validate every model response in code before it can influence an action; distinguish malformed output, clarification, refusal, unavailable data and a valid result.
- [x] **S05 — Evidence integration:** B1 reads the collector, physical NSOT, full SDN Prometheus vector and Grafana views, retaining timestamps, errors and original-record references. Monitoring queries explicitly select `project="sdn-hardware"` and the SDN job where applicable. Full chunk coverage and input hashes were checked.
- [ ] **S06 — Decide together:** choose what is included in each prompt versus available by raw-record reference. Preserve all collected originals, including unusual values; mark missing/unsupported readings as unknown rather than zero or healthy.
- [ ] **S07 — Protected traffic validator:** enforce DNS, DHCP and management protection in code using the same NSOT. Check overlapping/broad matches and both traffic directions, including UDP/TCP DNS and DHCP request/reply traffic. Coordinate actual protected-rule placement with the application owners.
- [ ] **S08 — Physical planning adaptation:** resolve only known devices, hosts and data ports; check live connection/capability/conflict state. Account for HP's pipeline and the real control port 6653 rather than virtual topology assumptions.
- [ ] **S09 — Decide together:** allocate AI rule ownership, table/priority/cookie placement, expiry and allowed reversal. Preserve teammate/protected/unowned rules; determine which vendor actions are actually supported.
- [ ] **S10 — Adaptation:** bind an approved action to an exact plan, recheck fresh state before writing, then verify the installed result. An HTTP success is not proof of the intended rule or packet effect.
- [ ] **S11 — Shared records:** correlate snapshot, request, model attempt, validation, approval, action and read-back IDs; capture every API attempt and failure for B5 from the first inference test.
- [ ] **S12 — Deployment adaptation:** keep AI code under `/home/sdn/dj`, reuse authenticated backend/UI paths and keep Ryu's raw write API private. Keep slow model work outside the controller's packet/event-processing loop.

**Shared acceptance:** the agreed client and validator work against the physical inventory; invalid/unknown/protected proposals cannot write; failure and stop behavior are tested; logs contain no credentials. Reference retry counts, priorities and thresholds are examples, not decisions for this hardware.

## 4. B1 — AI network analyst

**The question it answers:** “What is happening, what looks wrong, and what evidence supports that?” B1 does not apply a remedy.

Sources: [Google Doc: B1][doc] · [meeting: B1 requirements][t-b1] and [fault-selection discussion][t-faults] · [reference evidence preparation][r-b1-evidence], [analysis call][r-b1], [prompt][r-b1-prompt], [experiment scoring][r-b1-score].

- [x] **B1.01 — Inputs:** the tested loop supplies flow tables, port counters/rates, drop rules and link state for all five physical OpenFlow datapaths, plus the collected host/appliance health and scoped monitoring views. Coverage is recorded.
- [x] **B1.02 — Selected first stage:** the user chose JSON files with recommended actions only and a 30-second pause after each completed analysis. Copied-data fault tests were explicitly confirmed. The earlier on-demand UI-first proposal is superseded; no AI UI or enforcement is included yet.
- [x] **B1.03 — Prompt/context adaptation:** intended topology/protection, observed evidence and the expected closed-forwarding/HP/absent-host baseline are supplied. The model still emits unnecessary or questionable findings; those limitations are preserved in the failure log rather than declared correct.
- [x] **B1.04 — JSON report:** findings, evidence, explanations and recommended actions are saved; device/port/reference/schema checks run in code. This verifies structured output, not the factual correctness of every diagnosis or recommendation.
- [ ] **B1.05 — Decide together:** select at least three observable planted issues, including the redundant-link failure. Downed-device or incorrect DNS/DHCP configuration were candidates, not a finalized fault list; coordinate any teammate-service test.
- [x] **B1.06 — Hidden ground truth:** copied-fault truth is stored separately, excluded from prompts and scored after analysis. The model receives observations and intended state, not the injected fault list. Keep the same separation for future hardware tests.
- [ ] **B1.07 — Demonstrate and score:** run the approved hardware cases, record what the model found, what it missed, incorrect findings, and likely reasons. A fixture-only test does not complete the hardware demonstration.
- [x] **B1.08 — JSON-stage evidence:** exact inputs/provider responses, report/source hashes, code/schema, model/attempts, latency and usage are retained. Four actual SSH desktop captures were visually checked. AI API/UI work remains a separate unselected stage; no public AI endpoint is claimed.

**Pass check:** at least three documented hardware issues including redundant-link failure, useful reports, and an honest found/missed analysis. Existing monitoring and prior non-AI link tests are foundations, not this AI demonstration.

## 5. B2 — Intent controller

**The question it answers:** “Can you turn my requested policy into a valid, explicitly approved network change?”

`Operator request → model translation → code validation/plan → human confirmation → controller action → verification`

Sources: [Google Doc: B2 and integration][doc] · [meeting: translation/approval][t-b2] and [four intents plus bad requests][t-b2-demo] · [reference translator][r-b2], [planner][r-b2-plan], [confirmation/application][r-b2-apply], [validator][r-validator], [approval UI store][r-approval-store].

- [ ] **B2.01 — Decide together:** choose supported policy actions and response schema. The virtual reference supports block, removal of an owned block (“allow”), and rate limit; those are reference choices, not a requirement to copy every action.
- [ ] **B2.02 — Translation:** accept natural language and return a structured policy or a clear clarification/refusal. Unknown addresses must never silently become `any`; unresolved physical hosts stay unresolved.
- [ ] **B2.03 — Validation:** reject unknown hosts/devices, contradictory or conflicting policy, and any protected-flow disruption. Use the shared code validator, not prompt instructions alone.
- [ ] **B2.04 — Capability adaptation:** map the policy to known physical targets and supported actions, including vendor/OVS differences. Do not silently turn an unsupported rate limit into a block.
- [ ] **B2.05 — Team plan:** show the interpretation, affected devices/traffic, exact proposed changes and validation result in the existing authenticated UI. **Adaptation:** implement and test preview/dry-run before enabling writes.
- [ ] **B2.06 — Human confirmation:** require explicit confirmation before each application. B3 autonomous mode must not remove this B2 requirement. **Decide together:** approval expiry and handling of changed/stale plans.
- [ ] **B2.07 — Apply and verify:** send only the approved, still-valid plan through the same controller. **Adaptation:** read back its identity/fields, report partial failure honestly and verify packet effects when test traffic is available.
- [ ] **B2.08 — Adaptation:** implement the agreed expiry/undo behavior using exact AI ownership; prove it cannot remove teammate or protected rules.
- [ ] **B2.09 — Accepted demonstrations:** demonstrate **at least four accepted intents**, including one applied to a vendor switch and one to an OVS server, with actual hardware results.
- [ ] **B2.10 — Bad-request demonstrations:** separately test several ambiguous, impossible and contradictory requests. Also exercise protected/unknown requests and verify correct refusal or clarification; no unintended network change.
- [ ] **B2.11 — Adaptation:** test malformed responses, inference failure, human rejection, approval timeout, stale plans, unsupported actions and read-back failure; retain request-to-result evidence.

**Pass check:** four successful accepted hardware intents plus separate bad requests, human approval, NSOT/code protection, and verified results. The Doc's informal bullets calling intents 3/4 “bad” do not replace its explicit “four intents … plus several bad requests” requirement.

## 6. B3 — Closed-loop responder

**The question it answers:** “Can we detect threats repeatedly and take a bounded, justified response without harming normal service?”

`Observe → detect candidate → classify → validate response → HITL/AUTO permission → apply/check → retain history → observe again`

Sources: [Google Doc: B3][doc] · [meeting: threats][t-b3], [mode toggle][t-b3-modes], [normal-traffic testing][t-b3-normal], [five-minute loop/history][t-b3-history] · [reference detector][r-b3-detect], [model classification/planner][r-b3-plan], [responder loop][r-b3-loop], [sensor][r-sensor], [policy defaults][r-b3-policy], [scenario scoring][r-b3-score].

- [ ] **B3.01 — Decide together:** define evidence and detection criteria for scan, flood, unauthorized flow and link failure. Calibrate against this hardware's normal behavior; old virtual thresholds are not measurements here.
- [ ] **B3.02 — Scan visibility adaptation:** establish an agreed source of connection/port-scan evidence. Aggregate port counters alone cannot identify which destination TCP ports were scanned. Coordinate any sensor rules with the forwarding owners.
- [ ] **B3.03 — Flood detection:** evaluate rates and relevant attribution evidence. Preserve counter anomalies and uncertainty; an unexplained huge counter alone does not prove a flood or identify the attacker.
- [ ] **B3.04 — Unauthorized-flow detection:** compare against the actual approved rule/owner registry. HP defaults and teammate rules must not become “rogue” merely because their cookies differ from the virtual reference.
- [ ] **B3.05 — Link-failure detection:** use mapped endpoints, reported port/events and freshness. Either end reporting down is evidence; unknown/stale data must not be presented as a verified working link. Existing tests showed asymmetric peer reporting.
- [ ] **B3.06 — Classification:** use the model to classify candidates with explanations, then validate its structured result in code. **Decide together:** the relationship between deterministic detectors, model judgment and the response policy.
- [ ] **B3.07 — Both modes:** support human-in-the-loop and autonomous operation. **Team plan:** expose a mode toggle in the UI. **Decide together:** allowed autonomous actions, limits, confidence/evidence rules and escalation behavior.
- [ ] **B3.08 — Action planning:** apply shared NSOT/protected-flow/capability checks before any response. Demonstrate safe attribution; the reference project's “blocked the flood victim” failure must be covered by our tests.
- [ ] **B3.09 — History:** retain incidents and our own actions so later cycles recognize an existing remedy instead of undoing or repeatedly reinstalling it. **Adaptation:** define deduplication, expiry, recovery and cleanup behavior together.
- [ ] **B3.10 — Vendor/OVS demonstrations:** demonstrate actions on **both OVS servers and at least one vendor switch**. Document unsupported capabilities and the agreed fallback; do not assume every device supports meters or the same tables.
- [ ] **B3.11 — Normal-traffic trials:** repeat benign traffic runs, record false positives and explain corrections without hiding failures.
- [ ] **B3.12 — Continuous trial:** run for **at least five continuous minutes** while introducing the required threats, with mode, detections, responses and normal-service observations recorded. Include a maximum iteration/clear stop condition; do not leave an AI loop unattended.
- [ ] **B3.13 — Bonus:** automate a validated link-failure response (+3). Required link detection remains separate. Coordinate with the network owners so the responder does not compete with their failover logic.

**Pass check:** all required threat classes detected, both operating modes demonstrated, required action targets covered, normal-traffic trials and the five-minute run saved. Historical trace failure/recovery tests did not demonstrate AI response or traffic failover.

## 7. B4 — Advanced technique: virtual validation before hardware

**The question it answers:** “Does testing a candidate change in an isolated lab help us reject bad changes before applying them to hardware?” This is the selected team direction; the detailed pipeline still needs agreement and TA approval.

Sources: [Google Doc: B4 annotation][doc] · [meeting: scripted unit/virtual checks][t-pipeline] and [selected technique/approval/evaluation][t-b4] · reference building blocks: [virtual topology][r-virtual], [virtual checks][r-virtual-checks] and [unit tests][r-tests]. **These building blocks do not constitute the requested gate.**

- [ ] **B4.01 — Required approval:** propose the selected technique to the TA/instructor and record approval **before building it**. No approval is currently recorded.
- [ ] **B4.02 — Decide together:** define what enters the gate, when it runs, what it tests and the evidence needed for a pass. A proposed flow is unit/schema/NSOT checks → isolated virtual trial → behavior/protected-traffic checks → report → approved hardware path.
- [ ] **B4.03 — Team plan:** build the isolated virtual validation stage only after approval. Keep its test addresses, fault injection and controller separate from physical management and production lab services.
- [ ] **B4.04 — Decide together:** define rejection, timeout, incomplete-test and stale-result behavior; bind a passing result to the exact candidate and topology version rather than treating any old pass as permission.
- [ ] **B4.05 — Adaptation:** identify what OVS emulation cannot establish about Arista/HP behavior, meters and multi-table processing; retain necessary physical capability/read-back checks.
- [ ] **B4.06 — Demonstrate:** show the approved technique working in the network-change workflow and explain why it was chosen. B2 human confirmation still applies; B4 does not grant extra autonomy.
- [ ] **B4.07 — Evaluate:** compare with a baseline and report whether results improved. **Decide together:** measures such as unsafe candidates rejected, missed failures and additional latency.

**Scope clarification:** a full Jenkins deployment is not required by the discussion. AI trace explanations, RAG/vendor-document retrieval, tool calling, hosted-vs-self-hosted comparison and a second-model reviewer were **alternative examples**, not additional mandatory projects. Muse as an availability fallback is not automatically a second-model verification technique.

## 8. B5 — Reliability, safety and cost records

**The question it answers:** “Where was the AI wrong, what did it cost, what did we change, and why is this still a lab system?” Start these records with the first model call.

Sources: [Google Doc: B5 and budget][doc] · [meeting: reliability/cost/disclosure][t-b5] · [reference call logging][r-call-log], [cost aggregation][r-cost], [failure log][r-failures], [AI-use disclosure][r-disclosure], [readiness analysis][r-readiness].

- [ ] **B5.01 — Failure log:** record malformed output, incorrect conclusions, unsafe translations, API failures, false positives and missed issues, with evidence, consequences and the fix or explanation.
- [ ] **B5.02 — Ground truth adaptation:** distinguish confirmed false positives from operator rejection or disagreement. Record a rejection even when ground truth is unknown; do not automatically count every rejection as a false positive.
- [ ] **B5.03 — Usage/cost log:** record all API attempts, model, purpose, usage, duration and failure status; aggregate team totals. Distinguish provider-reported cost, an explicitly priced estimate and unavailable cost.
- [ ] **B5.04 — Budget controls:** use economy-tier development models and the agreed bounded loops/call limits. The guide's typical 1,000–1,500 calls is an estimate, not an allocation or our measured usage.
- [ ] **B5.05 — AI-use disclosure:** accurately describe AI tools used to build this hardware project, including current Codex assistance. Do not copy the previous project's different tool attribution as our own history.
- [ ] **B5.06 — Production-readiness analysis:** address data privacy, hosted/private model choices, approval/access control, failure modes and changes needed before real deployment. Do not claim this lab is production-ready.
- [ ] **B5.07 — Design record:** preserve actual prompts/schemas and versions, validation logic, autonomy boundaries, model/fallback decisions and the reasoning behind the choices we agree together.
- [ ] **B5.08 — Team plan:** provide authenticated UI views for failures, approvals/history and API usage/cost. Keep secrets and credential-bearing raw records out of public pages and submissions.

**Reference lessons to retest:** schema not sent to the model, gateway/header errors, token exhaustion, blocking a flood victim, stale inventory and silently widening an unknown IP to `any`. Those are previous-project incidents, not newly observed hardware failures. See [the pinned failure log][r-failures].

## 9. UI, integration and final evidence

Sources: [Google Doc: integration/final deliverables][doc] · [meeting: final demonstration/design records][t-final] · [reference console][r-console], [event feed][r-events], [design documentation][r-design].

- [ ] **U01 — Decide together:** agree the AI navigation/screens: analyst, intent preview/approval, responder mode/status/history, validation-gate results and reliability/cost views. These can be sections in the existing UI; five separate apps are not required.
- [ ] **U02 — Integration adaptation:** reuse the shared SDN login and controller backend; expose task status, errors, model usage and evidence links. Desktop verification is the requested target; mobile work is not needed.
- [ ] **U03 — Team boundaries:** consume Walker's/Sang's agreed APIs and baseline when ready; agree ownership/protected-rule contracts without modifying their DHCP, DNS or forwarding implementations.
- [ ] **U04 — Final combined demonstration:** exercise the team-designed Part A/AI scenarios and prepare for an instructor/TA surprise scenario. Verify real traffic and protected services when the host and forwarding baseline are available.
- [ ] **U05 — Submission:** package Part A/B code, hardware/application documentation, AI schemas/prompts/validation/autonomy design, B5 logs/analysis and individual contribution statements/teammate grades. Keep credential-bearing sources private.
- [ ] **U06 — Evidence:** save original inputs, model outputs, approvals, device read-back and actual desktop captures for each completed milestone. Clearly label fixtures, virtual tests and hardware tests; check off only demonstrated work.

## 10. What can proceed, and what must wait

| Work | Can progress with current foundations | Dependency for completion |
|---|---|---|
| Shared client, schemas, validator and B5 records | Joint design review, then local/read-only development | Agreed behavior; real inference and negative-path verification |
| B1 analyst | Agreed live read-only reporting over existing telemetry | Separately scoped hardware fault demonstrations; service-owner coordination for DNS/DHCP faults |
| B2 | Translation, refusal tests, physical validation and dry-run preview | Approved action scope/ownership, complete real host inventory where needed, team baseline and hardware effect tests |
| B3 | Detection design, report/history logic and labelled fixtures | Required scan visibility, traffic sources/hosts, forwarding baseline, action/mode agreement and live trials |
| B4 | Prepare and discuss proposal now | TA/instructor approval before implementation; then isolated tests and baseline evaluation |
| Shared UI/REST | Our AI pages and adapters after design agreement | Actual teammate application contracts for final merged operation |

**Current selected sequence:** the read-only B1 JSON-loop milestone is now tested; review its accuracy limitations and agree the next bounded stage. B2 preview/actions, B3 detection/responses, AI UI and the B4 gate still need their design/scope decisions. The user deferred DevOps while finishing this analyst stage; TA approval remains required before building B4. Finish physical fault and integrated demonstrations only within separately selected scopes.

## 11. Source reconciliation and limits

- **Fresh source:** [live Google Doc][doc], with a [private dated text export][doc-export] for line-by-line review. B1 starts at export line 113, B2 at 144, B3 at 170, B4 at 191, B5 at 201, integration at 215 and final testing at 220. The export was downloaded on 2026-11-15.
- **Transcript:** links below open the original private meeting at the relevant line. Assignment speaker labels are inconsistent; the written assignments plus your latest explicit ownership clarification determine scope. Do not publish the raw transcript; it contains credential discussion elsewhere.
- **Reference code:** all GitHub links are pinned to commit `b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f`. Existing virtual scripts, passing fixtures and recorded virtual demonstrations are references, not evidence of hardware AI completion.
- **Device count:** B1 says “four hardware devices”; the verified topology has five OpenFlow datapaths. Cover all five. The management switch is monitored separately and is not an OpenFlow target.
- **Baseline differences:** virtual host addresses, cookie ownership, “healthy means no drop rules,” scan/flood thresholds and sensor assumptions cannot be copied into the hardware design. The current closed-forwarding state and HP default drops are expected.
- **Exact observations:** preserve original values even when Prometheus rounds very large integers. AI evidence packaging must disclose that distinction rather than replace raw facts with rounded samples or invented zeros.
- **Operational boundaries:** this checklist performs no live tests or configuration changes. Future work must preserve management access, never SNMP-poll .69, stay within the authorized devices/services and leave teammate code/configuration untouched.

[doc]: https://docs.google.com/document/d/1JDDhFZAAieSlbbFEkamQmKP3PhyMn7eR/edit
[doc-export]: /home/dheeraj/Desktop/sdnHardwareFinals/.source-cache/lab9-ai-checklist-source-20261115.txt:113
[t-shared]: </home/dheeraj/Desktop/sdnHardwareFinals/meeting/Nov 13 at 15-02.txt:735>
[t-pipeline]: </home/dheeraj/Desktop/sdnHardwareFinals/meeting/Nov 13 at 15-02.txt:397>
[t-b1]: </home/dheeraj/Desktop/sdnHardwareFinals/meeting/Nov 13 at 15-02.txt:958>
[t-faults]: </home/dheeraj/Desktop/sdnHardwareFinals/meeting/Nov 13 at 15-02.txt:1231>
[t-b2]: </home/dheeraj/Desktop/sdnHardwareFinals/meeting/Nov 13 at 15-02.txt:1132>
[t-b2-demo]: </home/dheeraj/Desktop/sdnHardwareFinals/meeting/Nov 13 at 15-02.txt:1180>
[t-b3]: </home/dheeraj/Desktop/sdnHardwareFinals/meeting/Nov 13 at 15-02.txt:1207>
[t-b3-modes]: </home/dheeraj/Desktop/sdnHardwareFinals/meeting/Nov 13 at 15-02.txt:1291>
[t-b3-normal]: </home/dheeraj/Desktop/sdnHardwareFinals/meeting/Nov 13 at 15-02.txt:1330>
[t-b3-history]: </home/dheeraj/Desktop/sdnHardwareFinals/meeting/Nov 13 at 15-02.txt:1342>
[t-b4]: </home/dheeraj/Desktop/sdnHardwareFinals/meeting/Nov 13 at 15-02.txt:1384>
[t-b5]: </home/dheeraj/Desktop/sdnHardwareFinals/meeting/Nov 13 at 15-02.txt:1480>
[t-final]: </home/dheeraj/Desktop/sdnHardwareFinals/meeting/Nov 13 at 15-02.txt:1537>
[r-client]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/llm_client.py#L69
[r-call-log]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/llm_client.py#L182
[r-collector]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/collector.py#L294
[r-validator]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/nsot_validator.py#L171
[r-b1-evidence]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/b1_analyst.py#L102
[r-b1]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/b1_analyst.py#L173
[r-b1-prompt]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/prompts/b1_v3_checklist.md
[r-b1-score]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/b1_experiment.py#L113
[r-b2]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/b2_intent.py#L126
[r-b2-plan]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/b2_intent.py#L165
[r-b2-apply]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/b2_intent.py#L244
[r-approval-store]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/applications/ai_approvals.py#L48
[r-b3-detect]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/b3_responder.py#L81
[r-b3-plan]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/b3_responder.py#L185
[r-b3-loop]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/b3_responder.py#L312
[r-sensor]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/applications/tcp_sensor.py#L85
[r-b3-policy]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/b3_policy.json
[r-b3-score]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/b3_scenario.py#L193
[r-virtual]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/virtual/lab9_net.py#L75
[r-virtual-checks]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/virtual/lab9_net.py#L299
[r-tests]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/tree/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/tests
[r-cost]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/cost_report.py#L29
[r-failures]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/docs/B5_FAILURE_LOG.md
[r-disclosure]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/docs/B5_AI_USE_DISCLOSURE.md
[r-readiness]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/docs/B5_PRODUCTION_READINESS.md
[r-console]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/applications/console.html
[r-events]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/applications/ai_events.py#L31
[r-design]: https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/docs/PART_B_DESIGN.md
