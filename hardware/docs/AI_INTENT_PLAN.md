# B2 Intent Controller: hardware implementation scope

Source review completed 2026-11-14. This is a **discussion draft, not an approved implementation design**. The user wants to understand and jointly choose the behavior before implementation so they can defend each decision in the project interview. Do not treat proposals in this file as authorization to implement or deploy them. The hardware AI application has not been built or inference-tested yet. API credentials/model-role configuration is already stored privately on the controller. The current trace application remains read-only.

## Decision status

**Required by the lab:** natural-language policy input; structured output; code validation against the same NSOT, including unknown targets, conflicts and protected flows; human confirmation before B2 application; the same controller path; at least four valid intent demonstrations covering vendor and OVS targets plus separate bad requests; actual evidence and B5 records.

**Already chosen by the user:** OpenAI-compatible gateway only; DeepSeek primary and Muse Spark fallback, configurable in `.env`; controller project work under `/home/sdn/dj`; integration with the existing DJ UI; desktop evidence is sufficient. Keep these choices unless the user changes them.

**Reference behavior, still to discuss for this hardware:** block/allow/rate-limit action set; exact intent schema and how missing details are handled; deterministic placement strategy; vendor-capability rules; cookie/priority/table assignments; expiry, undo and partial-failure behavior; approval preview and timeout; retry/repair/fallback triggers; initial test cases and delivery stages. The old project's 120-second approval window and retry counts are examples, not rubric requirements or newly approved values.

The numbered sections below map the existing implementation to candidate hardware/UI behavior. Discuss the open decisions with the user before coding the AI feature. A model's valid refusal must remain distinct from a transport failure; the exact fallback policy is not yet agreed.

## Requirements already supplied

- The [shared lab document](https://docs.google.com/document/d/1JDDhFZAAieSlbbFEkamQmKP3PhyMn7eR/edit), Objective B2, requires natural-language policy translation, NSOT validation, human confirmation, application through the same controller, and demonstrations on vendor and OVS switches. The current shared document was downloaded and read; its raw text is private under `.source-cache/`.
- The [meeting transcript](<meeting/Nov 13 at 15-02.txt>), around lines 1132–1204, discusses the prompt, response schema, design decisions, human confirmation and NSOT validation. [meeting-review.md](meeting-review.md) records the broader agreements and ownership.
- The previous virtual implementation is the starting reference: [b2_intent.py](SDN-AI-driven-hardwarelab/part_b/b2_intent.py), [prompt](SDN-AI-driven-hardwarelab/part_b/prompts/b2_intent.md), [validator](SDN-AI-driven-hardwarelab/part_b/nsot_validator.py), [approvals](SDN-AI-driven-hardwarelab/part_b/approvals.py), [model client](SDN-AI-driven-hardwarelab/part_b/llm_client.py), [design](SDN-AI-driven-hardwarelab/docs/PART_B_DESIGN.md), and the existing console AI/approval tab.

The rubric requires **at least four valid intents**, including a vendor-switch case and an OVS case, **plus separate bad requests**. The meeting shorthand and document annotations suggesting two valid plus two invalid examples do not replace that requirement.

## The feature to build

Add an **Intent Controller** page to Dheeraj's existing authenticated UI. The operator enters a network policy, asks for a plan, inspects the interpretation and exact proposed changes, and approves or rejects that plan. The page shows validation results, model/fallback usage, application/read-back status and history. Application code runs on the physical controller beneath `/home/sdn/dj`; the existing GCP-to-NetBird UI route stays in use.

The pipeline is:

```text
Operator text
  -> DeepSeek translation (Muse fallback when needed)
  -> Strict JSON/schema checks
  -> Code resolves the physical NSOT and builds a bounded plan
  -> Live-state, capability, conflict and protected-traffic validation
  -> Preview and explicit human approval
  -> Revalidate the approved plan against fresh state
  -> Same Ryu REST path
  -> Read back the intended change and record the result
```

### 1. Shared model client

Read `/home/sdn/dj/.env`; retain the existing setting names:

- `api-key`: private, never placed in frontend code, prompts, logs or reports.
- `openai-base-url`: the user-provided gateway; use the OpenAI-compatible interface only.
- `primary-model=deepseek-v4.1-flash`.
- `fallback-model=muse-spark-1.3-contributor`.
- `models`: the existing list of those two IDs.

Adapt the previous client's bounded retries, JSON/schema validation, one repair attempt, call cap, stop mechanism, timing and usage records. A descriptive User-Agent is needed for the gateway; the reference client also supplies `x-opencode-session`, which must be checked during the first small inference test.

Proposed fallback behavior: try the configured primary first; use the configured fallback after bounded availability failures or an unusable response format. A valid refusal, clarification request, or code validation failure stays refused/unclear: fallback must not be used to evade policy checks. Record the model and reason for every fallback. Neither provider can apply a change directly.

### 2. Translation schema and deterministic planning

Reuse the virtual design's `ok`, `unclear`, and `refuse` responses, interpretation, question/reason, and typed policy list. Its reference actions are:

- **block**: a narrowly scoped temporary drop.
- **allow**: remove a matching block owned by this intent application; it does not create general forwarding or delete teammate rules.
- **rate_limit**: supported only after live meter capability is established. Otherwise return an unsupported/refused result; do not silently substitute a different action.

The model describes policy semantics. Code selects the device, DPID, data port, match, table, priority, cookie and REST request from the physical inventory and verified capabilities. Unknown devices/hosts, invented addresses, missing host attachment information, contradictions and silent widening to `any` must be rejected or questioned. No arbitrary shell commands or model-selected URLs are executed.

### 3. Physical NSOT validator

Use the current root `nsot.json`; do not import the virtual topology or maintain a competing inventory. Extend it deliberately with AI action limits, ownership, expiration and relevant capabilities. Its current protected-flow schema differs from the reference schema, and AI cookie/priority policy is not yet defined.

Enforce in code:

- The target exists, is connected, and references only known data ports and the authorized lab devices.
- Management addressing/interfaces and control access stay protected, including the physical OpenFlow port 6653; do not copy the reference's old port 6633 assumption.
- DNS queries/replies over UDP and TCP, and DHCP requests/replies, remain protected. Broad matches must be checked for overlap, not merely for explicitly named destination ports.
- New actions do not conflict with current rules. Priority/table placement must be coordinated with the real forwarding, DNS and DHCP rules; the virtual priority values and HP table choices are not hardware facts.
- Meters and other vendor-dependent actions require real capability evidence. Ownership checks prevent an "allow" request or cleanup operation from deleting protected, teammate or unowned rules.

### 4. Preview, approval and application

The UI preview shows the interpretation, relevant JSON, affected devices/ports, exact changes, validation results and expiry. **B2 always requires explicit human confirmation**, regardless of any future B3 autonomous mode. Reject, timeout, missing operator or failed validation means no change.

Bind approval to the exact stored plan and its expiry. Recheck current state before applying; a materially changed plan requires a new preview/approval. Route approved actions through the existing controller, keep the raw write API out of the public nginx proxy, and preserve existing UI authentication/CSRF protections. Read back the rule's identity and intended fields; an HTTP success alone is not verification. Use bounded expiry and precise ownership for reversal/cleanup.

The first implementation milestone remains **dry-run only**: model call, schema, NSOT checks and preview/history. Building that milestone does not authorize installing trial forwarding rules.

### 5. Evidence and tests

Tests should cover valid plans, unknown or incomplete hosts, ambiguous and contradictory requests, protected-traffic overlap, unsupported capabilities, duplicate/conflicting rules, fallback, invalid JSON, refusal handling, approval rejection/expiry/replay, stale plans and precise read-back.

Keep fixtures visibly separate from live inventory. The only current host entry is planned Host1 with no IP/MAC/carrier; do not present the virtual `pc1`, `srv1`, `vm1`, etc. as physical devices or claim their reference demonstrations were repeated here.

Live inference tests can exercise translation and refusals now. Successful host-specific hardware application and packet-effect demonstrations wait for real host information and the team's forwarding baseline. The final B2 demo needs four valid intents covering vendor and OVS targets plus separate bad requests, human rejection and actual effect/control observations.

Record request IDs, selected model/fallback reason, validation decisions, approval, exact owned actions, read-back and reversal, elapsed time and provider token/cost data. Label estimates explicitly when the gateway supplies no cost. Preserve raw private evidence and actual desktop screenshots; mobile is outside the requested UI scope.

## Implementation order

- [ ] Adapt the model client to the existing private configuration and test primary/fallback calls.
- [ ] Adapt the response schema, planner and validator to the physical NSOT.
- [ ] Add the backend preview API and Intent Controller UI page, with history and usage.
- [ ] Complete dry-run tests and desktop evidence without network changes.
- [ ] Add exact-plan approval, application and read-back once the required live inventory/baseline is available.
- [ ] Demonstrate the four valid hardware intents and separate negative cases.

B1 analyst and B3 responder remain separate later milestones. The B4 advanced-technique proposal is also separate; its required instructor/TA approval is not recorded, and this ordinary B2 plan does not implement it.
