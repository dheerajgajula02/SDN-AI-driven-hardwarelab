# B1 hardware AI analyst — design history and current stage

**Superseded first-stage choice (2026-11-15):** the user subsequently selected the read-only JSON analyst loop with a 30-second pause after each completed analysis, DeepSeek primary/Muse fallback, advisory recommended actions and labelled copied-data fault tests. This milestone is deployed and tested under `/home/sdn/dj/sdn-analyst`; see [current status](AI_ANALYST_STATUS.md) and [data path/runbook](sdn_analyst/README.md). DevOps is deferred. The on-demand UI-first approach below is the earlier unselected proposal, retained for context; it is not the current implementation scope.

Status: concrete proposal for joint review. No AI feature, model inference call or network action has been enabled by this document. The user confirmed that all AI work is ours, while DHCP/DNS/network work remains with Walker and Sang.

## Required result

B1 needs live flows, port statistics/rates, drop rules and link state; an LLM must report abnormalities with useful explanations. The final demonstration needs at least three planted issues, including redundant-link failure, with found/missed evidence. We collect all five real OpenFlow datapaths rather than omitting one because of the rubric's ambiguous device count.

## Proposed first milestone

An **Analyze now** action on the authenticated DJ UI produces one read-only report. The request returns a job ID while work runs in the background, so model latency does not block Ryu or the browser. No periodic model loop or rule-writing capability is included in this first milestone.

```text
Operator starts analysis
  -> physical NSOT + timestamped source collection
  -> evidence document with original values, freshness and raw-record references
  -> configured DeepSeek primary / Muse fallback
  -> strict report-schema and evidence/device/port checks
  -> UI report + saved evidence + usage/failure record
```

The model roles and OpenAI-compatible gateway are already chosen. The following behavior is proposed, not assumed approved:

- First input: all five switches' complete current flow records, known data-port counters/rates/state, link endpoints, connection status, collection errors and relevant reported host/appliance health. Preserve unusual values in that evidence. The full generic SNMP archive remains intact and addressable by record reference; it is not silently rewritten or classified as bad data. Agree this initial evidence selection before implementation.
- Distinguish measured facts, expected baseline and model conclusions. Current forwarding is intentionally closed, HP default drop rules are expected, Host1 is unconnected, and no live TCP scan sensor is established. The model must not treat missing scan evidence as zero scans or infer an attack from the odd HP counter alone.
- Reuse the reference report shape: `network_health`, `summary`, and findings containing category, severity, device, port, evidence, explanation and recommended action. Add source/evidence references so each finding can be traced back to the preserved input. Include an explicit unknown/unavailable state when source coverage is insufficient; missing measurements cannot prove a healthy network. Validate known device/port identifiers in code.
- Proposed bounded model behavior: one primary attempt, at most one schema-repair attempt, then at most one fallback attempt for availability/unusable-format failures. A valid refusal or a code validation rejection is recorded without switching models to evade the rejection. Exact limits/timeouts and fallback rules need agreement.
- Run one analysis at a time, expose status/cancel/stop behavior, and keep model calls outside Ryu's forwarding event loop.
- Store snapshot/report IDs, schema/prompt versions, model/attempt/fallback reason, elapsed time, validation outcome and provider-reported token usage. Record cost as unavailable or explicitly estimated when the gateway does not supply a price. Never log API keys or put them in frontend code.
- Keep report recommendations advisory. B2 approval/application and B3 autonomous enforcement are separate implementations with their own validation and ownership controls.

## Important adaptations from the old lab

The reference's analyst prompt assumes healthy networks have no drop rules and maps rule ownership from its old cookie scheme. Those assumptions do not describe our current HP/bootstrap state and cannot be copied unchanged. Its virtual hosts, links, ports, router attachment, TCP sensor and traffic thresholds are also not verified physical inputs.

The old implementation's prompt winner, retry counts and token/call caps are prior-project choices. We can reuse the code structure, but agree those behaviors for this hardware rather than treating its old defaults as new requirements.

## Acceptance for this stage

- Malformed output, invented devices/ports, missing evidence and inconsistent health/findings are rejected or explicitly shown as an invalid report.
- Normal bootstrap observations are explained using the expected baseline; unsupported/stale readings stay visible.
- Fixture faults are visibly labelled as fixtures. Final hardware fault demonstrations require a separately selected test scope and leave management untouched.
- Live analysis is traceable to the exact preserved input, with usage/failure evidence and no forwarding changes.
- Desktop UI/API evidence is captured once the agreed stage is deployed under `/home/sdn/dj`.
