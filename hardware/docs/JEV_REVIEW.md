# Jev for structured SDN action recommendations

Research date: 2026-11-15. **Historical design review, followed by authorized implementation.** The user subsequently provided a separate Jev key and explicitly approved the described selection loop. The implemented read-only milestone is documented in [JEV_IMPLEMENTATION_STATUS.md](JEV_IMPLEMENTATION_STATUS.md); that status supersedes the proposal-only statements below. DeepSeek primary/Muse fallback settings remain unchanged. No executor or network change was added.

## What Jev actually provides

TypeSafe's Jev evaluates supplied state using typed questions. It returns selections and numeric judgments rather than generating arbitrary prose. Choice selects from declared options; Score evaluates a rubric; Noul returns a yes probability. The current documentation also lists an image-oriented Box primitive, which is not needed for our SDN JSON task. [Official introduction](https://docs.typesafe.ai/introduction)

For our action-selection question, Choice is the relevant primitive: our code supplies the option IDs/descriptions and receives a selected ID, a distribution over the options and confidence. This can make the decision consumable by code without parsing a paragraph. It does not establish that the chosen remedy is correct. [Choice reference](https://docs.typesafe.ai/primitives/choice)

Its confidence statistic summarizes the returned distribution; it is not interchangeable with an independently verified probability of operational success. Thresholds must be evaluated on our own cases, and none has been chosen. [Confidence reference](https://docs.typesafe.ai/confidence)

## One finding, step by step

Use the **copied fixture**, not an asserted present hardware fault: Arista1 Ethernet19 was represented as admin-disabled/link-down, while the intended redundant link should be physically up. The real interface was never disabled for this analyst test.

1. Read the original observations and the physical NSOT. Code resolves the known device, interface and OpenFlow port and preserves their evidence references.
2. Build a small set of complete candidate bundles. Illustrative choices are `no_change`, `inspect_only` and `propose_arista1_eth19_admin_up`. These are examples to agree, not an installed action catalogue.
3. Ask Jev which candidate matches the supplied evidence. It selects an ID from that set; it does not invent a CLI command, interface or IP address.
4. Resolve that ID back to the candidate object in code. The target and parameters come from the checked bundle/NSOT, not from interpreting a generated sentence.
5. Check identity, data-versus-management scope, evidence freshness and whether the proposed state is still applicable. A later real state already showing the port up would not justify enabling it again.
6. Save a typed recommendation in JSON, with execution disabled. No dispatcher or human-approval workflow is added to this first read-only stage.

TypeSafe's own function-calling example uses this general pattern: function/argument choices are constrained, while ordinary application code owns the mapping and dispatch. **Our proposal stops before dispatch.** [Official function-calling cookbook](https://docs.typesafe.ai/cookbooks/function_calling)

## Proposed application JSON

This is an illustrative object our code could construct **if** the candidate were selected. It is not an actual Jev response, not a finding about the current live interface and not an approved action schema:

```json
{
  "example_only": true,
  "mode": "recommend_only",
  "candidate_id": "propose_arista1_eth19_admin_up",
  "action": {
    "type": "set_port_admin_state",
    "target": {
      "device": "arista1",
      "interface": "Ethernet19",
      "openflow_port": 19
    },
    "parameters": {
      "admin_enabled": true
    }
  },
  "evidence_refs": [
    "collector/records/arista1:portdesc",
    "nsot.links"
  ],
  "execution_allowed": false,
  "executed": false
}
```

The existing analyst emits `recommended_actions` as strings. The important improvement here is a typed action contract. Jev is one possible selector for that contract; the contract can also be requested from the current models and validated in code.

## Proposed Jev request shape

The documented API is `POST https://api.typesafe.ai/v1/systemone`, with `model`, `state` and a named `questions` map. It is a different request contract from our existing `/chat/completions` client. Access through our gateway has not been verified, and no existing API key has been sent to TypeSafe. [Official API reference](https://docs.typesafe.ai/api/system-one)

Illustrative question, combined with the checked state/candidate registry in a complete request:

```json
{
  "recommended_action": {
    "type": "choice",
    "instructions": "Which supplied candidate best fits the observations and intended state? Recommend only; do not execute.",
    "criteria": {
      "no_change": "The observed state already matches the intended configuration.",
      "inspect_only": "Evidence is insufficient, contradictory or does not justify a specific configuration change.",
      "propose_arista1_eth19_admin_up": "This known data interface is unexpectedly admin-disabled while its mapped redundant link is intended to be up."
    }
  }
}
```

The result's `answers.recommended_action.choice` selects the bundle. Probability/confidence fields must come from a real response, so no invented values are included in this example.

## Fit with our existing application

| Approach | What changes | What remains unresolved |
|---|---|---|
| Typed actions using DeepSeek/Muse | Extend the report contract and code validation; test any native strict-schema support through the actual gateway. | Current client uses JSON-object mode plus validation/repair, not verified provider-enforced JSON Schema. |
| Jev as a decision stage | Keep current models for analysis/explanations; give Jev checked state plus allowed action bundles. | Separate adapter/access, candidate design and accuracy evaluation. |
| Jev as the only analyst | Replace the broad narrative analyst with atomic questions and application-composed reporting. | Explanations, coverage, novel issues and substantial redesign. Not recommended as the first experiment. |

**Recommendation for discussion:** first agree the action-object schema and complete candidate bundles. Then compare the current models and Jev on the same saved cases, in read-only mode. This preserves the existing model roles while testing whether Jev improves the selection problem. It is not a decision to add a third deployed provider.

Choosing one complete bundle also avoids a subtle issue: Jev evaluates questions independently against shared state. Separate device, port and action questions do not themselves guarantee that their answers form a valid combination. Our code should own that constraint. [Question composition](https://docs.typesafe.ai/introduction)

The previous virtual project already demonstrates typed policy actions, an NSOT-driven planner and a code validator. Those are relevant architectural references, not permission to import its action scope or virtual inventory: [policy schema](https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/b2_intent.py#L52), [planner](https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/b2_intent.py#L165), [validator](https://github.com/dheerajgajula02/SDN-AI-driven-hardwarelab/blob/b2116eceb4d3dd9e0ca3cb8256afb45dd8d4619f/part_b/nsot_validator.py#L171).

## Constraints relevant to this lab

- The official model page currently lists `jev-1.14.0`; pinning a version would make comparisons reproducible. Default limits are 64k tokens per request and 32k for state plus a question. An opt-in long-context header raises both to 262k; TypeSafe documents lower accuracy and higher latency with long context. Our current full snapshots cannot simply be sent as one default request. [Models and context](https://docs.typesafe.ai/models)
- The same page lists $0.042 per million input tokens and no output-token charge. This is a published rate, not an estimate for our workload or proof of account access. Actual token usage, questions and provider routing must be measured.
- Any per-incident state selection or rechunking needs agreement. Original SDN observations and the existing raw archive must remain intact; no odd values are filtered merely to improve results.
- TypeSafe requires finite numeric values and recommends strings for exact large quantities. A future adapter would preserve original values and use explicit, reversible transport encoding where needed. [Request rules](https://docs.typesafe.ai/api/errors)
- A valid typed choice can still be wrong. Our current model's questionable port-state interpretation would not become true just because the proposed action has a valid enum. No confidence threshold authorizes changes in the current read-only stage.

## Decisions before any integration

- Agree the allowed recommendation types, required fields and how `inspect_only`/unknown states are represented.
- Decide whether to trial a Jev decision stage or first improve typed output with the two current models.
- Confirm authorized TypeSafe/gateway access and an exact request budget before a live comparison; do not repurpose the primary/fallback settings or send private telemetry to a new provider during research.
- Choose normal and fault cases, then compare invalid outputs, wrong action selections, unsupported targets, latency and measured usage. Keep misses/false positives, and retain screenshots in the normal SSH-window style.

This review does not implement B2, B3 or B4. Human-confirmed intent application and future autonomous behavior remain separate design/scope discussions.
