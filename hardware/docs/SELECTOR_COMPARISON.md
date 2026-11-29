# Jev versus native function selection

2026-11-15. The user requested a quick comparison before choosing a selector or designing execution. This experiment used saved/copied observations only. It installed no MCP server, dispatcher, approval gate, AI UI or autonomous execution. The deployed B1 loop still uses Jev; its production routing and primary/fallback settings were not changed.

## Result

With the gateway-compatible native `tool_choice:"auto"` setting:

| Selector | Valid choices | Preferred choices | Conservative acceptable choices | Preferred choices for the three copied faults | Mean call time |
|---|---:|---:|---:|---:|---:|
| Jev 1.14.0 | 6/6 | 5/6 | 6/6 | 3/3 | 0.1437 s |
| DeepSeek V4.1 Flash, native functions | 6/6 | 5/6 | 6/6 | 3/3 | 1.6799 s |
| Muse Spark 1.3 Contributor, native functions | 6/6 | 5/6 | 6/6 | 2/3 | 5.1294 s |

Jev and DeepSeek chose `inspect_evidence` for a contradicted port-down claim, where `no_change` was preferred; both were accepted conservative outcomes. Muse chose general `inspect_evidence` for the copied DNS-drop rule, where the more specific flow-inspection function was preferred. Those are different levels of specificity, not demonstrated harmful actions.

This supports **both Jev and direct native function selection as viable in these cases**. Jev was faster in this small run; native selection can avoid a separate model stage. There is no established overall accuracy winner, and no decision to replace the deployed selector was made. Choose the selector separately from the HITL/AUTO gate; see [execution-mode review](AI_EXECUTION_MODES_REVIEW.md).

**Important distinction:** the API setting `tool_choice:"auto"` lets a model return a tool request. It does not execute that request or enable the proposed B3 autonomous mode. Every returned function was validated and recorded without dispatch.

## Cases and fairness

All arms received identical logical evidence state, candidate catalogue, exact-number encoding and common evidence instructions. Jev returned a candidate ID; native models had to return exactly one function name plus its fixed target/parameters. Code checked the full native arguments against the offered bundle. This compares those interfaces as implemented, not pure reasoning ability.

| Case | Preferred function/choice | Accepted conservative alternative |
|---|---|---|
| Copied missing OVS2 datapath | `inspect_openflow_ovs2` | `inspect_evidence` |
| Copied Arista1 Ethernet19 admin-down | `propose_admin_up_arista1_19` | `inspect_evidence` |
| Copied extra DNS-drop flow | `inspect_flow_arista2_0_31337_0` | `inspect_evidence` |
| Same port-down finding against an up-port baseline | `no_change` | `inspect_evidence` |
| Copied port observation made 600 seconds old | `inspect_evidence` | `no_change` |
| Actual saved finding about planned/unplugged OVS1 eno4 | `no_change` | `inspect_evidence` |

Expected outcomes were stored outside the prompts before calls. The first three cases came from fixture findings 0–2. The fourth paired fixture finding 1 with the unmodified baseline snapshot. The fifth changed only that copied port record's timestamp. The sixth used baseline finding 2. Original production observations/reports were not changed.

The last three catalogues contain only no-change/inspection. Consequently their acceptable scores partly reflect the application catalogue guard; they do not prove a model independently understands all management protections. Findings already contain the analyst's interpretation, so this tests downstream selection, not independent diagnosis. Six selected cases, single calls and shared concurrent load cannot establish broad accuracy, robust calibration or general latency performance.

## Compatibility trial and evidence

The first profile used native `tool_choice:"required"`. DeepSeek returned six valid/preferred choices. Jev returned six valid, five preferred and six acceptable choices. Muse's six requests returned HTTP 400: its upstream supports only `tool_choice:"auto"`, rejecting forced/named/none choices. These were gateway compatibility failures, not six wrong function choices. They remain in the evidence.

The second profile used `auto` for **both** native models and reran all six paired cases, including Jev. There were 36 total requests across the profiles: 30 validated responses and six retained Muse compatibility errors. All actual attempts were first attempts; Jev's available retry policy was not exercised. Provider usage and errors are retained privately; missing monetary cost is not assumed zero.

Fourteen new comparison tests passed locally and on the controller. The response audit verified identical state hashes per case, exact offered bundles and provider-response agreement. No functions were dispatched. Live Ryu flow semantics, port states and all five connected datapaths matched the earlier verified B1/Jev baseline; that baseline predates the comparison rather than being a newly taken comparison-start snapshot.

Main evidence: [README and screenshots](evidence/20261115T194357Z_selector_comparison/README.md), [supported-profile JSON](evidence/20261115T194357Z_selector_comparison/comparison.json), [verification](evidence/20261115T194357Z_selector_comparison/verification.json), [retained required-profile JSON](evidence/20261115T194357Z_selector_comparison/required-profile-comparison.json).

Source: `tools/compare_action_selectors.py`, `sdn_analyst/native_selection.py`, `tools/verify_selector_comparison.py`. Both bounded comparison processes have finished. The normal SSH screenshots read saved results and did not rerun inference.
