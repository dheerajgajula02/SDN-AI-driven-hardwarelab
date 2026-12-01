# B1 analyst failures and review limitations

These are observations from the new physical-controller analyst implementation, not a copy of the virtual project's failure log. All outputs and failed trials are retained. No recommended network change was executed.

| Observation | Evidence | Handling / remaining work |
|---|---|---|
| Primary model returned nested NSOT references instead of only top-level source IDs. | Initial trial `20261115T102027Z-acceptance`, first provider response. | Resolve aliases only for real fields in the supplied NSOT; invented fields remain rejected. |
| Muse used nearly the entire original 4,096-token budget for reasoning and returned a truncated answer. | Initial trial response 2 and usage/finish-reason record. | Increase its bounded output budget to 12,288 and use low reasoning. Original truncated response retained. |
| Muse's gateway rejects DeepSeek's `thinking` option when adapting to its Responses backend. | Trial `20261115T102556Z-acceptance`, HTTP 400 diagnostic. | Send that option only to DeepSeek; Muse receives the supported `reasoning_effort=low` field. A separate bounded real Muse check returned valid JSON. |
| Model omitted a required field, invented a placeholder citation, used `info` as a category or invented a device. | Failed trial plus actual validation/repair events in `20261115T103013Z-acceptance/api_calls.jsonl`. | Strict validation rejects these results. One bounded primary format repair supplies the exact code errors; remaining failures use the fallback or stay explicit failures. No fabricated defaults. |
| Core output includes the planned/unplugged host port and an up Arista port as informational/conditional link findings. | Final trial fixture core report. | Preserve these observations as model output, but do not count them as confirmed unexpected outages. Prompt clarification alone has not eliminated unnecessary findings. Further semantic validation and normal-state accuracy work remain. |
| Core advice asks to check for `LIVE` after restoring a port, which is stronger than a physical-link-up check. | Arista1 port 19 recommendation in the fixture core report. | The LIVE flag concerns fast-failover liveness; absence is not itself a LINK_DOWN flag. Review suggestions before use. The actual test never changes that port. |
| DNS-drop finding is detected but classified as informational, and advice is vague about empty actions; a suggested `ovs-ofctl` check is not an EOS-native command. | Arista2 finding in the fixture core report. | Do not treat correct device/category recognition as verified severity or correct vendor-specific remediation. No command is executed. Vendor-aware recommendation validation remains future work. |
| Bulk analysis produces many repeated or informational findings. | Complete fixture report retains 242 raw model findings, including core repeats and supplementary observations. | Preserve them all; do not present the count as 242 confirmed hardware faults. The three-fault score checks the known overlays, not the factual accuracy of every other finding. Final live report is likewise advisory. |

OpenFlow interpretation references: [ONF OpenFlow 1.3 specification](https://opennetworking.org/wp-content/uploads/2014/10/openflow-spec-v1.3.0.pdf), sections A.2.1 and 5.10–5.12. `LINK_DOWN` and `LIVE` are distinct flags; pipeline completion without an output/group action drops the packet. The fixture introduces its DNS-drop rule in table 0 with no output or next-table action. The broader assertion that every empty action list anywhere in a multi-table pipeline drops would need the surrounding pipeline checked.

The current milestone proves collection, bounded repeated calls, validated JSON, complete chunk coverage and recognition of the three copied faults. It does **not** prove reliable autonomous decisions, correct executable remedies, end-to-end forwarding or the rubric's physical fault demonstrations. B2/B3 and any enforcement remain unimplemented.

## Native-selection comparison compatibility (2026-11-15)

In the separate read-only comparison, Muse rejected all six forced native requests with HTTP 400 because its upstream supports only `tool_choice:"auto"`. The six errors are preserved; they are API-compatibility failures, not six incorrect action choices. A second paired profile used `auto` for both native models and all 18 selector responses validated. No execution was connected, and the production DeepSeek/Muse analyst configuration and Jev selection stage were not changed. See [comparison](SELECTOR_COMPARISON.md).

## Hardware fault demo and gateway changes (2026-11-30)

Logged in [B5_RELIABILITY_AND_COST.md](B5_RELIABILITY_AND_COST.md), section 2:
- Runs 1–3: reasoning budget, 403/429/503 handling, the plan limit.
- The two missed faults and the 7 false positives in run 2.
- The replays: a JSON syntax error, the retired fallback model, and host2's port missed in the core.

Every one of those failed runs is kept as evidence.
