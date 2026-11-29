# AI execution modes — discussion review

2026-11-15. **Historical discussion draft.** The user subsequently selected HITL fixed to Jev and AUTO with Jev/MCP choices. The implemented simulation gate/UI is documented in [AI_MODES_STATUS.md](AI_MODES_STATUS.md); that status supersedes the original proposals and implementation-status statements below. No live device executor is implemented. The deployed B1 analyst still produces read-only recommendations. The bounded analyst and comparison trials are stopped; no unattended action loop is enabled.

## What the sources require

| Source | Requirement or reference behavior |
|---|---|
| [Google Doc](https://docs.google.com/document/d/1JDDhFZAAieSlbbFEkamQmKP3PhyMn7eR/edit), [B2 export line 146](/home/dheeraj/Desktop/sdnHardwareFinals/.source-cache/lab9-ai-checklist-source-20261115.txt:146) | Natural-language intents are applied only after human confirmation and NSOT validation. |
| [B3 export line 180](/home/dheeraj/Desktop/sdnHardwareFinals/.source-cache/lab9-ai-checklist-source-20261115.txt:180) | Support HITL and autonomous modes; the following annotation requests a webpage toggle. The rubric does not specify a startup default. |
| [Meeting line 1291](</home/dheeraj/Desktop/sdnHardwareFinals/meeting/Nov 13 at 15-02.txt:1291>) | The team discusses the UI toggle and checking each proposed flow when human approval is on. |
| [Virtual responder line 435](/home/dheeraj/Desktop/sdnHardwareFinals/SDN-AI-driven-hardwarelab/part_b/b3_responder.py:435) | The same classification/planning/validation pipeline reaches either automatic permission or human approval, then the common application path. This is reference code, not a deployed hardware executor. |

## Proposed shared B3 pipeline

```text
Evidence → selector → complete action proposal → code validation → mode gate
                                                               ├─ HITL: wait for explicit Yes
                                                               └─ AUTO: apply agreed automatic-action policy
                         → fresh-state validation → executor → read-back and history
```

The **selector is independent of the mode**. It may be Jev, or DeepSeek/Muse using native function selection, after we choose together. Switching HITL does not require switching models.

- **HITL on:** keep the selected action as a proposal. A human must approve that exact proposal. Before any future execution, recheck current state and validate the approved target/parameters. Rejection, expiry or failed validation means no application.
- **AUTO on:** the selected action may proceed without a per-action question only when it passes the agreed action policy and code checks. Automatic mode does not authorize every exposed function or bypass NSOT, management, protected-flow or ownership checks. Verify the result afterward.

MCP can expose the same functions in either mode. The model chooses a function; our application determines whether and when to dispatch it. MCP does not itself select actions, provide human approval, or make execution autonomous. A native API `tool_calls` response is also only a proposal until application code dispatches it. The eventual executor could use MCP or the existing controller REST path; that transport choice is separate from the selector and approval rules.

**B2 confirmation remains mandatory independently of B3's mode toggle.** The virtual responder's default is HITL, but that is a reference choice, not a rubric-mandated default. The hardware startup default and automatic-action catalogue still need joint agreement.

Proposed handling of mode changes: do not automatically drain old pending approvals when switching to AUTO, reuse an approval for another action, or replay an already-applied proposal. Bind approval to an exact proposal and revalidate before use. These queue/replay rules are proposals, not implemented behavior; detailed expiry, duplicate handling and recovery remain to be chosen.

## Comparison before choosing

The user requested comparison of all three selectors before the joint choice. In the six-case comparison using the gateway's supported `tool_choice:"auto"` profile, each arm returned six valid choices: Jev, DeepSeek and Muse each matched five preferred choices and all six conservative acceptable sets. Jev and DeepSeek matched the first three copied-fault preferred actions in all three cases; Muse matched two of three and chose the accepted conservative inspection in the other case.

Observed mean request times were Jev **0.1437 s**, DeepSeek **1.6799 s** and Muse **5.1294 s**. These are descriptive timings for six single-pass cases under the comparison conditions, not a reliable general speed or accuracy ranking. Muse rejected all six requests in the separate `tool_choice:"required"` profile with HTTP 400 indicating that only `auto` was supported; retain that compatibility result separately from selection accuracy in the supported profile.

See [SELECTOR_COMPARISON.md](SELECTOR_COMPARISON.md) for full results and evidence. No selector has been finalized for future execution. No approval UI, mode toggle, MCP server or hardware executor was deployed by this comparison.
