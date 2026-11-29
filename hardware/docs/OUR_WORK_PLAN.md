# Our lab completion scope

Updated 2026-11-15 from the meeting, annotated lab document and the user's explicit ownership clarification.

The detailed source-linked checklist for all Part B objectives, shared components, UI work and demonstrations is [AI_CHECKLIST.md](AI_CHECKLIST.md). It separates completed foundations, remaining requirements and choices for joint review.

## Ownership

| Work | Owner / boundary |
|---|---|
| Physical network, host attachment/addressing and loop-safe forwarding | Walker + Sang; leave their implementation and device changes alone |
| DHCP application | Walker; integrate its agreed API when ready |
| DNS blacklist application | Sang; integrate its agreed API when ready |
| SDN trace | Dheeraj |
| REST and shared UI integration | Dheeraj |
| All Part B AI work | Dheeraj — explicitly confirmed by the user on 2026-11-15 |

The original transcript's speaker labels are inconsistent around assignment discussion; written assignments name Walker for DHCP, Sang for DNS and Dheeraj for trace/REST. The user's latest clarification establishes ownership of **all AI work**, regardless of omissions in the written annotations. Do not re-ask that ownership question.

## Completed foundations in our scope

- Physical NSOT and bootstrap/OpenFlow 1.3 verification.
- Read-only BFS/router path calculation, installed-flow comparison, trace REST API and DJ UI.
- Shared authentication and four UI workspaces; teammate workspaces remain available for their own apps.
- Monitoring of all eight devices with SDN-isolated Prometheus/Grafana and exact raw observations.
- Timestamp-aligned telemetry verification and saved real desktop evidence.

Full trace completion still needs comparison with the team's installed forwarding behavior and eventual real-host traffic. REST integration for DHCP/DNS needs their actual running APIs. These dependencies do not justify marking the whole Part A lab complete.

## Work we can advance independently

1. The selected B1 JSON-loop milestone is verified: current telemetry/NSOT inputs, a 30-second completion-to-next-start pause, real primary/Muse results and recommendations only. Three copied faults were recognized; no device changes or AI UI were included. The authorized Jev extension now adds typed recommendations: 627 saved/fresh choices validated and 63 tests passed, with no execution. See `JEV_IMPLEMENTATION_STATUS.md`. Review the model's extra alerts/incorrect advice and agree the next bounded scope; full B1 hardware demonstrations remain pending. See `AI_ANALYST_STATUS.md`.
2. Adapt B2 intent translation, code validation and preview/approval using the existing model roles. Start with dry-run behavior; hardware application needs agreed ownership/protected-rule placement and the actual forwarding baseline.
3. Build B3 detection/report/history logic and its test fixtures, then agree bounded HITL/autonomous actions before enabling writes. Final scan/flood/action demonstrations depend on the team baseline and test traffic.
4. Complete our REST adapters and shared UI integration when Walker and Sang provide their application contracts. See `REST_INTEGRATION_HANDOFF.md`.
5. Maintain B5 usage/failure/cost/design evidence while building.
6. Implement the selected B4 validation technique after the required TA/instructor approval is recorded. Do not deploy Jenkins or the virtual-lab gate before that approval.

The read-only JSON analyst stage is now explicitly selected, superseding the earlier on-demand/UI-first proposal. Configured DeepSeek primary/Muse fallback and OpenAI-compatible gateway remain chosen. New intent/responder action scope, approval/autonomy behavior and rollout decisions still need joint discussion. The user explicitly deferred DevOps while we finish this first analyst stage; B4 still needs TA/instructor approval before building.

## Team dependencies and limits

- Leave Walker's DHCP, Sang's DNS and their network/forwarding work untouched.
- No management-interface changes or SNMP polling of management switch .69.
- Keep our controller project under `/home/sdn/dj` and preserve teammate directories.
- No new link shutdown or fault injection is authorized by reviewing this plan.
- Treat the physical test host as absent until its real connection/addressing is verified.
- Prioritize implementation and verified lab demonstrations. Interview rehearsal can wait; keep explanations/evidence as we work.

The user-selected mode/approval UI prototype is deployed: HITL fixed to Jev; AUTO chooses Jev/MCP; exact-plan approval and both simulation paths tested. See `AI_MODES_STATUS.md`. This is saved-scenario simulation, not live B3 remediation or a completed B2 interface. The next real-execution stage still needs the jointly chosen action catalogue, fresh-state checks and ownership coordination; do not enable writes by inferring permission from this UI work.
