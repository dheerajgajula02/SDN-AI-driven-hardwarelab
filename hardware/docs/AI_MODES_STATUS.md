# AI action modes — deployed simulation stage

2026-11-15. Live page: **https://sdn-dj.dhcp.win/ai**, using the existing shared SDN login. The user selected HITL fixed to Jev and an AUTO choice of Jev or MCP. This implements that choice with simulated execution first, as discussed. It supersedes the earlier proposal that the selector should always be identical across modes.

| Mode | Selection | Permission to simulate | Transport |
|---|---|---|---|
| HITL | Jev only; AUTO dropdown disabled and displays Jev | Explicit Yes on the exact pending proposal | Local simulator; no MCP session |
| AUTO / Jev | Jev | Automatically after code checks | Local simulator |
| AUTO / MCP | Configured DeepSeek primary, Muse fallback, choosing among MCP-listed functions | Automatically after code checks | Actual local MCP stdio `tools/call`, simulation handler only |

The MCP restriction in HITL is the user's chosen application behavior, not a general MCP protocol limitation. MCP exposes functions; the configured model selects one. The model settings are read from `/home/sdn/dj/.env` for every new selection job; API keys remain private and existing model roles were not changed.

## What is implemented

- Authenticated UI, mode/selector settings, saved-scenario selection, exact action JSON, Yes/Reject, receipts and persistent history.
- Server-enforced HITL → Jev routing. A browser cannot force an MCP selector with an extra request field.
- Exact-catalogue target/parameter checks, proposal hashes, 10-minute approval expiry, one-time claims and stale-settings rejection. Mode changes invalidate unhandled proposals; they do not silently drain old approvals into AUTO. A claimed simulation must finish before mode changes.
- A B2 request-kind guard always requires confirmation, even when B3 is AUTO. This is a tested shared-gate rule, not a completed B2 intent controller.
- System-Python model workers, separate from the older Ryu/UI virtual environment. Each job has a 90-second model deadline and at most two model attempts. MCP native selection uses `tool_choice:"auto"`; primary/fallback identities remain configurable. GET/refresh and approval do not initiate inference.
- Local MCP stdio server/client implementing initialization, initialized notification, ping, tools/list and tools/call for protocol `2025-06-18`. It has no network listener and no device-command implementation. HITL and AUTO/Jev never create an MCP session.
- SQLite state and private model/MCP artifacts under `/home/sdn/dj/sdn-ui/private/ai`. The UI's existing sandbox already permits this directory, so no Ryu service or other workspace restart was needed. Only `sdn-ui@dj` was restarted.

The protocol implementation follows the official [stdio transport](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports), [lifecycle](https://modelcontextprotocol.io/specification/2025-06-18/basic/lifecycle) and [tools](https://modelcontextprotocol.io/specification/2025-06-18/server/tools) contracts for this local simulator. Interoperability with unrelated external clients and other transports was not tested.

## Scope and current limits

This page tests **six predefined historical/copied scenarios** from the existing B1 evidence. It makes real selection-model requests, but handlers can only produce simulated receipts. The displayed disabled-port scenario is not a current physical outage. Revalidation checks the captured scenario, exact offered plan and approval/settings identity; it does not claim a fresh hardware remediation check.

This stage does not add live device writers, live autonomous remediation, a continuously running B3 loop, scan/flood sensors or a B2 natural-language UI. It does not change the standalone B1 CLI's current Jev stage or hook every current collector finding into this UI. The automatic real-action catalogue, current-state validation, ownership and eventual device executor still need joint selection before hardware writes. Teammate forwarding, DNS and DHCP remain untouched. There is no hidden flag or UI control that turns simulation into device execution.

Defaults are HITL/Jev for this simulation stage. The last AUTO preference is remembered, but HITL's visible/effective selector is always Jev. Acceptance restored HITL and all workers have exited. The page remains available; no unattended inference service was started.

## Verification

- **45 controller tests passed**: 23 new workflow/MCP/HTTP tests, 18 existing shared-auth/trace-isolation tests and four existing monitoring-proxy tests. The same suites passed locally.
- The public desktop acceptance passed twice during browser retries: HITL waited without Yes; approval simulated once; duplicate approval was refused; AUTO/Jev and AUTO/MCP simulated without approval; HITL was restored. All **26 browser checks** passed on the final recorded pass.
- **Six model requests and six simulated jobs** were retained across the two complete passes: four Jev requests, two configured DeepSeek requests. Each AUTO/MCP job has MCP discovery and exactly one simulated tools/call; the HITL jobs have no MCP transcripts. No fallback outage was artificially induced in these browser tests.
- Fresh predeployment versus final Ryu checks show identical flow semantics, port states and all five datapaths. No device, management-interface, forwarding or SNMP configuration was changed.
- Four actual HTTPS desktop screenshots were visually checked. Browser retries and all six calls are disclosed; screenshots were not generated from fabricated output. No further inference was run for final review.

Evidence: [README and screenshots](evidence/20261115T202556Z_ai_modes/README.md), [acceptance JSON](evidence/20261115T202556Z_ai_modes/acceptance.json).

## Source and API map

UI: `sdn_ui/ai.py`, `ai_store.py`, `templates/ai.html`, `static/ai.js`, `static/ai.css`; worker: `tools/workflow_job.py`; simulator/MCP: `sdn_analyst/simulation.py`, `mcp_simulation.py`; tests: `tests/test_ai_modes.py`; browser/audit: `tools/test_ai_modes_browser.cjs`, `verify_ai_modes.py`.

- `GET /ai`, `GET /api/ai/status`: existing shared session required.
- `POST /api/ai/settings`: `mode`, `auto_selector`, current `revision`.
- `POST /api/ai/select`: one listed `case`; starts a bounded selection worker.
- `POST /api/ai/decision`: `id`, exact `plan_sha256`, `decision=approve|reject`.

All POST routes require the existing session CSRF token and origin checks. Unknown fields, arbitrary commands, live-execution options and arbitrary target URLs are rejected. Raw controller writes remain unproxied. Other workspaces do not expose these AI routes.
