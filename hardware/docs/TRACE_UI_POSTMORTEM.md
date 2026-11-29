# Trace and DJ workspace incident — 2026-11-16

The DJ trace/topology API stalled during my ICMP preflight. My parallel verification requests triggered the stall; the UI then amplified it by holding a shared cache lock during an upstream request. Trace collection now serializes and coalesces overlapping requests, independent UI cache entries no longer block one another, and the page renders its form before live polling finishes. Recovery required one shared Ryu restart, which also briefly interrupted Walker's controller-backed service.

This incident is separate from the initial ICMP drop: the switches had DHCP rules but no ICMP forwarding rule. The original drop report was correct for the modeled packet.

## Impact and timeline

Times are UTC on November 16; Mountain Standard Time is UTC−7. The first failed request and exact last affected user request were not instrumented, so these are observed milestones rather than a precise outage duration.

| Time | Observation / action |
| --- | --- |
| 22:30 | Five datapaths connected. OVS1 → OVS2 → Arista2 → router path available; ICMP encounters an OVS1 table miss. Existing DHCP punt rules are present. |
| 22:35:50 onward | My initial installer preflight requests five traces, with up to three concurrent. Collection stalls and times out before any flow writes. The attempt contains only `before.json`. |
| 22:37:40 | DJ journal records `/api/topology` returning 503 after an upstream timeout; `/api/status` returns 200. The UI process and static assets are available. |
| Before recovery | A standalone collector completes in 0.624 seconds. Direct OpenFlow stats/status remain available while Ryu-integrated topology requests stall. |
| 22:44:09 | Ryu restarted once with the same loaded applications after the collection fix passes seven controller tests. All five switches reconnect. Topology responds in 0.666 seconds. Walker shares this Ryu process, so its backend is briefly interrupted too. |
| 22:46:16 | A bounded ICMP installation is read back, but the comparison cannot prove forwarding with unknown ingress. The installer removes only its own five rules; the failed trial and rollback are retained. |
| 22:49:29–32 | Final installation uses explicit modeled data ingress. All five source-path comparisons match; one live Ryu API trace also matches. Other-destination ICMP still drops. Existing rules and port states are preserved. |
| 22:52:19 | Only `sdn-ui@dj` restarted to load the cache isolation fix. Walker, Sang and hub UI units were not restarted. |
| After 22:53 | Fifteen overlapping topology/trace/status requests pass; slowest is 1.2922 seconds. Authenticated public API and desktop browser checks pass. All four workspace health endpoints respond. |

## Cause and confidence

**Strongly supported trigger:** overlapping Ryu trace collections. Each collection enters Eventlet's native thread pool and performs HTTP/router work, including its own worker pool. Several concurrent full collections stalled the integrated path; the same inputs collected successfully outside Ryu. Serializing entry and sharing a completed observation between overlapping requests resolved the observed workload.

No live thread dump was captured. The exact blocked thread or lock and a particular thread-pool exhaustion mechanism are therefore **not proven**. The evidence supports a collection concurrency problem; it does not establish a switch crash, an overlay outage, or a GCP nginx failure as the cause.

Two UI behaviors made the symptom worse:

1. The UI server held one cache mutex across upstream network I/O. A slow topology read could delay otherwise independent controller-status reads.
2. The browser waited for live data before its first useful render and lacked a request deadline, leaving “Loading your workspace” visible.

Walker's reported transient interruption is consistent with restarting their shared Ryu backend. Its UI process was not restarted by this work; the saved service state shows it remained running from 18:33:47 UTC. The exact failing Walker request was not captured, so a separate Walker-specific cause cannot be ruled out from that report alone.

## Changes made

- `trace_app.py`: an Eventlet semaphore serializes collection; overlapping callers can share a completed snapshot with sufficient flow coverage. Calls arriving after completion still request fresh data. Port events invalidate the shared observation. Each caller receives a deep copy so the topology response cannot strip fields from another request.
- `sdn_ui/server.py`: network calls run outside the global cache mutex, with separate gates for each cached endpoint. Existing Walker integration was preserved.
- `sdn_ui/static/app.js`: render the inventory/form before live reads finish; abort browser requests after nine seconds with a visible error; add a reproducible ICMP example with explicit source ingress.
- `tools/icmp_trace_rules.py`: one fresh standalone snapshot supplies the five-source preflight, avoiding the original burst of nested trace collections. It checks data ports and a router-directed acyclic output graph, preserves foreign rules, and rolls back only its dedicated cookie on failure.

Ryu's application list and service arguments were retained, including Walker's DHCP application. No teammate application files, management interfaces, routes, NSOT, credentials, monitoring settings or nginx configuration were changed. This was a user-directed test-flow installation; AI execution remains disabled.

## Verification and limits

- Seven Ryu integration tests and nineteen UI tests passed, including overlapping collection, later fresh reads, independent snapshot copies and cache-lock isolation.
- Five rounds of three concurrent live requests passed (15/15); maximum 1.2922 seconds. Each round retained five datapaths and a matching explicit-ingress ICMP result.
- Public authenticated inventory, status, topology and trace requests returned 200. Nine desktop browser checks passed, including all four workspace health endpoints and no JavaScript errors.
- Five owned rules were read back, with existing flow semantics and port configuration/state unchanged. All five source-path comparisons matched. ICMP to `8.8.8.8` still dropped.
- Actual browser and ordinary framed SSH screenshots were captured and visually reviewed. They are indexed in [the evidence folder](evidence/20261116T225322Z_icmp_ui_postmortem/README.md).

These checks establish recovery for the tested workload, not long-duration availability or end-to-end packet delivery. The ICMP overlay covers only IPv4 ICMP **to `1.1.1.1`**, has no ARP or return-path rules, and expires about **23:49:32 UTC / 4:49:32 PM MST on November 16**. It is not renewed automatically. Top-level forwarding/delivery verification flags remain false. See [the ICMP status](TRACE_ICMP_STATUS.md) for the exact rules and cleanup command.

Follow-up work should keep full-collection requests bounded, distinguish topology availability from flow agreement, and schedule shared-controller restarts with awareness of teammate applications. General forwarding and live ping/failover acceptance remain separate lab work.
