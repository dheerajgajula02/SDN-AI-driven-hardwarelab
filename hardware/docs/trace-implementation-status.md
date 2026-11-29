# Trace calculator deployed and tested

Completed 2026-11-14, approximately 04:10 US/Mountain. This completes the selected BFS/router calculator and Ryu integration milestone.

- Controller project: `/home/sdn/dj/sdn-trace` on `10.200.0.70`.
- Ryu GET API: `http://10.200.0.70:8080/lab9/trace?src=ovs1&dst=1.1.1.1`.
- Status/events: `/lab9/trace/status`; current data graph and parsed routes: `/lab9/trace/topology`.
- Implementation/CLI: [TRACE.md](TRACE.md), [engine](hardware_trace/engine.py), [router parsing](hardware_trace/routing.py), [live collection](hardware_trace/collect.py), [Ryu app](trace_app.py).

It builds the physical data graph from NSOT and fresh endpoint status, excludes a link if either side is down or unverified, and finds a fewest-link candidate with BFS. At the Cisco gateway attached through Arista2 it performs longest-prefix route lookup and resolves the selected next hop/output interface. External paths stop explicitly at the router WAN boundary. Host1 currently returns an unresolved-host result because no physical host/addressing exists yet.

Validation completed:

| Check | Result |
| --- | --- |
| Local tests | 46 passed; 3 controller/Ryu tests skipped locally |
| Controller application/framework tests | 40 passed |
| Independent BFS oracle | 640 comparisons across all 32 link-failure subsets and 20 ordered switch pairs |
| Final live API | 17 endpoint/router cases, 20 graph switch pairs, 2 recorded shutdown replays and negative requests passed |
| Live failures | Primary-link failure, two simultaneous failures, router-attachment failure and all restoration stages passed |
| Port notifications | Real down/recovery events observed for the three tested interfaces |
| Management | No configuration changes; SSH succeeded on all eight assigned machines afterward |
| Final state | All six data-graph links Up, five datapaths connected, Ryu active, deployed source hashes match |
| Forwarding rules | Unchanged; no forwarding app/rules installed by this work |

Open [the live-failure evidence and eight verified screenshots](evidence/20261114-040820_trace_data_failures/README.md) or [the final REST checks](evidence/20261114-040922_trace_app/README.md).

Ryu loads the original scoped bootstrap, `ofctl_rest`, and the new trace app via a dedicated `/etc/systemd/system/ryu.service.d/trace.conf`. The initial service/unit was preserved with private project backups. The only added OS dependency was `sshpass`; the existing Paramiko 5 package was left unchanged because it lacks the legacy Cisco key exchange.

The BFS result is explicitly a **calculated topology path**; the read-only flow comparison described below additionally checks installed rules. Neither result proves packet delivery. The app is read-only. A forwarding application and physical host are still required for the remaining full Step 13 forwarding-path validation and Step 15 traffic-failover demonstration. The graph's standby link can be proposed without proving that forwarding is activated on it.


## Installed-flow comparison milestone — 2026-11-14

The existing trace now includes `flow_validation` in its Ryu/CLI response and the public DJ UI. It interprets the installed OpenFlow pipeline and compares each output with the already calculated BFS hop. It includes rule table/priority/cookie/actions, HP multi-table transitions, conditional downstream rows and explicit unknowns. No second path algorithm or forwarding configuration was added.

- Local suite: 98 passed, 5 Ryu-only tests skipped; all 76 trace tests passed in the controller's real Ryu environment. The controller UI suite also passed 18 tests.
- Read-only live API checks: 46 passed. All five source switches have available BFS routes but drop under the current no-forwarding baseline. HP's matched table 0 -> 100 drop is verified. Malformed/contradictory packet details return 400.
- All five flow tables have unchanged semantics, all five datapaths are connected and all six data links are Up. Management SSH on the controller remains available.
- Positive forwarding matches, different outputs, stale/missing evidence and unsupported actions were checked with unit fixtures. No temporary live rules were installed.
- Evidence: `evidence/20261114-125547_flow_crosscheck/`. Browser screenshots and their manifest are stored there after review.

Full end-to-end forwarding validation still waits for the team's forwarding application and a connected host. The completed current check truthfully reports a calculated path plus a rule-table drop. No actual packet delivery or traffic failover is claimed.
