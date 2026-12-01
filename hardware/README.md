# SDN hardware lab: controller software

This is everything that runs the physical SDN lab: five OpenFlow 1.3 switches (2× Arista, HP, 2× OVS) and one Ryu
controller (10.200.0.70). On the controller this tree is deployed at **`/opt/sdn`**.

## Layout

| Path | What it is |
|---|---|
| `controller/bootstrap/` | Admits only the NSOT switches (installs no rules); REST `/nsot`, `/nsot/status`, `/nsot/plan` |
| `controller/trace/` | Path trace: BFS over the live topology plus a router lookup, cross-checked against installed flows (`/lab9/trace`) |
| `controller/dhcp/` | DHCP: broadcast-to-unicast rewrite at the edge, steered hop by hop to the router (Walker) |
| `controller/gateway/` | Forwarding: per-host paths to the router (ping + Internet default route), failover to the standby Arista1–HP1 link |
| `controller/dns/` | DNS filter inside Ryu: verdict lookup, block page, allow-and-log fallback; DNS over TCP is never forwarded |
| `dns-filter/` | Standalone DNS filter app (Sang); not loaded in production |
| `ui/` | Web UI at https://sdn.dhcp.win: trace, topology, NSOT, DHCP, DNS, events, monitoring, AI actions, DevOps pipeline |
| `analyst/` | AI analyst (B1: read-only JSON findings, Jev action selection) and the B2 intent runner (`tools/intent_change.py`); B2 is deployed as its own copy, `/opt/sdn/b2-intent` |
| `monitoring/` | Telemetry collector for Prometheus/Grafana (raw records kept unaltered) |
| `nsot-feed/` | Read-only NSOT over NetBird (10.9.8.126:8810) for the DevOps gate |
| `b4-gate/` | DevOps pipeline: Jenkins `sdn-hardware/flow-validation` on Boulder + REST API (:8787) |
| `deploy/systemd/` | Unit files installed in `/etc/systemd/system/` |
| `docs/` | Design and status notes; every REST endpoint with real responses: `docs/REST_API.md` |
| `tests/fixtures/` | Shared test NSOT (tests never read live config) |

## Config and data (not in git)

| Path | Contents |
|---|---|
| `/etc/sdn/nsot.json` | The single source of truth, loaded by every app and the NSOT feed |
| `/etc/sdn/sdn.env` | AI gateway settings and keys (600) |
| `/etc/sdn/dns.source` | DNS verdict service |
| `/etc/sdn/devices/` | Read-only SSH logins for the router and management switch (600) |
| `/etc/sdn/monitoring/` | Prometheus scrape token and SNMP settings (700) |
| `/var/lib/sdn/ui/` | UI logins (hashed), sessions, AI approval state |
| `/var/lib/sdn/monitoring/raw/` | Raw telemetry archive |
| `/var/lib/sdn/gateway/hosts.json` | Hosts the gateway app learned; reloaded after a Ryu restart |
| `/var/lib/sdn/{dns,trace}/` | App state |
| `/var/lib/sdn/analyst/runs/` | B1 analyst runs (B3 autopilot reads the newest `report.json`) |
| `/var/lib/sdn/b2/` | B2: `history.jsonl`, `active-flows.json` (rule groups B2 put on the switches), `settings.json` (policy rule switches), `pending.json` (change waiting for Apply), `running.json`, `runs/` |
| `/var/lib/sdn/autopilot/` | B3 autopilot state (other team) |

Old archives, evidence and test output are not kept on the controller. They were moved to the team workspace
(`backups/controller/moved-off-controller-20261130/`) on 2026-11-30.

## Services

| Unit | Runs |
|---|---|
| `ryu` | `ryu-manager` with bootstrap, ofctl_rest, trace, DHCP, gateway, DNS (OpenFlow :6653, REST :8080) |
| `sdn-ui` | Web UI on NetBird 10.9.8.126:8800, proxied by GCP nginx as sdn.dhcp.win |
| `sdn-monitoring` | Collector on 10.9.8.126:9160 |
| `sdn-nsot-feed` | NSOT feed on 10.9.8.126:8810 |

Python: Ryu and the UI use the venv at `/home/sdn/ryu`. Monitoring, the analyst and the NSOT feed use the system
`python3`.

## Forwarding and failover (gateway app)

- Each host's path to the router is a BFS over the NSOT links that are up on both ends. The standby link
  (Arista1 Ethernet19 ↔ HP1 port 1) is used only when no path exists without it.
- Per hop: ICMP rules to the gateway (priority 200, idle 120 s) and a default route for all the host's IPv4
  (priority 45), which is how hosts reach the Internet. DHCP, DNS, the block page and B2 rules all win over it.
- A port or switch change recomputes every path. A host with no path loses its rules (fail closed) and gets them
  back when a path returns. HP1 only matches IP fields in table 100; ARP goes to table 200.
- Test: `tools/test_failover.py` (local workspace). 2026-11-30: 2 of 1,400 pings lost while the primary link
  failed and recovered; evidence `evidence/20261130T112500Z_failover`.

## B1: AI analyst

`cd /opt/sdn/analyst && python3 -m sdn_analyst.run --cycles 1` (read-only, never changes the network).
1. Collects the monitoring snapshot (flows, ports, link state, SNMP, node metrics), Prometheus and the NSOT.
2. Code adds two tables to the shared core: `capture/rule_owners` (each rule's application, by cookie; rules
   from no known application are listed) and `capture/port_rates` (packets/s over 2 minutes against the usual
   rate of the hour before).
3. The model (sdn.env primary, then fallbacks) reviews the core and every evidence chunk and returns JSON
   findings; code validates every device, port and citation. Jev picks a typed action per finding (never run).
4. Output: `/var/lib/sdn/analyst/runs/<id>/cycle-*/report.json`. Hardware demo: `tools/b1_hardware_demo.py`.

## B2: ask for a change in plain words

Web: https://sdn.dhcp.win/#/ask. Controller: `cd /opt/sdn/b2-intent && python3 -m tools.intent_change "<request>"`.

1. **Collect.** Walker's B1 analyst (`/home/sdn/walker/b1`, loaded read-only) takes a live snapshot: switches,
   ports, links, every installed flow, and the DHCP clients (which host is on which port).
2. **AI** (DeepSeek, native tool call). It chooses one tool from the local MCP server `sdn_analyst.flow_mcp`:
   - `propose_flow_add`: the AI writes the rules itself (switch, match, drop or forward + out_port) and ping tests.
     It works on any switch, including Arista2 and HP (table 100).
   Allow/unblock requests: remove our block of that traffic if there is one, else write forward rules with
   `propose_flow_add` (ping: ICMP and ARP both ways), or say it is already forwarded. (No allow tool since 2026-12-01.)
   - `propose_flow_remove`: delete one rule group B2 installed.
   A question, an ambiguous request or an unknown host gets a reply in words and no change.
3. **Policy rules** (code, `sdn_analyst/policy_check.py`). Each one can be switched off on the Ask page:
   - Matches your request
   - Validated against Walker's live snapshot
   - Rule 1: no unknown hosts or devices
   - Rule 2: no conflict with existing policies
   - Rule 3: no protected flow (management, DNS, DHCP)
4. **DevOps gate** (B4, below). It runs the AI's tests plus "every other host reaches the gateway".
5. **Apply / Discard.** Nothing touches the switches until someone clicks Apply. A change expires after 10 minutes,
   and Apply refuses if the B2 rules on the switches changed since the pipeline ran.
6. **Write.** The change goes to the switches through Ryu REST (`add` / `delete_strict`) and is read back.
   AI cookies use prefix `0x4149`.

## B4: DevOps gate

Jenkins `sdn-hardware/flow-validation` on Boulder, called through `POST http://10.9.8.182:8787/api/v1/validate`.
1. Static checks against the live NSOT (fetched from the NSOT feed).
2. Builds a virtual copy of the NSOT network: Mininet `b4*` bridges and its own Ryu with bootstrap and gateway.
3. Baseline pings on the clean lab, then the rules already on the hardware are reproduced.
4. Applies the change, then runs the ping tests.

Baseline comparison (13 changes, `evidence/20261130T071000Z_b4_baseline_comparison`):
- Code checks alone caught 3 of 8 bad changes in 0.01 s.
- The full gate caught 8 of 8 at about a minute each.
- Neither blocked any of the 5 good changes.

## Deploy

The controller is shared: another team works in `/opt/sdn/autopilot`, and they patch `/opt/sdn/ui` (server.py,
static/app.js, static/autopilot.js) in place. Read `/opt/sdn/AGENTS.md` first. **Never `rsync --delete` this tree
over `/opt/sdn`.**
- Deploy one folder at a time.
- For `ui/`, pull the live files and patch them; never copy whole files over them.
- Check `/var/lib/sdn/b2/running.json` before restarting anything.

```bash
rsync -a --exclude __pycache__ controller/ /opt/sdn/controller/     # per folder, as sdn, no --delete
rsync -a --exclude __pycache__ analyst/ /opt/sdn/b2-intent/          # B2 runner (no restart: each run is a new process)
sudo cp deploy/systemd/*.service /etc/systemd/system/ && sudo systemctl daemon-reload
sudo systemctl restart ryu        # only the service you changed
```

Restarting `ryu` reconnects all five switches. Bootstrap never deletes flows, and each app reinstalls its own rules.
The B4 gate is deployed on Boulder (`~/sdn-hardware`). `/opt/sdn/b4-gate` is a reference copy.

## Tests

```bash
cd /opt/sdn/controller/trace && /home/sdn/ryu/bin/python -m unittest discover -s tests   # same for gateway, dhcp
cd /opt/sdn/controller/dns && PYTHONPATH=../gateway /home/sdn/ryu/bin/python -m unittest discover -s tests
cd /opt/sdn/ui && /home/sdn/ryu/bin/python -m unittest discover -s tests
cd /opt/sdn/monitoring && python3 -m unittest discover -s tests
cd /opt/sdn/analyst && PYTHONPATH=../ui python3 -m unittest discover -s tests
cd /opt/sdn/controller/bootstrap && /home/sdn/ryu/bin/python -m unittest discover -s tests
cd /opt/sdn/b2-intent && python3 -m unittest tests.test_flow_mcp tests.test_policy_check tests.test_intent_change tests.test_walker_view
cd ~/sdn-hardware && python3 -m pytest tests -q        # B4 gate, on Boulder (Jenkins runs this first)
```

## Not in this tree

- The DNS block-page endpoint runs on OVS1 (10.200.0.63), deployed separately from `controller/dns/block_page/`.
- Walker's in-progress AI experiments stay in his scratch folder, `/home/sdn/walker/b1`. B2 reads it and never writes to it.
- `/opt/sdn/autopilot` (B3 autopilot) belongs to another team. Requests between the teams go in `/opt/sdn/NOTES-FOR-DHEERAJ.md`.
- REST paths and flow-cookie values keep their original names (`/walker/dhcp/status`, `/dj/dns/status`, `0x444A…`),
  because switches and clients already use them.
